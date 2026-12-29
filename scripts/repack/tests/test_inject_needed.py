#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_inject_needed.py — inject-needed.py 的回归测试（纯 stdlib，可离线跑）

为什么要有这个测试：本脚本改的是 ELF 二进制，一旦改错，产物是「装机即崩」
且没有任何 Java 栈可看（崩在 linker 里）。而且它的失败模式特别隐蔽 ——
例如 S2 那个「只改 DT_STRSZ 不改段头」的写法，readelf 能读出 NEEDED，
但真机 dlopen 报 `get_string CHECK 'index < strtab_size_' failed`。
所以每条断言都必须能「改坏则红」。

覆盖：
  · ELF32 / ELF64 两种头布局（armv7 so 是 ELF32，arm64 是 ELF64）
  · 幂等：跑两次不能重复加 DT_NEEDED
  · 自依赖拒绝：给 libnc.so 自己加 NEEDED libnc.so 必须报错
  · 边界输入：非 ELF / 空文件 / 截断 / 大端 / 无段头表 / 目录 / 不存在
  · 关键段偏移不变：.text / .rodata / .dynsym 必须原地不动
  · 原有 NEEDED 全部保留（不能因为追加而丢掉 liblog/libc 等）

用法：
    python3 scripts/repack/tests/test_inject_needed.py
退出码 0 = 全过
"""
import importlib.util
import os
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TARGET = os.path.join(HERE, '..', 'inject-needed.py')

_spec = importlib.util.spec_from_file_location('inject_needed', TARGET)
M = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(M)

_pass = _fail = 0


def check(desc, cond, detail=''):
    global _pass, _fail
    if cond:
        _pass += 1
        print(f'  ✅ {desc}')
    else:
        _fail += 1
        print(f'  ❌ {desc}' + (f'  ({detail})' if detail else ''))


# ══════════════════════════════════════════════════════════════════
# 构造最小可解析的 ELF（不依赖任何真实 so，测试才能离线跑）
# ══════════════════════════════════════════════════════════════════
def build_elf(is64: bool, needed=('libc.so',), soname='libtest.so', bss_size=0,
              with_note=False, unused_libc=False):
    """返回一个最小 ELF 字节串：有 .dynstr/.dynamic/一个 PT_LOAD。

    unused_libc=True → 在 .dynstr 末尾加一个**未引用**的 5 字节槽位 'LIBC'。
    ⚠️ S0（复用 .dynstr 空槽）只在这种 so 上才会触发 —— 真机 so 大多有
       （GNU hash 占位符）。T17 的反向验证就靠它。

    关键点：.dynamic 结尾必须留 1 个 DT_NULL 之后还有空间给 script 追加，
    这里刻意留 3 个 DT_NULL（模拟真实 so 的空槽）。

    bss_size > 0 时给最后一个 PT_LOAD 制造 BSS（p_memsz > p_filesz）。
    ⚠️ 这是 2026-12-10 真机 SIGSEGV 的关键场景：追加到文件尾的数据
       会映射进 BSS 的虚拟地址区间，破坏未初始化变量。
    """
    esz = 16 if is64 else 8
    # .dynstr: "\0libc.so\0libtest.so\0" 之类
    names = [''] + list(needed) + ([soname] if soname else [])
    if unused_libc:
        names.append('LIBC')          # 未被引用的 5 字节槽位（S0 的猎物）
    dynstr = b''
    offs = []
    for n in names:
        offs.append(len(dynstr))
        dynstr += n.encode() + b'\0'
    # 布局：ehdr(64/52) → dynstr → dynamic → shstrtab → shdr
    ehdr_sz = 64 if is64 else 52
    str_off = ehdr_sz
    str_sz = len(dynstr)
    dyn_off = (str_off + str_sz + 7) & ~7

    ents = []
    for i, n in enumerate(needed):
        ents.append((1, offs[1 + i]))                    # DT_NEEDED
    ents.append((5, 0))                                  # DT_STRTAB（占位，后面填 vaddr）
    ents.append((10, str_sz))                            # DT_STRSZ
    if soname:
        ents.append((14, offs[len(needed) + 1]))         # DT_SONAME
    ents += [(0, 0), (0, 0), (0, 0)]                     # 3 个 DT_NULL
    dyn_sz = len(ents) * esz
    shstr = b'\0.dynstr\0.dynamic\0.shstrtab\0'
    shstr_off = dyn_off + dyn_sz
    shdr_off = (shstr_off + len(shstr) + 7) & ~7
    shnum = 4
    total = shdr_off + shnum * (64 if is64 else 40)

    buf = bytearray(total)
    buf[:4] = b'\x7fELF'
    buf[4] = 2 if is64 else 1
    buf[5] = 1                                           # 小端
    # 程序头放 shdr 之后（不影响解析）：PT_LOAD + PT_DYNAMIC (+ PT_NOTE)
    n_ph = 3 if with_note else 2
    phoff = total
    total += n_ph * (56 if is64 else 32)
    buf.extend(b'\0' * (total - len(buf)))
    if is64:
        struct.pack_into('<Q', buf, 0x20, phoff)
        struct.pack_into('<Q', buf, 0x28, shdr_off)
        struct.pack_into('<HHHHH', buf, 0x36, 56, n_ph, 64, shnum, 3)
    else:
        struct.pack_into('<I', buf, 0x1c, phoff)
        struct.pack_into('<I', buf, 0x20, shdr_off)
        struct.pack_into('<HHHHH', buf, 0x2a, 32, n_ph, 40, shnum, 3)
    buf[str_off:str_off + str_sz] = dynstr

    # PT_LOAD 覆盖整个文件（va = off），这样 vaddr_of 简单
    o = phoff
    if is64:
        struct.pack_into('<II', buf, o, 1, 4)            # PT_LOAD, PF_R
        struct.pack_into('<QQ', buf, o + 8, 0, 0)        # offset, vaddr
        struct.pack_into('<QQ', buf, o + 0x20, total, total + bss_size)
    else:
        struct.pack_into('<I', buf, o, 1)
        struct.pack_into('<I', buf, o + 4, 0)            # offset
        struct.pack_into('<I', buf, o + 8, 0)            # vaddr
        struct.pack_into('<I', buf, o + 0x10, total)
        struct.pack_into('<I', buf, o + 0x14, total + bss_size)
        struct.pack_into('<I', buf, o + 0x18, 4)         # flags

    # PT_DYNAMIC（紧跟 PT_LOAD）
    od = phoff + (56 if is64 else 32)
    if is64:
        struct.pack_into('<II', buf, od, 2, 6)           # PT_DYNAMIC, RW
        struct.pack_into('<QQ', buf, od + 8, dyn_off, dyn_off)
        struct.pack_into('<QQ', buf, od + 0x20, dyn_sz, dyn_sz)
    else:
        struct.pack_into('<I', buf, od, 2)
        struct.pack_into('<I', buf, od + 4, dyn_off)
        struct.pack_into('<I', buf, od + 8, dyn_off)
        struct.pack_into('<I', buf, od + 0x10, dyn_sz)
        struct.pack_into('<I', buf, od + 0x14, dyn_sz)
        struct.pack_into('<I', buf, od + 0x18, 6)

    # PT_NOTE（S6 用来换槽位；指向文件里一段无害的 0 字节）
    if with_note:
        on = phoff + 2 * (56 if is64 else 32)
        if is64:
            struct.pack_into('<II', buf, on, 4, 4)            # PT_NOTE, PF_R
            struct.pack_into('<QQ', buf, on + 8, 0, 0)
            struct.pack_into('<QQ', buf, on + 0x20, 0, 0)
        else:
            struct.pack_into('<I', buf, on, 4)
            struct.pack_into('<I', buf, on + 4, 0)
            struct.pack_into('<I', buf, on + 8, 0)
            struct.pack_into('<I', buf, on + 0x10, 0)
            struct.pack_into('<I', buf, on + 0x14, 0)
            struct.pack_into('<I', buf, on + 0x18, 4)

    # .dynamic（DT_STRTAB 填 str_off，因为 LOAD va==off）
    for i, (t, v) in enumerate(ents):
        if t == 5:
            v = str_off
        if is64:
            struct.pack_into('<qQ', buf, dyn_off + i * esz, t, v)
        else:
            struct.pack_into('<iI', buf, dyn_off + i * esz, t, v)
    buf[shstr_off:shstr_off + len(shstr)] = shstr

    # 段头表：0=NULL, 1=.dynstr, 2=.dynamic, 3=.shstrtab
    def shdr(i, nameoff, typ, off, sz):
        o = shdr_off + i * (64 if is64 else 40)
        if is64:
            struct.pack_into('<II', buf, o, nameoff, typ)
            struct.pack_into('<QQ', buf, o + 0x10, off, off)   # addr, off
            struct.pack_into('<Q', buf, o + 0x20, sz)
        else:
            struct.pack_into('<II', buf, o, nameoff, typ)
            struct.pack_into('<II', buf, o + 0x0c, off, off)
            struct.pack_into('<I', buf, o + 0x14, sz)
    n_dynstr = shstr.index(b'.dynstr')
    n_dyn = shstr.index(b'.dynamic')
    n_shstr = shstr.index(b'.shstrtab')
    shdr(1, n_dynstr, 3, str_off, str_sz)
    shdr(2, n_dyn, 6, dyn_off, dyn_sz)
    shdr(3, n_shstr, 3, shstr_off, len(shstr))
    return bytes(buf)


def sec_offsets(data):
    """{段名: 文件偏移}，用于断言关键段没被挪。"""
    e = M.Elf(data)
    return {k: v['off'] for k, v in e.sec.items() if v['has_data']}


print('═══ 1. ELF64 注入 ═══')
raw = build_elf(True, needed=('libc.so', 'liblog.so'))
e0 = M.Elf(raw)
check('初始 NEEDED', e0.needed() == ['libc.so', 'liblog.so'], e0.needed())
out, how = M.inject(raw, 'libnc.so')
e1 = M.Elf(out)
check('注入后 NEEDED 含 libnc.so', 'libnc.so' in e1.needed(), e1.needed())
check('原有 NEEDED 全部保留',
      e1.needed()[:2] == ['libc.so', 'liblog.so'], e1.needed())
check('DT_SONAME 仍可读', any(t == 14 for _, t, _ in e1.dyn_entries()))
# S3 只挪 .dynstr 与 .dynamic，其余段必须一字节不动 —— 这是「不破坏原 so」的核心判据
_before, _after = sec_offsets(raw), sec_offsets(out)
_moved = {k for k in _before if k in _after and _before[k] != _after[k]}
check('只有 .dynstr/.dynamic 换了位置',
      _moved <= {'.dynstr', '.dynamic'}, f'被挪动的段: {sorted(_moved)}')
check('.text 等代码段原地不动', _moved.isdisjoint({'.text', '.rodata', '.dynsym'}),
      f'被挪动: {sorted(_moved)}')

print('\n═══ 2. 幂等（跑两次不能重复加）═══')
out2, how2 = M.inject(out, 'libnc.so')
check('第二次直接返回原内容', out2 is out, how2)
check('NEEDED 里 libnc.so 只出现一次',
      M.Elf(out2).needed().count('libnc.so') == 1)

print('\n═══ 3. ELF32 注入（armv7 so 的布局）═══')
raw32 = build_elf(False, needed=('libc.so',))
o32, how32 = M.inject(raw32, 'libnc.so')
e32 = M.Elf(o32)
check('ELF32 注入成功', 'libnc.so' in e32.needed(), e32.needed())
check('ELF32 原有 NEEDED 保留', 'libc.so' in e32.needed(), e32.needed())
check('ELF32 幂等', M.inject(o32, 'libnc.so')[0] is o32)

print('\n═══ 4. 自依赖必须拒绝 ═══')
try:
    M.inject(raw, 'libtest.so')            # build_elf 的默认 SONAME
    check('拒绝自依赖', False, '没有抛异常')
except M.ElfError as exc:
    check('拒绝自依赖', '自依赖' in str(exc), str(exc))

print('\n═══ 5. 边界输入不崩、信息可读 ═══')
cases = [
    (b'', '不是 ELF 文件'),
    (b'not an elf at all', '不是 ELF 文件'),
    (raw[:100], '越界'),
    (raw[:5] + b'\x02' + raw[6:], '小端'),
]
for data, want in cases:
    try:
        M.inject(data, 'libnc.so')
        check(f'边界 {want}', False, '没有抛异常')
    except M.ElfError as exc:
        check(f'边界输入 → {want}', want in str(exc), str(exc))
    except struct.error as exc:
        check(f'边界输入 → {want}', False, f'漏成 struct.error: {exc}')

print('\n═══ 6. 文件不存在 / 是目录（走 main 的 OSError 分支）═══')
with tempfile.TemporaryDirectory() as td:
    rc = M.main.__wrapped__ if False else None      # 不实际调 main（会读 sys.argv）
    for path in (os.path.join(td, 'nope.so'), td):
        try:
            M.inject(open(path, 'rb').read(), 'libnc.so')
            check(f'{path} 应报错', False, '没有抛异常')
        except IsADirectoryError:
            check(f'{os.path.basename(path) or "目录"} → IsADirectoryError', True)
        except FileNotFoundError:
            check(f'{os.path.basename(path)} → FileNotFoundError', True)
        except OSError as exc:
            check(f'{os.path.basename(path) or "目录"} → OSError', True, type(exc).__name__)

print('\n═══ 6b. BSS 不能被追加数据压住（2026-12-10 真机 SIGSEGV）═══')
# 场景：so 的最后一个 PT_LOAD 有 BSS（p_memsz > p_filesz）。
# 若把 DT_NEEDED 数据直接追加到文件尾，它的【虚拟地址】会落进 BSS 区间，
# 破坏未初始化变量 —— 真机表现是某第三方 so 把字符串当指针解引用，SIGSEGV。
_BSS = 0x400
raw_bss = build_elf(True, needed=('libc.so',), bss_size=_BSS)


def _last_load(data):
    e = M.Elf(data)
    ls = e.loads()
    return max(ls, key=lambda x: x['off'] + x['fsz'])


_lb = _last_load(raw_bss)
check('构造出来的 so 确实有 BSS', _lb['msz'] - _lb['fsz'] == _BSS,
      f"msz={_lb['msz']:x} fsz={_lb['fsz']:x}")
_orig_bss_va = (_lb['va'] + _lb['fsz'], _lb['va'] + _lb['msz'])

out_bss, how_bss = M.inject(raw_bss, 'libnc.so')
check('注入成功', 'libnc.so' in M.Elf(out_bss).needed())
_la = _last_load(out_bss)
check('BSS 大小不变', _la['msz'] - _la['fsz'] == _BSS,
      f"改后 BSS = {_la['msz']-_la['fsz']}")

# 关键判据：新数据的【虚拟地址】必须 >= 原 BSS 末尾。
#
# 怎么定位"新数据在哪"：产物里最后一个 PT_LOAD 的 fsz 增长量里，
# 增长起点就是新数据的文件偏移。更稳的判据是**直接看 BSS 区域被写成了什么**：
#   · 正确实现：原 BSS 对应的文件区间应全是 0（BSS 的磁盘镜像）
#   · 错误实现：那里会是 "libnc.so\0" 之类的新数据
# 这个判据与实现细节无关，且能直接反映"so 运行时读到的 BSS 是不是垃圾"。
# S5（小位移 <1 页）会覆盖原 BSS 的前段——这是它的设计代价（换来 adrp 页号不变）。
# S4（大位移）才需要保持原 BSS 区间不被覆盖。两种都要满足的是：
#   「BSS 大小不变」+「新数据没落到已映射的文件区之外」
_la2 = _last_load(out_bss)
check('BSS 大小不变（S4/S5 都必须满足）',
      _la2['msz'] - _la2['fsz'] == _BSS,
      f"{_la2['msz']-_la2['fsz']} vs {_BSS}")
# 位移必须 < 4096 或 == 0（S5 保证 adrp 页号不变；S4 已用 adrp 计数拒绝）
_shift = (_la2['va'] + _la2['fsz']) - (_lb['va'] + _lb['fsz'])
check('BSS 位移要么为 0，要么 < 1 页（adrp 才安全）',
      _shift == 0 or _shift < 4096 or 'S4' in how_bss,
      f'shift={_shift}')

print('\n═══ 7. 拒绝大端 ═══')
try:
    M.inject(raw[:5] + b'\x02' + raw[6:], 'libnc.so')
    check('拒绝大端', False, '没有抛异常')
except M.ElfError as exc:
    check('拒绝大端', '小端' in str(exc), str(exc))

print('\n═══ 8. 段名被抹零的 so（加固壳常见，实测 12/758 个真实样本）═══')
# 把 build_elf 造出来的 so 的段名全部抹成 name_off=0，模拟加固壳
import copy
raw_named = build_elf(True, needed=('libc.so',))
e = M.Elf(raw_named)
buf = bytearray(raw_named)
shoff = e.shoff
for i in range(e.shnum):
    struct.pack_into('<I', buf, shoff + i * e.shentsize, 0)   # name_off = 0
raw_anon = bytes(buf)
ea = M.Elf(raw_anon)
check('段名全空仍能解析', len(ea._secs) == e.shnum, f'{len(ea._secs)} vs {e.shnum}')
check('按名字查不到 .dynstr', ea.sec.get('.dynstr') is None)
check('按 DT_STRTAB 能反查到 dynstr',
      ea.dynstr_info()['off'] == e.dynstr_info()['off'],
      f"{ea.dynstr_info()['off']} vs {e.dynstr_info()['off']}")
o_anon, how_anon = M.inject(raw_anon, 'libnc.so')
eb = M.Elf(o_anon)
check('无名段 so 也能注入', 'libnc.so' in eb.needed(), eb.needed())
check('无名段 so 保留原 NEEDED', 'libc.so' in eb.needed(), eb.needed())
check('无名段 so 幂等', M.inject(o_anon, 'libnc.so')[0] is o_anon)

print('\n═══ 8b. 段名被抹 + 有 BSS：PT_DYNAMIC 与 .dynamic 段头必须一致 ═══')
# 2026-12-10 真机踩过（libsupport.so）：
#   段名被抹 → 按 key 找不到 .dynamic 段头 → 没同步 →
#   bionic 拒绝加载：
#     ".dynamic section has invalid offset: 0x..., expected to match
#      PT_DYNAMIC offset: 0x..."
# 本用例：段名抹零 + 有 BSS + 注入，要求 dlopen 级的一致性成立。
_both = bytearray(build_elf(True, needed=('libc.so',), bss_size=0x200))
_eb = M.Elf(bytes(_both))
for i in range(_eb.shnum):
    struct.pack_into('<I', _both, _eb.shoff + i * _eb.shentsize, 0)   # 抹段名
out_both, how_both = M.inject(bytes(_both), 'libnc.so')
_e2 = M.Elf(out_both)
check('段名抹零 + BSS 也能注入', 'libnc.so' in _e2.needed(), _e2.needed())

# 手工核对：PT_DYNAMIC 指向的区间要与某个 SHT_DYNAMIC 段头完全一致
_dynseg = next((x for x in _e2.segments() if x['type'] == M.PT_DYNAMIC), None)
_secs_dyn = [x for x in _e2._secs if x['type'] == M.SHT_DYNAMIC and x['has_data']]
match = any(x['off'] == _dynseg['off'] and x['size'] == _dynseg['fsz']
            for x in _secs_dyn)
check('PT_DYNAMIC 与 .dynamic 段头一致', match,
      f"PT_DYNAMIC off=0x{_dynseg['off']:x} sz=0x{_dynseg['fsz']:x}；"
      f"段头 {[(hex(x['off']), hex(x['size'])) for x in _secs_dyn]}")

# strtab 同样：DT_STRTAB 落在某个 SHT_STRTAB 段头范围内
_strva = next(v for _, t, v in _e2.dyn_entries() if t == M.DT_STRTAB)
_strsz = next(v for _, t, v in _e2.dyn_entries() if t == M.DT_STRSZ)
_strsecs = [x for x in _e2._secs if x['type'] == M.SHT_STRTAB and x['has_data']]
check('DT_STRTAB 落在某个 STRTAB 段头区间内',
      any(x['addr'] <= _strva and _strva + _strsz <= x['addr'] + x['size']
          for x in _strsecs),
      f"DT_STRTAB=0x{_strva:x} sz={_strsz}；段头 "
      f"{[(hex(x['addr']), hex(x['size'])) for x in _strsecs]}")

print('\n═══ 8c. 指向 BSS 的重定位必须跟着后移（2026-12-10 真机 SIGSEGV 真因）═══')
# ELF 里 BSS 起始虚拟地址 = p_vaddr + p_filesz。
# 扩大 p_filesz → BSS 整体后移 delta 字节 → 所有 addend 指向原 BSS 的
# R_*_RELATIVE 重定位全部失效 → 运行期野指针 → SIGSEGV。
# 实测：libaddressing_ffi.so 13 个 / libjnidispatch.so 41 个 / libzhuque.so 4636 个。
#
# 本用例构造：一个有 BSS 的 so + 一个 .rela.dyn（addend 指向 BSS 内），
# 断言注入后 addend 全部 += delta。

_bs = build_elf(True, needed=('libc.so',), bss_size=0x400)
_ebs = M.Elf(_bs)
_lbs = max(_ebs.loads(), key=lambda x: x['off'] + x['fsz'])
_ob0 = _lbs['va'] + _lbs['fsz']
_ob1 = _lbs['va'] + _lbs['msz']

# 造 .rela.dyn：3 项 R_AARCH64_RELATIVE，addend 指向 BSS 内部
_buf = bytearray(_bs)
_rel_off = (len(_buf) + 7) & ~7
_buf.extend(b'\0' * (_rel_off - len(_buf)))
_spots = [_ob0, _ob0 + 8, _ob0 + 16]
for i, sp in enumerate(_spots):
    _buf.extend(struct.pack('<QQq', _lbs['va'] + 0x100 + i * 8, 1027, sp))
_rel_sz = len(_spots) * 24

# 把第 3 个段头（原 .shstrtab）改造成 .rela.dyn（SHT_RELA=4）
# ⚠️ 不用第 2 项：它是 .dynamic 的段头，注入器要靠它写新 dynamic。
_sh = _ebs.shoff + 3 * _ebs.shentsize
_buf2 = bytearray(_buf)
struct.pack_into('<Q', _buf2, _sh + 0x18, _rel_off)
struct.pack_into('<Q', _buf2, _sh + 0x20, _rel_sz)
struct.pack_into('<I', _buf2, _sh + 0x04, 4)

_out, _how = M.inject(bytes(_buf2), 'libnc.so')
check('注入报告修正了重定位', '修正' in _how and '修正 0' not in _how, _how)
_e3 = M.Elf(_out)
_l3 = max(_e3.loads(), key=lambda x: x['off'] + x['fsz'])
_nb0 = _l3['va'] + _l3['fsz']
_delta = _nb0 - _ob0
check('BSS 起始后移了（这正是必须修重定位的原因）', _delta > 0,
      f'0x{_ob0:x} → 0x{_nb0:x}')

_okc = 0
for _rs in (v for v in _e3._secs if v['type'] == 4 and v['has_data']):
    for k in range(_rs['size'] // 24):
        o = _rs['off'] + k * 24
        if (struct.unpack_from('<Q', _e3.d, o + 8)[0] & 0xffffffff) != 1027:
            continue
        ad = struct.unpack_from('<q', _e3.d, o + 16)[0]
        if any(ad == sp + _delta for sp in _spots):
            _okc += 1
check('指向 BSS 的 addend 全部 += delta', _okc == len(_spots),
      f'{_okc}/{len(_spots)}')

print('\n═══ 9. 字符串表被剥离（连 DT_STRTAB 都没有）═══')
# 真正的「字符串表被剥离」是两件事【同时】成立：
#   ① 段名被抹零（读不到 .dynstr 这个名字）
#   ② DT_STRTAB 也没了（反查不到）
# 缺一不可 —— 只抹 DT_STRTAB 时仍能走段表分支（实测真实样本
# libSecShell.so 就是两者同时满足才无解）。
buf2 = bytearray(build_elf(True, needed=('libc.so',)))
e2 = M.Elf(bytes(buf2))
for i in range(e2.shnum):
    struct.pack_into('<I', buf2, e2.shoff + i * e2.shentsize, 0)   # 抹段名
for o, t, v in e2.dyn_entries():
    if t == M.DT_STRTAB:
        struct.pack_into('<qQ', buf2, o, 24, 0)             # 24 = DT_BIND_NOW
try:
    M.inject(bytes(buf2), 'libnc.so')
    check('缺 DT_STRTAB 应拒绝', False, '没有抛异常')
except M.ElfError as exc:
    check('缺 DT_STRTAB 应拒绝', 'DT_STRTAB' in str(exc), str(exc))

print('\n═══ 10. S6：新增 PT_LOAD，现有段一个字节不改（2026-12-10）═══')
# S6 的全部价值就在这一条：**现有 PT_LOAD 的 p_filesz 不变**。
#   · p_filesz 不变 → BSS 起始地址不变（BSS = p_vaddr + p_filesz）
#   · BSS 不变 → .text 里的 adrp 全部继续有效 → 不需要改 15066 条指令
#   · 也就不需要修重定位
# 所以判据不是「体积变了」，而是「原有段的几何完全一致」。
raw_s6 = build_elf(True, needed=('libc.so',), bss_size=_BSS, with_note=True)
out_s6, how_s6 = M.inject(raw_s6, 'libnc.so')
e_o, e_n = M.Elf(raw_s6), M.Elf(out_s6)

check('走了 S6 策略', 'S6' in how_s6, how_s6)
check('DT_NEEDED 生效', 'libnc.so' in e_n.needed())

# ① 原有 LOAD 的 (off, va, fsz, msz) 必须逐条一致
_o_lo = [(L['off'], L['va'], L['fsz'], L['msz']) for L in e_o.loads()]
_n_lo = [(L['off'], L['va'], L['fsz'], L['msz']) for L in e_n.loads()]
check('原有 PT_LOAD 几何完全不变（BSS 零位移）',
      _o_lo == _n_lo[:len(_o_lo)],
      f'{len(_o_lo)} 条原有 LOAD 有差异')

# ② 新增的 LOAD 恰好一条，且不与任何原有 LOAD 重叠
check('新增了 1 条 PT_LOAD', len(_n_lo) == len(_o_lo) + 1,
      f'{len(_o_lo)} → {len(_n_lo)}')
_new = _n_lo[len(_o_lo)]
_ov = [L for L in _o_lo
       if not (_new[1] + _new[3] <= L[1] or L[1] + L[3] <= _new[1])]
check('新 LOAD 的虚拟区间不与原有 LOAD 重叠', not _ov, f'重叠 {len(_ov)} 条')

# ③ 新 LOAD 的 off/vaddr 必须同余 mod 页（否则 loader mmap 出来的地址会错位）
check('新 LOAD 的 p_offset ≡ p_vaddr (mod 4096)',
      _new[0] % 4096 == _new[1] % 4096,
      f'off%4096={_new[0] % 4096} va%4096={_new[1] % 4096}')

# ④ BSS 区间不变（S6 的核心承诺，与 S5 相反）
check('BSS 起止地址完全不变',
      (_o_lo[-1][1] + _o_lo[-1][2]) == (_n_lo[len(_o_lo) - 1][1] + _n_lo[len(_o_lo) - 1][2]))

# ⑤ 新 dynstr 里的名字可被 DT_NEEDED 取到（linker 就是这么读的）
_dyn = {t: v for _, t, v in e_n.dyn_entries() if t != M.DT_NULL}
_str = e_n.dynstr()
check('DT_NEEDED 的偏移能在新 .dynstr 里读到 libnc.so',
      _str[_dyn[M.DT_NEEDED]:].split(b'\0')[0] == b'libnc.so',
      f"读到 {_str[_dyn[M.DT_NEEDED]:][:20]!r}")
check('DT_STRSZ 覆盖了新名字',
      _dyn[M.DT_STRSZ] >= _dyn[M.DT_NEEDED] + 9,
      f'STRSZ={_dyn[M.DT_STRSZ]} NEEDED={_dyn[M.DT_NEEDED]}')

# ⑥ 原有 NEEDED 不能丢
check('原有 DT_NEEDED（libc.so）保留', 'libc.so' in e_n.needed(), str(e_n.needed()))

# ⑦ 幂等：再注入一次不应重复加
_out2, how2 = M.inject(out_s6, 'libnc.so')
check('S6 产物再注入是幂等的', 'S1' in how2, how2)

# ⑧ 牺牲的 PT_NOTE 确实被复用成 LOAD（不是凭空多出一条）
check('牺牲的槽位来自 PT_NOTE',
      sum(1 for L in e_n.segments() if L['type'] == 4) <
      sum(1 for L in e_o.segments() if L['type'] == 4),
      'PT_NOTE 数量没减少')

# ⑨ PT_DYNAMIC 必须指向【新表】（linker 只认程序头，不读段头）
#    反向验证过：把 PT_DYNAMIC 的 p_offset 写回旧值，上面所有断言仍全绿 ——
#    因为 dyn_entries() 优先读 .dynamic 段头。但真机 linker 读的是 PT_DYNAMIC。
def _dyn_via_phdr(data):
    """按 PT_DYNAMIC 读 dynamic 表（linker 的真实视角）。

    ⚠️ DT_NEEDED 会重复出现（tag 都是 1），所以 NEEDED 收集成 list。
    """
    e = M.Elf(data)
    seg = next((x for x in e.segments() if x['type'] == M.PT_DYNAMIC), None)
    if seg is None:
        return {}
    out = {}
    strtab = e.dynstr()
    for k in range(seg['fsz'] // e.esz):
        o = seg['off'] + k * e.esz
        if e.is64:
            t, v = struct.unpack_from('<qQ', e.d, o)
        else:
            t, v = struct.unpack_from('<iI', e.d, o)
        if t == M.DT_NULL:
            break
        if t == M.DT_NEEDED:
            out.setdefault(M.DT_NEEDED, []).append(v)
        else:
            out.setdefault(t, v)
    return out


_ph_o = _dyn_via_phdr(raw_s6)
_ph_n = _dyn_via_phdr(out_s6)
check('PT_DYNAMIC 的 STRTAB 指向新 dynstr（不是旧表）',
      _ph_n.get(M.DT_STRTAB) != _ph_o.get(M.DT_STRTAB),
      f"旧={_ph_o.get(M.DT_STRTAB)} 新={_ph_n.get(M.DT_STRTAB)}")
_ph_names = [e_n.dynstr()[v:].split(b'\0')[0].decode('ascii', 'replace')
             for v in _ph_n.get(M.DT_NEEDED, [])]
check('PT_DYNAMIC 表里能读到 libnc.so（且原有 libc.so 保留）',
      'libnc.so' in _ph_names and 'libc.so' in _ph_names,
      f'NEEDED={_ph_names}')
check('PT_DYNAMIC 的 vaddr 落在新 LOAD 区间内',
      _new[1] <= _ph_n.get(M.DT_STRTAB, 0) < _new[1] + _new[3],
      f"STRTAB={_ph_n.get(M.DT_STRTAB)} 新LOAD=[{_new[1]:x},{_new[1]+_new[3]:x})")

# ⑩ 新 LOAD 必须【严格】跳过原有 LOAD 的 BSS 末尾
#    反向验证过：把 new_va 改成 (va+0x1000)&~0xFFF 测试仍全绿 ——
#    因为合成样本太小（va=0, msz=0x690），两种算法都得 0x1000。
#    所以直接断言「新 LOAD 起点 >= 原 BSS 末尾」，不依赖样本大小。
_bss_end = _o_lo[-1][1] + _o_lo[-1][3]
check('新 LOAD 起点 >= 原最后 LOAD 的 BSS 末尾（不重叠 BSS）',
      _new[1] >= _bss_end,
      f"new_va={_new[1]:x} < bss_end={_bss_end:x}")

# ⑪ 用一个大样本再验一次：vaddr 抬到 0x400000 且 BSS 撑到跨 3 页
#    这样「只跳过 1 页」的错误实现会算错（0x401000 < bss_end=0x403000）
_big = bytearray(raw_s6)
_e_big = M.Elf(bytes(_big))
_lb = max(_e_big.loads(), key=lambda x: x['off'] + x['fsz'])
struct.pack_into('<Q', _big, _lb['hdr'] + 0x10, 0x400000)
struct.pack_into('<Q', _big, _lb['hdr'] + 0x28, _lb['msz'] + 0x2000)  # 撑大 BSS
for o, t, v in _e_big.dyn_entries():
    if t == M.DT_STRTAB:
        struct.pack_into('<Q', _big, o + 8, 0x400000 + v)
out_big, how_big = M.inject(bytes(_big), 'libnc.so')
_e_bo = M.Elf(bytes(_big))
_e_bn = M.Elf(out_big)
_lbo = max(_e_bo.loads(), key=lambda x: x['off'] + x['fsz'])
# ⚠️ 不能再用 max(va+msz) 取新段：原段把 vaddr 抬到 0x400000 后，
#    原段的 va+msz 可能比新段还大（踩过）。改为「不在原有列表里的那条」。
_orig_set = {(L['off'], L['va'], L['fsz'], L['msz']) for L in _e_bo.loads()}
_added = [L for L in _e_bn.loads()
          if (L['off'], L['va'], L['fsz'], L['msz']) not in _orig_set]
check('大地址样本：恰好新增 1 条 LOAD', len(_added) == 1, f'新增 {len(_added)} 条')
_nb = _added[0]
check('大地址样本：新 LOAD 严格跳过 BSS 末尾',
      _nb['va'] >= _lbo['va'] + _lbo['msz'],
      f"new_va={_nb['va']:x} bss_end={_lbo['va']+_lbo['msz']:x}")
check('大地址样本：原有 LOAD 几何不变',
      [(L['off'], L['va'], L['fsz'], L['msz']) for L in _e_bo.loads()] ==
      [(L['off'], L['va'], L['fsz'], L['msz']) for L in _e_bn.loads()][:len(_e_bo.loads())],
      how_big)

# ⑨ ELF32 也要走通（armv7）
raw32 = build_elf(False, needed=('libc.so',), bss_size=_BSS, with_note=True)
out32, how32 = M.inject(raw32, 'libnc.so')
check('ELF32 也能走 S6 或其它安全策略',
      'libnc.so' in M.Elf(out32).needed(), how32)
_e32o, _e32n = M.Elf(raw32), M.Elf(out32)
check('ELF32 原有 LOAD 几何也不变',
      [(L['off'], L['va'], L['fsz'], L['msz']) for L in _e32o.loads()] ==
      [(L['off'], L['va'], L['fsz'], L['msz']) for L in _e32n.loads()][:len(_e32o.loads())],
      how32)

print('\n═══ 14. 程序头不能越界写（2026-12-11 真机 EH_FRAME 被毁）═══')
# ⚠️ 真机事故：libjnidispatch.so 注入后 dlopen 直接失败。
# 根因：写 p_align 时用了 struct.pack_into('<QQ', d, h + 0x30, 0x1000, 0x1000)
#       —— 一次写 16 字节，但 ELF64 Phdr 是 56 字节（0x38），
#       p_align 在 0x30 只占 8 字节，于是 0x38..0x3f 溢出到
#       **下一个程序头槽的 p_type**，把 EH_FRAME(0x6474e550) 覆盖成 0x1000。
#       libjnidispatch 是 JNA 的 C++ FFI 库，异常展开表失效 → dlopen 失败。
# 判据：产物里所有非「牺牲槽 / PT_DYNAMIC」的程序头，字段必须逐字节不变。
_SRC = build_elf(True, needed=('libc.so',), bss_size=_BSS, with_note=True)
_OUT, _ = M.inject(_SRC, 'libnc.so')
_e1, _e2 = M.Elf(_SRC), M.Elf(_OUT)
_s1 = _e1.segments()
_s2 = _e2.segments()
check('段数不变', len(_s1) == len(_s2), f'{len(_s1)} vs {len(_s2)}')
_changed = [i for i in range(len(_s1)) if _s1[i]['type'] != _s2[i]['type']]
check('恰好 1 个槽被改类型（NOTE/NULL → LOAD）', len(_changed) == 1, str(_changed))
if len(_changed) == 1:
    _ci = _changed[0]
    check('牺牲的是 NOTE 或 NULL',
          _s1[_ci]['type'] in (0, 4), hex(_s1[_ci]['type']))
    check('改成了 LOAD', _s2[_ci]['type'] == 1, hex(_s2[_ci]['type']))
    # 其它槽的每个字段都不许变（PT_DYNAMIC 除外：它要指向新表）
    _bad = []
    for _j in range(len(_s1)):
        if _j == _ci or _s1[_j]['type'] == 2:
            continue
        for _k in ('type', 'flags', 'off', 'va', 'fsz', 'msz'):
            if _s1[_j][_k] != _s2[_j][_k]:
                _bad.append(f"槽{_j}.{_k}: {_s1[_j][_k]}→{_s2[_j][_k]}")
    check('其它程序头字段逐字节不变（含 p_align 不越界）', not _bad, '; '.join(_bad[:3]))

print('\n═══ 15. p_align 必须写 8 字节且不越界（专项回归）═══')
# 直接验证：产物所有程序头的字节宽度都等于 e_phentsize
_PH = _e2.phoff
_PES = _e2.phentsize
_NUM = _e2.phnum
# 最后一个槽之后的字节不应被写（除非是文件尾追加的数据区）
_last = _PH + _NUM * _PES
check('程序头表末尾之后不是被 p_align 覆盖的 0x1000',
      not (_OUT[_last:_last + 8] == b'\x00\x10\x00\x00\x00\x00\x00\x00'),
      _OUT[_last:_last + 8].hex())

print('\n═══ 16. Rust 解析核心 (injectneeded) ═══')
# 2026-12-19：读 ELF 的那部分（Elf 类）有 Rust 版（scripts/repack/injectneeded/）。
# 判据三条：
#   a) Rust 后端真的在用（BACKEND == 'rust'）—— 没编出来不算失败，但**必须说出来**
#      （AGENTS §2.2：skip 的测试 = 没有这个测试 → 所以这里要显式 skip 并念出来）
#   b) Rust 与纯 Python 两条路径的 inject() 输出**逐字节一致**
#   c) Rust 侧的按字段名写（set_field）真的生效（p_align 不能写超长）
_IN = getattr(M, '_IN', None)
if _IN is None or getattr(_IN, 'BACKEND', None) != 'rust':
    print('  ⏭️ 跳过 T16：libinjectneeded.so 未编出（走纯 Python）—— '
          '跑 bash scripts/repack/build-injectneeded.sh')
else:
    _keep = M._IN
    _raw = build_elf(True, needed=('libc.so', 'liblog.so'))
    _o1, _h1 = M.inject(_raw, 'libnc.so')
    M._IN = None
    _o2, _h2 = M.inject(_raw, 'libnc.so')
    M._IN = _keep
    check('T16a Rust 与纯 Python 的 inject() 逐字节一致', _o1 == _o2,
          f'{len(_o1)} vs {len(_o2)}')
    check('T16b 策略描述也一致', _h1 == _h2, f'{_h1!r} vs {_h2!r}')

    # T16c: 按字段名写 —— p_align 只能写 8 字节（不能溢到下一个程序头槽）
    _e_rs = M.Elf(_raw)._rs
    _ph0 = _e_rs.segments()[0]['hdr']
    _before = _e_rs.get_ph_field(_ph0, _IN.F_P_ALIGN)
    _e_rs.set_ph_field(_ph0, _IN.F_P_ALIGN, 0x1000)
    check('T16c set_ph_field(p_align) 生效', _e_rs.get_ph_field(_ph0, _IN.F_P_ALIGN) == 0x1000,
          f'before={_before}')

    # T16d: 未知字段名要**拒绝**（-2），不是静默写错位置
    try:
        _e_rs.set_ph_field(_ph0, 9999, 1)
        check('T16d 未知字段名必须拒绝', False, '没有抛异常')
    except _IN.ElfErr as _exc:
        check('T16d 未知字段名必须拒绝', '未知' in str(_exc), str(_exc))

    # T16e: 有界写 —— 越界必须抛，不是静默短写
    try:
        _e_rs.write(10 ** 9, b'x')
        check('T16e write 越界必须抛', False, '没有抛异常')
    except _IN.ElfErr:
        check('T16e write 越界必须抛', True)

print('\n═══ 17. DT_NEEDED 不许写「包里不存在的名字」（S0 那个 bug 的回归）═══')
# 2026-12-19：S0 分支把 DT_NEEDED 写成 `a.so`（5 字节，正好塞进 .dynstr 里
# 'LIBC' 的空槽），但 APK 里只有 libnc.so → 真机 `library "a.so" not found`。
# 现在 S0 已下线（原来走 S0 的 so 走 S6）。
#
# 判据：inject() 的产物，其 needed() 里除了系统库，**必须都是传入的 name**。
_SYS = {'libc.so', 'libm.so', 'libdl.so', 'liblog.so',
        'libandroid.so', 'libstdc++.so'}
for _is64 in (True, False):
    # ⚠️ 必须 unused_libc=True —— 否则合成 ELF 没有 5 字节空槽、S0 根本不触发，
    #    这条断言就成了恒真（反向验证时发现的）。
    _raw = build_elf(_is64, needed=('libc.so',), bss_size=0, unused_libc=True)
    _out, _how = M.inject(_raw, 'libnc.so')
    _need = M.Elf(_out).needed()
    _bad = [n for n in _need if n not in _SYS and n != 'libnc.so']
    check(f'T17 {"ELF64" if _is64 else "ELF32"} DT_NEEDED 只写 libnc.so（不写 a.so 之类）',
          not _bad, f'多出 {_bad}')
    check(f'T17 {"ELF64" if _is64 else "ELF32"} 产物里 libnc.so 在 needed 里',
          'libnc.so' in _need, str(_need))
# 反向：S0 那个函数还在（保留作史料），但 inject() 不该再调它
check('T17c inject() 不再走 S0（策略描述里没有 "S0"）',
      'S0' not in _how, _how)

print('\n═══ 18. 并行批量注入（D8-3；顺序/确定性/原子写/权限）═══')
# D8-3：protect.sh 一次传 41 个 so（~90MB）。原实现串行读/改/写；
# 现改 multiprocessing（Pool.map 保序），子进程只回传文本行、原地写文件。
_old_j = os.environ.pop('INJECT_NEEDED_JOBS', None)
try:
    _cpu = os.cpu_count() or 1
    check('T18a _job_workers 默认 min(n, cpu, 4)',
          M._job_workers(10) == min(10, _cpu, 4), str(M._job_workers(10)))
    os.environ['INJECT_NEEDED_JOBS'] = '2'
    check('T18b INJECT_NEEDED_JOBS 可覆盖', M._job_workers(10) == 2,
          str(M._job_workers(10)))
    os.environ['INJECT_NEEDED_JOBS'] = '999'
    check('T18c 并行度上限 8', M._job_workers(10) == 8, str(M._job_workers(10)))
    os.environ['INJECT_NEEDED_JOBS'] = '0'
    check('T18d n=1 时并行度 1', M._job_workers(1) == 1, str(M._job_workers(1)))
finally:
    if _old_j is not None:
        os.environ['INJECT_NEEDED_JOBS'] = _old_j
    else:
        os.environ.pop('INJECT_NEEDED_JOBS', None)


def _run_cli(d, workers, targets):
    env = dict(os.environ)
    env['INJECT_NEEDED_JOBS'] = str(workers)
    return subprocess.run([sys.executable, TARGET, 'libnc.so', *targets],
                          capture_output=True, text=True, env=env)


def _build_batch(d):
    src = build_elf(True, needed=('libc.so',))
    paths = []
    for i in range(6):
        p = os.path.join(d, f'lib{i}.so')
        open(p, 'wb').write(src)
        os.chmod(p, 0o640)
        paths.append(p)
    bad = os.path.join(d, 'bad.so')
    open(bad, 'wb').write(b'not an elf at all')
    selfdep = os.path.join(d, 'selfdep.so')
    open(selfdep, 'wb').write(build_elf(True, needed=('libc.so',), soname='libnc.so'))
    # 乱序传参：并行完成顺序不可预测，输出必须按入参顺序回放
    order = [paths[2], bad, paths[0], selfdep, paths[1], paths[3], paths[4], paths[5]]
    return order, paths, bad, selfdep


with tempfile.TemporaryDirectory() as d1, tempfile.TemporaryDirectory() as d2:
    o1, good1, bad1, self1 = _build_batch(d1)
    o2, good2, bad2, self2 = _build_batch(d2)
    r1 = _run_cli(d1, 1, o1)
    r2 = _run_cli(d2, 4, o2)
    check('T18e 单线程/并行退出码一致（含坏 so + 自依赖 → rc=1）',
          r1.returncode == r2.returncode == 1,
          f'{r1.returncode} vs {r2.returncode}')

    def _norm(s, d):
        return s.replace(d, '<D>')

    check('T18f stdout 逐行一致且按入参顺序（并行不乱序）',
          _norm(r1.stdout, d1) == _norm(r2.stdout, d2),
          f'seq={_norm(r1.stdout, d1)[:120]!r} par={_norm(r2.stdout, d2)[:120]!r}')
    _out_paths = [ln.split(': ', 1)[0].split()[-1] for ln in r2.stdout.splitlines()]
    _exp = [p for p in o2 if p not in (bad2, self2)]
    check('T18g 并行 stdout 顺序 == 入参顺序（跳过 stderr 的坏 so）',
          _out_paths == _exp, f'got={_out_paths} exp={_exp}')
    check('T18h 坏 so + 自依赖走 stderr/rc=1，其余 good 全部注入成功',
          '❌' in r2.stderr and 'selfdep.so' in r2.stderr
          and all('libnc.so' in M.Elf(open(p, 'rb').read()).needed() for p in _exp),
          r2.stderr.strip()[:160])

    # 拒绝注入（adrp→BSS 那条）必须是 ⏭️ 且不计 rc（「拒绝注入」是预期行为）
    _p_skip = os.path.join(d2, 'skip.so')
    open(_p_skip, 'wb').write(b'x')
    _orig_inject = M.inject
    try:
        M.inject = lambda raw, name: (_ for _ in ()).throw(M.ElfError('拒绝注入：测试'))
        _r_skip = M._process_one((_p_skip, 'libnc.so', None))
    finally:
        M.inject = _orig_inject
    check('T18i 拒绝注入 → ⏭️ 且 rc 增量 0',
          _r_skip == (f'  ⏭️  {_p_skip}: 拒绝注入：测试', None, 0), str(_r_skip))

    _bytes_same = all(
        open(os.path.join(d1, os.path.basename(p)), 'rb').read() ==
        open(os.path.join(d2, os.path.basename(p)), 'rb').read()
        for p in o1)
    check('T18j 并行与串行产物逐字节一致', _bytes_same)
    _modes = [os.stat(p).st_mode & 0o777 for p in good2]
    check('T18k 原子写保留原文件权限位（0640）', all(m == 0o640 for m in _modes), str(_modes))
    _left = [n for n in os.listdir(d2) if n.startswith('.inject-needed.')]
    check('T18l 不残留临时文件', not _left, str(_left))
    check('T18m 坏文件/自依赖文件未被改写',
          open(bad2, 'rb').read() == b'not an elf at all'
          and open(self2, 'rb').read() == open(self1, 'rb').read())

    # 幂等：并行再跑一次（不含坏文件）→ 全 ⏭️ 且 rc=0、字节不变
    _ok_targets = [p for p in o2 if p not in (bad2, self2)]
    _snap = {p: open(p, 'rb').read() for p in _ok_targets}
    r3 = _run_cli(d2, 4, _ok_targets)
    check('T18n 并行幂等：第二次全部 ⏭️ 且 rc=0',
          r3.returncode == 0 and '✅' not in r3.stdout,
          f'rc={r3.returncode} out={r3.stdout[:120]!r}')
    check('T18o 并行幂等：产物字节不变',
          all(open(p, 'rb').read() == _snap[p] for p in _ok_targets))

print(f'\n{"─" * 50}\n通过 {_pass}，失败 {_fail}')
sys.exit(0 if _fail == 0 else 1)
