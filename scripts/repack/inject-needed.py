#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""inject-needed.py — 给已编译好的 .so 追加 DT_NEEDED（ELF32/ELF64 通用）

用途：隐藏「加载 so」这个动作。业务 dex 里不出现 loadLibrary("nc")，
改由 linker 在加载业务 so 时按 DT_NEEDED 自动带起 libnc.so。

═══════════════════════════════════════════════════════════════════════
为什么不用 patchelf
═══════════════════════════════════════════════════════════════════════
patchelf --add-needed 原地扩容 .dynstr，于是把后面所有段整体重排、重新对齐。
实测（样本包 6 个 so）：

    libandroidx.graphics.path.so    9,952 → 68,009   +583%
    libxcrash.so                   75,848 → 134,417  +77%
    libxcrash_dumper.so           109,952 → 134,057  +21%

10 KB 的 so 涨 583% 不可接受；更麻烦的是段重排会破坏
extractNativeLibs=false 时的 4 KB 页映射前提。

═══════════════════════════════════════════════════════════════════════
策略（按优先级，逐个降级 —— 越靠前文件长得越少）
═══════════════════════════════════════════════════════════════════════
  S1 复用已有字符串
      目标名已在 .dynstr 里（如业务 so 本来就 NEEDED 了 libnc.so）→ 直接返回
  S2 原地写 .dynstr 尾部空隙
      空隙 ≥ len(name)+1 → 写进去，再用 .dynamic 里的空 DT_NULL 槽
      文件大小完全不变
  S3 追加到文件尾（保底）
      新 .dynstr + 新 .dynamic 追加，改 PT_DYNAMIC / 最后一个 PT_LOAD /
      段头。实测只涨 452~1,416 B

───────────────────────────────────────────────────────────────────────
⚠️ 三条硬约束（踩过才知道）
───────────────────────────────────────────────────────────────────────
  ① 只能往「被 PT_LOAD 覆盖的区间」里写
     段间空隙有的落在两条 LOAD 之间（运行期不映射），写进去等于没写。
     本脚本所有候选位置都先过 p_load_covers() 校验。
  ② 不碰 .text / .rodata / .symtab / .rela.* / .eh_frame*
     改了会让 so 加载失败、符号解析断掉或异常展开崩。
  ③ 大 so 里 .dynamic 常有多个 DT_NULL 槽（实测 dumper 有 5 个、
     xcrash 有 6 个）—— 直接用空槽，不需要搬 .dynamic。

═══════════════════════════════════════════════════════════════════════
用法
═══════════════════════════════════════════════════════════════════════
    inject-needed.py <needed-name> <so> [更多 so...]
    inject-needed.py --check <so> [更多 so...]     # 只打印当前 NEEDED
    inject-needed.py --dry-run <name> <so>...      # 只报会走哪个策略

退出码：0 = 全部成功或已是目标状态；1 = 有 so 失败
"""
import struct
import sys

# DT_*
DT_NULL, DT_NEEDED, DT_STRTAB, DT_STRSZ = 0, 1, 5, 10
DT_SONAME = 14
PT_LOAD, PT_DYNAMIC = 1, 2
# 段类型（SHT_*）—— 段名被抹掉的 so 只能靠它认段
SHT_STRTAB, SHT_DYNAMIC = 3, 6


class ElfError(Exception):
    pass


class Elf:
    """最小 ELF 解析器 —— 只取注入需要的字段。不支持大端。"""

    def __init__(self, data: bytes):
        if len(data) < 64 or data[:4] != b'\x7fELF':
            raise ElfError('不是 ELF 文件')
        self.is64 = data[4] == 2
        if data[5] != 1:
            raise ElfError('只支持小端 ELF')
        self.d = bytearray(data)
        try:
            if self.is64:
                self.phoff, self.shoff = struct.unpack_from('<QQ', data, 0x20)
                (self.phentsize, self.phnum, self.shentsize,
                 self.shnum, self.shstrndx) = struct.unpack_from('<HHHHH', data, 0x36)
                self.esz = 16
            else:
                self.phoff = struct.unpack_from('<I', data, 0x1c)[0]
                self.shoff = struct.unpack_from('<I', data, 0x20)[0]
                (self.phentsize, self.phnum, self.shentsize,
                 self.shnum, self.shstrndx) = struct.unpack_from('<HHHHH', data, 0x2a)
                self.esz = 8
        except struct.error:
            raise ElfError('ELF 头被截断（文件不完整）')
        if self.shoff == 0 or self.shnum == 0:
            raise ElfError('没有段头表（被 strip 过或畸形）')
        if self.shoff + self.shnum * self.shentsize > len(data):
            raise ElfError(f'段头表越界：需要 {self.shoff + self.shnum * self.shentsize} B，'
                           f'文件只有 {len(data)} B')
        if self.phnum and self.phoff + self.phnum * self.phentsize > len(data):
            raise ElfError('程序头表越界（文件不完整）')
        self._secs = []
        self._read_sections()

    # ── 段头表 ────────────────────────────────────────────────────
    def _read_sections(self):
        d, self.sec = self.d, {}
        if not (0 < self.shstrndx < self.shnum):
            raise ElfError(f'shstrndx 非法 ({self.shstrndx})')
        o = self.shoff + self.shstrndx * self.shentsize
        shstr_off = (struct.unpack_from('<Q', d, o + 0x18)[0] if self.is64
                     else struct.unpack_from('<I', d, o + 0x10)[0])
        if shstr_off >= len(d):
            raise ElfError('shstrtab 越界')
        for i in range(self.shnum):
            o = self.shoff + i * self.shentsize
            if o + self.shentsize > len(d):
                raise ElfError(f'段头表第 {i} 项越界（文件被截断？）')
            nmoff = struct.unpack_from('<I', d, o)[0]
            e = d.find(b'\0', shstr_off + nmoff)
            if e < 0:
                continue
            nm = (d[shstr_off + nmoff:e].decode('ascii', 'replace')
                  if e >= 0 and nmoff < len(d) - shstr_off else '')
            typ = struct.unpack_from('<I', d, o + 0x04)[0]
            if self.is64:
                addr = struct.unpack_from('<Q', d, o + 0x10)[0]
                off = struct.unpack_from('<Q', d, o + 0x18)[0]
                size = struct.unpack_from('<Q', d, o + 0x20)[0]
            else:
                addr = struct.unpack_from('<I', d, o + 0x0c)[0]
                off = struct.unpack_from('<I', d, o + 0x10)[0]
                size = struct.unpack_from('<I', d, o + 0x14)[0]
            # SHT_NOBITS(8) 在文件里没有内容
            entry = dict(hdr=o, type=typ, addr=addr, off=off, size=size,
                         has_data=(typ != 8 and size > 0), name=nm)
            self._secs.append(entry)
            if nm:
                # ⚠️ 名字为空时【绝不能】用空串当键：加固壳 so 的段名被
                # 全部抹零，用 '' 当键会让 25 个段互相覆盖成 1 个（实测踩过）。
                self.sec[nm] = entry

    def sec_by_type(self, sh_type: int):
        """按段类型找，不依赖名字。

        ⚠️ 必须支持这条路：加固壳 so 常把段头表的 name 全部置 0
        （实测样本：libsupport.so / libSecShell.so 等 12 个真实 so，
        段名全空，readelf -S 读不出任何名字）。这类 so 的 PT_DYNAMIC
        和 .dynamic/.dynstr 内容完好，只是名字被抹掉 —— 照样能注入。
        """
        for s in self._secs:
            if s['type'] == sh_type and s['has_data']:
                return s
        return None

    # ── 程序头表 ──────────────────────────────────────────────────
    def segments(self):
        d, out = self.d, []
        for i in range(self.phnum):
            o = self.phoff + i * self.phentsize
            if o + self.phentsize > len(d):
                raise ElfError(f'程序头表第 {i} 项越界')
            p_type = struct.unpack_from('<I', d, o)[0]
            if self.is64:
                p_flags = struct.unpack_from('<I', d, o + 0x04)[0]
                p_off = struct.unpack_from('<Q', d, o + 0x08)[0]
                p_va = struct.unpack_from('<Q', d, o + 0x10)[0]
                p_fsz = struct.unpack_from('<Q', d, o + 0x20)[0]
                p_msz = struct.unpack_from('<Q', d, o + 0x28)[0]
            else:
                p_off = struct.unpack_from('<I', d, o + 0x04)[0]
                p_va = struct.unpack_from('<I', d, o + 0x08)[0]
                p_flags = struct.unpack_from('<I', d, o + 0x18)[0]
                p_fsz = struct.unpack_from('<I', d, o + 0x10)[0]
                p_msz = struct.unpack_from('<I', d, o + 0x14)[0]
            out.append(dict(i=i, hdr=o, type=p_type, flags=p_flags, off=p_off,
                            va=p_va, fsz=p_fsz, msz=p_msz))
        return out

    def loads(self):
        return [s for s in self.segments() if s['type'] == PT_LOAD]

    def load_covers(self, offset: int, length: int = 1) -> bool:
        """区间 [offset, offset+length) 是否被某条 PT_LOAD 的文件范围覆盖。
        ⚠️ 必须过这一关 —— 段间空隙可能落在两条 LOAD 之间，运行期不映射。"""
        end = offset + length
        for s in self.loads():
            if s['off'] <= offset and end <= s['off'] + s['fsz']:
                return True
        return False

    def dynstr_info(self):
        """返回 .dynstr 的 {off, size, hdr} —— 名字可用走段表，否则靠 DT_STRTAB。

        段名被抹掉的加固 so（实测 12 个真实样本）只能靠 DT_STRTAB 反查。
        """
        sec = self.sec.get('.dynstr')
        if sec is not None:
            return sec
        info = {t: v for _, t, v in self.dyn_entries() if t in (DT_STRTAB, DT_STRSZ)}
        if DT_STRTAB not in info or DT_STRSZ not in info:
            raise ElfError('没有 .dynstr 段，且 DT_STRTAB/DT_STRSZ 不全'
                           '（该 so 的字符串表被剥离/加密，静态注入不可行）')
        return dict(off=self.offset_of(info[DT_STRTAB]), size=info[DT_STRSZ],
                    hdr=None, type=SHT_STRTAB, addr=info[DT_STRTAB], has_data=True)

    def next_data_start(self, tail: int) -> int:
        """`tail` 之后第一个"有内容的东西"的起始偏移。

        用途：算 .dynstr 后面的真实空隙。候选有三种，取最小：
          ① 段头表起点（它本身在文件尾，也可能夹在中间）
          ② 程序头表起点
          ③ 文件里的其它段的起点
        ⚠️ 不能用"下一个段的 off"就完事：段名被抹掉的加固 so，段表里
        一堆 name_off=0 的段落，有的 off 字段是 0 或异常值，直接取 min
        会算出 700 万字节的假空隙（实测踩过）。
        """
        cands = [len(self.d)]
        if self.shoff:
            cands.append(self.shoff)
        if self.phoff:
            cands.append(self.phoff)
        for s in self._secs:
            if s['has_data'] and s['off'] > tail:
                cands.append(s['off'])
        for s in self.loads():
            if s['off'] > tail:
                cands.append(s['off'])
        return min(cands)

    def offset_of(self, vaddr: int) -> int:
        """虚拟地址 → 文件偏移（DT_STRTAB 用的是虚址）。"""
        for s in self.loads():
            if s['va'] <= vaddr < s['va'] + max(s['fsz'], 1):
                return s['off'] + (vaddr - s['va'])
        raise ElfError(f'虚址 0x{vaddr:x} 不在任何 PT_LOAD 内')

    def vaddr_of(self, offset: int) -> int:
        """文件偏移 → 虚拟地址（要求该偏移落在某条 LOAD 内）。"""
        for s in self.loads():
            if s['off'] <= offset < s['off'] + max(s['fsz'], 1):
                return s['va'] + (offset - s['off'])
        raise ElfError(f'偏移 0x{offset:x} 不在任何 PT_LOAD 内')

    # ── .dynamic ──────────────────────────────────────────────────
    def dyn_entries(self):
        """[(文件偏移, tag, val)]，含 DT_NULL。

        段名可用时走 .dynamic 段；名字被抹掉时回落到 SHT_DYNAMIC 类型；
        再不行走 PT_DYNAMIC（linker 只认程序头，所以这条永远可用）。
        """
        sec = self.sec.get('.dynamic') or self.sec_by_type(SHT_DYNAMIC)
        if sec is None:
            seg = next((s for s in self.segments() if s['type'] == PT_DYNAMIC), None)
            if seg is None:
                raise ElfError('没有 .dynamic / PT_DYNAMIC（这不是可加载的 so）')
            sec = dict(off=seg['off'], size=seg['fsz'], hdr=None, type=SHT_DYNAMIC,
                       addr=seg['va'], has_data=True)
        out = []
        for k in range(sec['size'] // self.esz):
            o = sec['off'] + k * self.esz
            if self.is64:
                t, v = struct.unpack_from('<qQ', self.d, o)
            else:
                t, v = struct.unpack_from('<iI', self.d, o)
            out.append((o, t, v))
        return out

    def dynstr(self) -> bytes:
        """返回 .dynstr 内容。

        ⚠️ 长度优先取 DT_STRSZ（链接器实际依据），不是段头 size。
        踩过的坑：S2 原地追加字符串后只改了 DT_STRSZ，段头 size 未变
        （S2 刻意不改段头，避免动更多字节）。此时若按段头 size 截断，
        新加的字符串读不到 → needed() 返回空串 → 幂等判据失效，重复注入。
        """
        # 名字可用走 .dynstr；被抹掉时用 DT_STRTAB 从 .dynamic 反查
        sec = self.sec.get('.dynstr')
        if sec is None:
            strtab_va = strsz = None
            for _, t, v in self.dyn_entries():
                if t == DT_STRTAB:
                    strtab_va = v
                elif t == DT_STRSZ:
                    strsz = v
            if strtab_va is None or strsz is None:
                raise ElfError('没有 .dynstr 段，且 DT_STRTAB/DT_STRSZ 不全')
            off = self.offset_of(strtab_va)
            sec = dict(off=off, size=strsz, hdr=None, type=SHT_STRTAB,
                       addr=strtab_va, has_data=True)
        size = sec['size']
        for _, t, v in self.dyn_entries():
            if t == DT_STRSZ:
                size = min(sec['size'], v) if v else sec['size']
                break
        end = min(sec['off'] + size, len(self.d))
        return bytes(self.d[sec['off']:end])

    def needed(self):
        ds = self.dynstr()
        out = []
        for _, t, v in self.dyn_entries():
            if t == DT_NEEDED:
                e = ds.find(b'\0', v)
                out.append(ds[v:e if e >= 0 else len(ds)].decode('ascii', 'replace'))
        return out

    # ── 空隙 ──────────────────────────────────────────────────────
    def gaps(self, min_len: int = 2):
        """段间空隙 [(起始偏移, 长度)]，只保留被 PT_LOAD 覆盖的。
        按长度降序 —— 调用方优先用大空隙。"""
        real = sorted(((s['name'] or f'#{i}', s) for i, s in enumerate(self._secs)
                       if s['has_data']), key=lambda x: x[1]['off'])
        out = []
        for i in range(len(real) - 1):
            nm, a = real[i]
            nm2, b = real[i + 1]
            g0 = a['off'] + a['size']
            g1 = b['off']
            if g1 - g0 < min_len:
                continue
            if not self.load_covers(g0, g1 - g0):
                continue                       # 落在 LOAD 之外 → 放弃
            out.append((g0, g1 - g0, f'{nm}→{nm2}'))
        out.sort(key=lambda x: -x[1])
        return out


# ══════════════════════════════════════════════════════════════════
# 注入
# ══════════════════════════════════════════════════════════════════
def _set_dyn_entry(e, off, tag, val):
    if e.is64:
        struct.pack_into('<qQ', e.d, off, tag, val)
    else:
        struct.pack_into('<iI', e.d, off, tag, val)


def inject(data: bytes, name: str):
    """返回 (新内容, 策略说明)。已含目标 DT_NEEDED 时返回原内容。"""
    e = Elf(data)
    if name in e.needed():
        return data, 'S1 已有（跳过）'

    # ⚠️ 自依赖防线（实测踩过）：把 libnc.so 自己传进来时，若名与自己的
    # DT_SONAME 相同就会变成「自己 NEEDED 自己」。bionic 实测能加载
    # （soinfo 已被 linker 记在 g_soinfo_handles_map 里，第二次按名字取到
    # 自己，不重复映射），但这是未定义行为，别的 linker / 别的 Android 版本
    # 未必容忍 —— 而我们的 so 要覆盖整个产品线，不能赌。
    # 两种情形都拒绝：① 名 == 自身 SONAME；② 文件本身就是这个名字。
    ds_names = []
    for _, t, v in e.dyn_entries():
        if t == 14:                                    # DT_SONAME
            raw = e.dynstr()
            z = raw.find(b'\0', v)
            ds_names.append(raw[v:z].decode('ascii', 'replace'))
    if name in ds_names:
        raise ElfError(f'拒绝自依赖：本 so 的 DT_SONAME 就是 {name}')

    ds = e.dynstr_info()          # 段名被抹掉时也能拿到 off/size
    raw_name = name.encode('ascii') + b'\0'
    ents = e.dyn_entries()
    nulls = [o for o, t, _ in ents if t == DT_NULL]

    # ── S2 已下线（2026-12-09）─────────────────────────────────
    # 原本想「原地写 .dynstr 尾部空隙」做到文件大小不变，但实测不可行：
    #   · bionic linker 用【段头 sh_size】做 strtab 上界校验，只改 DT_STRSZ
    #     不改段头 → "get_string CHECK 'index < strtab_size_' failed"
    #   · 改段头也没能通过：dlopen 报
    #     "has invalid shdr offset/size"（段头表本身不在任何 PT_LOAD 内，
    #     动它牵动 p_filesz / 段表一致性，风险远大于收益）
    #   · 且 8 个样本 so 里只有 1 个（arm64 libxcrash.so，尾隙 198B）够放
    #     "libnc.so\0"，其余尾隙 1~5B —— 通用性太差
    # 结论：直接走 S3。文件涨 452~1,416 B，可接受，换来的是「任何 so 都能处理」。


    # ── S3：追加到文件尾 ────────────────────────────────────────
    loads = e.loads()
    if not loads:
        raise ElfError('没有 PT_LOAD')
    last = max(loads, key=lambda s: s['off'] + s['fsz'])
    bias = last['va'] - last['off']
    dyn_seg = next((s for s in e.segments() if s['type'] == PT_DYNAMIC), None)
    if dyn_seg is None:
        raise ElfError('没有 PT_DYNAMIC')

    d = e.d
    old_str = e.dynstr()
    new_str = old_str + raw_name
    add_off = len(old_str)

    new_str_off = (len(d) + 7) & ~7
    d.extend(b'\0' * (new_str_off - len(d)))
    d.extend(new_str)
    new_str_va = new_str_off + bias

    fixed = []
    for _, t, v in ents:
        if t == DT_NULL:
            continue
        if t == DT_STRTAB:
            v = new_str_va
        elif t == DT_STRSZ:
            v = len(new_str)
        fixed.append((t, v))
    fixed.append((DT_NEEDED, add_off))
    fixed.append((DT_NULL, 0))

    new_dy_off = (len(d) + 15) & ~15
    d.extend(b'\0' * (new_dy_off - len(d)))
    for t, v in fixed:
        if e.is64:
            d.extend(struct.pack('<qQ', t, v))
        else:
            d.extend(struct.pack('<iI', t, v))
    new_dy_va = new_dy_off + bias
    new_dy_sz = len(fixed) * e.esz

    h = dyn_seg['hdr']
    if e.is64:
        struct.pack_into('<Q', d, h + 0x08, new_dy_off)
        struct.pack_into('<Q', d, h + 0x10, new_dy_va)
        struct.pack_into('<Q', d, h + 0x20, new_dy_sz)
        struct.pack_into('<Q', d, h + 0x28, new_dy_sz)
    else:
        struct.pack_into('<I', d, h + 0x04, new_dy_off)
        struct.pack_into('<I', d, h + 0x08, new_dy_va)
        struct.pack_into('<I', d, h + 0x10, new_dy_sz)
        struct.pack_into('<I', d, h + 0x14, new_dy_sz)

    end = len(d)
    new_fsz = end - last['off']
    new_msz = max(last['msz'], new_fsz)
    if e.is64:
        struct.pack_into('<Q', d, last['hdr'] + 0x20, new_fsz)
        struct.pack_into('<Q', d, last['hdr'] + 0x28, new_msz)
    else:
        struct.pack_into('<I', d, last['hdr'] + 0x10, new_fsz)
        struct.pack_into('<I', d, last['hdr'] + 0x14, new_msz)

    # 段头同步（只影响 readelf 显示，运行期不读段表）
    #
    # ⚠️ 只同步"段头与程序头本来就一致"的段。加固壳 so 里段表常被做手脚
    # （名字抹零、SHT_DYNAMIC 的 off 与 PT_DYNAMIC 不一致），此时若强行同步
    # 会制造出 "section header and PT_DYNAMIC program header disagree" 的
    # 新 warning —— 而原文件本来没有。宁可不动它，也不要凭空造出差异。
    for key, off, va, sz in (('.dynstr', new_str_off, new_str_va, len(new_str)),
                             ('.dynamic', new_dy_off, new_dy_va, new_dy_sz)):
        sec = e.sec.get(key)
        if sec is None:
            # 段名被抹掉了 —— 按类型 + 与程序头吻合来反查
            if key == '.dynamic':
                sec = next((v for v in e._secs
                            if v['type'] == SHT_DYNAMIC and v['has_data']
                            and v['off'] == dyn_seg['off']
                            and v['size'] == dyn_seg['fsz']), None)
            else:
                sec = next((v for v in e._secs
                            if v['type'] == SHT_STRTAB and v['has_data']
                            and v['off'] == ds['off']), None)
        if sec is None or sec.get('hdr') is None:
            continue
        if key == '.dynamic':
            # 段头描述的区间必须与 PT_DYNAMIC 完全吻合才敢同步
            if not (sec['off'] == dyn_seg['off'] and sec['size'] == dyn_seg['fsz']):
                continue
        if e.is64:
            struct.pack_into('<Q', d, sec['hdr'] + 0x10, va)
            struct.pack_into('<Q', d, sec['hdr'] + 0x18, off)
            struct.pack_into('<Q', d, sec['hdr'] + 0x20, sz)
        else:
            struct.pack_into('<I', d, sec['hdr'] + 0x0c, va)
            struct.pack_into('<I', d, sec['hdr'] + 0x10, off)
            struct.pack_into('<I', d, sec['hdr'] + 0x14, sz)

    return bytes(d), f'S3 追加（+{end - len(data)}B）'


def main() -> int:
    argv = sys.argv[1:]
    if not argv:
        print(__doc__, file=sys.stderr)
        return 1

    mode = None
    if argv[0] in ('--check', '--dry-run'):
        mode, argv = argv[0], argv[1:]
        if not argv:
            print(f'用法: inject-needed.py {mode} <so>...', file=sys.stderr)
            return 1
        if mode == '--check':
            for p in argv:
                try:
                    print(f'  {p}: {Elf(open(p, "rb").read()).needed()}')
                except (ElfError, OSError) as exc:
                    print(f'  ❌ {p}: {exc}')
            return 0
        name, targets = argv[0], argv[1:]
        if not targets:
            print('用法: inject-needed.py --dry-run <name> <so>...', file=sys.stderr)
            return 1
    else:
        name, targets = argv[0], argv[1:]
        if not targets:
            print('用法: inject-needed.py <needed-name> <so>...', file=sys.stderr)
            return 1

    rc = 0
    for p in targets:
        try:
            raw = open(p, 'rb').read()
            if mode == '--dry-run':
                e = Elf(raw)
                if name in e.needed():
                    print(f'  {p}: S1 已有')
                    continue
                _ds_off = e.offset_of(next(v for _, t, v in e.dyn_entries()
                                           if t == DT_STRTAB))
                tail = _ds_off + len(e.dynstr())
                nxt = e.next_data_start(tail)
                gaps = e.gaps()
                print(f'  {p}: dynstr 尾隙={nxt-tail}B  '
                      f'可用空隙={sum(g[1] for g in gaps)}B/{len(gaps)}处  '
                      f'→ {"S2 原地" if nxt-tail >= len(name)+1 else "S3 追加"}')
                continue
            out, how = inject(raw, name)
            if out is raw:
                print(f'  ⏭️  {p}: {how}')
                continue
            open(p, 'wb').write(out)
            print(f'  ✅ {p}: {len(raw)} → {len(out)} B  {how}')
        except ElfError as exc:
            print(f'  ❌ {p}: {exc}', file=sys.stderr)
            rc = 1
        except OSError as exc:
            print(f'  ❌ {p}: {exc}', file=sys.stderr)
            rc = 1
        except struct.error as exc:
            # 走到这里说明有未预料的布局（不该发生，但别让脚本崩掉整批）
            print(f'  ❌ {p}: ELF 布局超出预期（{exc}）', file=sys.stderr)
            rc = 1
    return rc


if __name__ == '__main__':
    sys.exit(main())
