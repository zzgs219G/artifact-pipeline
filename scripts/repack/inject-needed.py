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
PT_LOAD, PT_DYNAMIC, PT_NOTE = 1, 2, 4
DT_RELACOUNT = 0x6ffffff9
# 段类型（SHT_*）—— 段名被抹掉的 so 只能靠它认段
SHT_STRTAB, SHT_DYNAMIC, SHT_RELA, SHT_DYNSYM = 3, 6, 4, 11


class ElfError(Exception):
    pass


# Rust 侧抛的是 `injectneeded.ElfErr`（ValueError 子类）；本文件对外只认
# `ElfError`（测试/调用方 catch 的是它）。所以这里**包一层**：
def _rs_call(fn, *a, **kw):
    try:
        return fn(*a, **kw)
    except Exception as exc:
        if type(exc).__name__ == 'ElfErr':
            raise ElfError(str(exc))
        raise


# ── Rust 解析核心（2026-12-19）──────────────────────────────────────
#
# 读 ELF 的那部分（`Elf` 类）有 Rust 版：`scripts/repack/injectneeded/`，
# 包装在 `scripts/repack/injectneeded.py`（ctypes）。
#
# 为什么：Python 的 `d[a:b]` 越界是**静默短读**；Rust 侧 `read(off,n)` 是
# `Result`。且 `FileOff`/`VirtAddr`/`ByteLen` 三个 newtype 互不可赋
# （本文件历史踩过：`p_vaddr + p_filesz` 算出的**地址**被当**偏移**用）。
# 按字段名写（`set_ph_field(hdr, F_P_ALIGN, 0x1000)`）也防住
# 「p_align 写 16 字节覆盖下一个程序头槽」那个 bug（2026-12-11 实测）。
#
# ⚠️ 没有 `libinjectneeded.so` → 回落本文件原来的纯 Python `Elf`
#    （`injectneeded.py` 会打 ⚠️，两边逐字节一致）。
# ⚠️ 判据是 `_IN.ENABLED`（不是 `_IN is not None`）—— 没有 .so 时模块仍能
#    import，一调就 AttributeError。
_IN = None
try:
    import injectneeded as _IN  # noqa: E402  (同目录，script 执行时 sys.path[0] 就是它)
except Exception:
    # 被 importlib 按路径 exec 时（测试就是）：sys.path[0] 不是本目录 →
    # 按文件位置找同目录的 injectneeded.py。
    try:
        import importlib.util as _ilu
        _p = __file__.rsplit('/', 1)[0] + '/injectneeded.py'
        if __import__('os').path.isfile(_p):
            _sp = _ilu.spec_from_file_location('_inj_injectneeded', _p)
            _mm = _ilu.module_from_spec(_sp)
            _sp.loader.exec_module(_mm)
            _IN = _mm
    except Exception:
        _IN = None


class Elf:
    """最小 ELF 解析器 —— 只取注入需要的字段。不支持大端。"""

    def __init__(self, data: bytes):
        # 2026-12-19：有 Rust 就走 Rust 的 `Elf`（有界解析 + newtype）。
        # `_rs` 是 Rust 包装对象；下面所有方法都优先走它。
        self._rs = None
        if _IN is not None and getattr(_IN, 'ENABLED', False):
            try:
                self._rs = _IN.Elf(data)
            except Exception as exc:      # 含 _IN.ElfErr
                raise ElfError(str(exc))
            self.is64 = self._rs.is64
            self.esz = self._rs.esz
            self.phoff = self._rs.phoff
            self.phentsize = self._rs.phentsize
            self.phnum = self._rs.phnum
            self.shoff = self._rs.shoff
            self.shentsize = self._rs.shentsize
            self.shnum = self._rs.shnum
            self.shstrndx = self._rs.shstrndx
            self.d = self._rs.d
            self._secs = self._rs._secs
            self.sec = self._rs.sec
            return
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
        if self._rs is not None:
            return _rs_call(self._rs.dyn_entries)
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
        if self._rs is not None:
            return _rs_call(self._rs.dynstr)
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
        if self._rs is not None:
            return _rs_call(self._rs.needed)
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
    # ⚠️ 2026-12-19：Rust 路径下 `e.d` 是**副本**（`self.d = self._rs.d` 只读
    #    了一次），改它 Rust 侧看不到 —— 会静默不生效。所以有 `_rs` 就
    #    走 Rust 的 `set_dyn`（它会改 Rust 内部那份，同时 Python 的 `e.d`
    #    也要同步，因为后面 `bytes(d)` 返回的是它）。
    if getattr(e, '_rs', None) is not None:
        e._rs.set_dyn(off, tag, val)
    if e.is64:
        struct.pack_into('<qQ', e.d, off, tag, val)
    else:
        struct.pack_into('<iI', e.d, off, tag, val)


# S0 用的短名：'.dynstr' 里的 'LIBC' 槽位是 5 字节（4+NUL），
# 所以目标名最长 4 字符且必须以 .so 结尾 → 只有 'X.so' 这种形态。
# 用 'a.so' 而不是随机名：随机名会让每个 so 的 DT_NEEDED 都不同，
# 但 APK 里只有一个 libnc.so；改成固定 'a.so' 后只需把文件名也改成 a.so。
S0_SHORT_NAME = 'a.so'


def _unused_dynstr_slots(e):
    """返回 .dynstr 里【未被任何地方引用】的字符串槽位 [(off, len, text)]。

    引用来源有三处，缺一不可：
      · .dynamic 的 DT_NEEDED / DT_SONAME / DT_RPATH / DT_RUNPATH / DT_AUXILIARY / DT_FILTER
      · .dynsym 每个符号的 st_name
      · .gnu.version_r / .gnu.version_d 的版本名（vna_name / vd_ndx 链）

    ⚠️ 只查前两者是不够的：'LIBC' 正是 .gnu.version_r 里的版本名，
       漏查会让 'LIBC' 的槽位被误判为"可复用"，而它其实被版本表引用 ——
       覆盖它会让该库的符号版本校验失败（实测过：dlopen 报
       "unsupported version 2 of Verneed record"）。
       所以下面显式把 .gnu.version_r 里的 vna_name 也算进 used。
    """
    ds = e.dynstr()
    used = set()
    for _, t, v in e.dyn_entries():
        if t in (1, 14, 15, 29, 0x7ffffffd, 0x7fffffff):
            used.add(v)
    # .dynsym 的 st_name
    sy = e.sec.get('.dynsym') or e.sec_by_type(2)      # SHT_DYNSYM
    if sy is not None:
        for k in range(sy['size'] // 24):
            used.add(struct.unpack_from('<I', e.d, sy['off'] + k * 24)[0])
    # .gnu.version_r 的 vna_name（Elf64_Verneed: vn_version(2) vn_cnt(2)
    #                                vn_file(4) vn_aux(4) vn_next(4)）
    vr = e.sec.get('.gnu.version_r')
    if vr is not None:
        off = vr['off']
        end = off + vr['size']
        while off < end:
            vn_file = struct.unpack_from('<I', e.d, off + 4)[0]
            used.add(vn_file)
            vn_aux = struct.unpack_from('<I', e.d, off + 8)[0]
            vn_next = struct.unpack_from('<I', e.d, off + 12)[0]
            # 遍历 aux 链（Elf64_Vernaux: vna_hash(4) vna_flags(2) vna_other(2)
            #                         vna_name(4) vna_next(4)）
            a = off + vn_aux
            while a and a < end:
                vna_name = struct.unpack_from('<I', e.d, a + 8)[0]
                used.add(vna_name)
                a_next = struct.unpack_from('<I', e.d, a + 12)[0]
                if not a_next:
                    break
                a += a_next
            if not vn_next:
                break
            off += vn_next
    out = []
    i = 0
    while i < len(ds):
        if ds[i] == 0:
            i += 1
            continue
        e2 = ds.find(b'\0', i)
        if e2 < 0:
            break
        txt = ds[i:e2].decode('ascii', 'replace')
        if i not in used:
            out.append((i, e2 - i, txt))
        i = e2 + 1
    return out



def _inject_new_load(e, name: str, raw_name: bytes):
    """S6：新增 PT_LOAD 承载新 dynstr + dynamic。BSS 零位移。

    返回 (新内容, 说明) 或 None（找不到可牺牲的程序头槽位时）。
    """

    loads = e.loads()
    if not loads:
        return None

    # ⚠️ 新段的虚拟地址必须跳过【所有】原 LOAD 的 memsz 末尾，不能只看
    #    「va+msz 最大的那一条」—— 因为 msz 最大的 LOAD 未必是文件里最后一条，
    #    而 p_vaddr 未必递增。用全体的上界才安全（合成样本踩过：
    #    va=0x400000, msz=0x2690 的单段 so 里，max(va+msz) 恰好是它自己，
    #    但若还有一条 va=0x401000 的段，取 max 会漏掉前者覆盖的区间）。
    top = max(s['va'] + s['msz'] for s in loads)

    segs = e.segments()
    # ① 找可牺牲的程序头槽位：优先 PT_NOTE（可有多个），再不行 PT_NULL
    victim = next((s for s in segs if s['type'] == PT_NOTE), None)
    if victim is None:
        victim = next((s for s in segs if s['type'] == 0), None)
    if victim is None:
        return None

    d = bytearray(e.d)
    old_str = e.dynstr()
    new_str = old_str + raw_name
    add_off = len(old_str)
    ents = e.dyn_entries()
    nn = len([1 for _, t, _ in ents if t != DT_NULL])
    dy_sz = (nn + 2) * e.esz

    # ② 新段起点：虚拟地址对齐到页，且跳过【所有】现有 LOAD 的 memsz 上界
    new_va = (top + 0xFFF) & ~0xFFF
    # 文件偏移同样对齐（p_offset 与 p_vaddr 同余 mod 页，loader 才能 mmap）
    new_off = (len(d) + 0xFFF) & ~0xFFF

    str_off = new_off
    str_end = str_off + len(new_str)
    dy_off = (str_end + 15) & ~15
    dy_end = dy_off + dy_sz
    total = dy_end - new_off

    d.extend(b'\0' * (new_off - len(d)))
    d[str_off:str_off + len(new_str)] = new_str
    d.extend(b'\0' * (dy_end - len(d)))

    str_va = new_va
    dy_va = new_va + (dy_off - new_off)

    # ③ 写新 dynamic
    #
    # 槽位是够的：dy_sz = (nn + 2) * esz，正好放「原有 nn 条 + NEEDED + NULL」。
    # （2026-12-10 曾多此一举地把 DT_RELACOUNT 换成 NEEDED 来「腾槽位」，
    #   那是错的：既没必要，又平白丢了一条优化提示。已删。）
    fixed = []
    for _, t, v in ents:
        if t == DT_NULL:
            continue
        if t == DT_STRTAB:
            v = str_va
        elif t == DT_STRSZ:
            v = len(new_str)
        fixed.append((t, v))
    fixed.append((DT_NEEDED, add_off))
    fixed.append((DT_NULL, 0))
    assert len(fixed) == nn + 2, f'dynamic 表长度算错: {len(fixed)} != {nn + 2}'
    o = dy_off
    for t, v in fixed:
        if e.is64:
            struct.pack_into('<qQ', d, o, t, v)
        else:
            struct.pack_into('<iI', d, o, t, v)
        o += e.esz

    # ④ 复用牺牲槽位写新 PT_LOAD
    h = victim['hdr']
    # p_flags 取 R|W（dynamic 表被 linker 写 DT_DEBUG 等；R 是最低要求）
    pflags = 0x6
    if e.is64:
        # ⚠️⚠️ 每个字段【单独写】，不要用 '<QQ' 一次写 16 字节。
        #    ELF64 Phdr 是 56 字节（0x38），字段布局：
        #      0x00 p_type(4)  0x04 p_flags(4)
        #      0x08 p_offset   0x10 p_vaddr
        #      0x18 p_paddr    0x20 p_filesz
        #      0x28 p_memsz    0x30 p_align
        #    p_align 在 0x30，只占 8 字节（到 0x37）。写 16 字节会
        #    溢出到 0x38..0x3f —— **那正是下一个程序头槽的 p_type**！
        #
        #    2026-12-11 实测（libjnidispatch.so）：这里原本写
        #      struct.pack_into('<QQ', d, h + 0x30, 0x1000, 0x1000)
        #    把下一个槽（EH_FRAME, p_type=0x6474e550）的 p_type 覆盖成
        #    0x1000 → 异常展开表失效。C++ 抛异常时会崩（libjnidispatch
        #    是 JNA 的 FFI 库，正是 C++ 实现）。
        #    这个 bug 之前没暴露，是因为多数 so 的下一个槽恰好也是我们
        #    要牺牲的 NOTE 或已被覆盖的槽；jnidispatch 的槽序刚好撞上。
        struct.pack_into('<II', d, h, PT_LOAD, pflags)
        struct.pack_into('<QQ', d, h + 0x08, new_off, new_va)
        struct.pack_into('<QQ', d, h + 0x18, new_va, new_va)
        struct.pack_into('<QQ', d, h + 0x20, total, total)
        struct.pack_into('<Q', d, h + 0x30, 0x1000)    # p_align，只写 8 字节
    else:
        struct.pack_into('<I', d, h, PT_LOAD)
        struct.pack_into('<I', d, h + 0x04, new_off)
        struct.pack_into('<I', d, h + 0x08, new_va)
        struct.pack_into('<I', d, h + 0x0c, new_va)
        struct.pack_into('<I', d, h + 0x10, total)
        struct.pack_into('<I', d, h + 0x14, total)
        struct.pack_into('<I', d, h + 0x18, pflags)
        struct.pack_into('<I', d, h + 0x1c, 0x1000)

    # ⑤ PT_DYNAMIC 指向新表
    dyn_seg = next((s for s in segs if s['type'] == PT_DYNAMIC), None)
    if dyn_seg is None:
        return None
    dh = dyn_seg['hdr']
    if e.is64:
        struct.pack_into('<Q', d, dh + 0x08, dy_off)
        struct.pack_into('<Q', d, dh + 0x10, dy_va)
        struct.pack_into('<Q', d, dh + 0x20, dy_sz)
        struct.pack_into('<Q', d, dh + 0x28, dy_sz)
    else:
        struct.pack_into('<I', d, dh + 0x04, dy_off)
        struct.pack_into('<I', d, dh + 0x08, dy_va)
        struct.pack_into('<I', d, dh + 0x10, dy_sz)
        struct.pack_into('<I', d, dh + 0x14, dy_sz)

    # ⑥ 段头同步（readelf 用，不影响加载）
    for key, off, va, sz in (('.dynstr', str_off, str_va, len(new_str)),
                             ('.dynamic', dy_off, dy_va, dy_sz)):
        sec = e.sec.get(key)
        if sec is None:
            sec = (e.sec_by_type(SHT_STRTAB) if key == '.dynstr'
                   else e.sec_by_type(SHT_DYNAMIC))
        if sec is None or sec.get('hdr') is None:
            continue
        hh = sec['hdr']
        if e.is64:
            struct.pack_into('<Q', d, hh + 0x10, va)
            struct.pack_into('<Q', d, hh + 0x18, off)
            struct.pack_into('<Q', d, hh + 0x20, sz)
        else:
            struct.pack_into('<I', d, hh + 0x0c, va)
            struct.pack_into('<I', d, hh + 0x10, off)
            struct.pack_into('<I', d, hh + 0x14, sz)

    return bytes(d), (f'S6 新增 PT_LOAD（BSS 零位移，牺牲 PT_NOTE 槽位，'
                      f'+{total}B）')


def _count_adrp_to_bss(e):
    """.text 里 adrp 的目标页落在 BSS（含前 1 页）附近的条数。

    为什么需要：`adrp Xd, label` 编码的是「PC 所在页」到「目标页」的页号差
    （imm << 12 存页数）。若把 BSS 整体挪动 ≥ 1 页，页号变，adrp 算出的地址
    就错了 —— 而 imm 是指令编码里的常量，无法事后修正。
    实测位移 < 4096 时页号不变，可安全通过（libxcrash 1416B 真机跑通）。
    """
    loads = e.loads()
    if not loads:
        return 0
    a = max(loads, key=lambda x: x['off'] + x['fsz'])
    b0, b1 = a['va'] + a['fsz'], a['va'] + a['msz']
    if b1 <= b0:
        return 0
    t = e.sec.get('.text')
    if t is None:
        return 0
    d, n = e.d, 0
    for off in range(t['off'], t['off'] + t['size'] - 3, 4):
        ins = struct.unpack_from('<I', d, off)[0]
        if (ins & 0x9F000000) != 0x90000000:      # ADRP
            continue
        immlo = (ins >> 29) & 0x3
        immhi = (ins >> 5) & 0x7ffff
        imm = (immhi << 2) | immlo
        if imm & 0x100000:
            imm -= 0x200000
        pc = t['addr'] + (off - t['off'])
        target = (pc & ~0xFFF) + (imm << 12)
        if b0 - 0x1000 <= target < b1 + 0x1000:
            n += 1
    return n


def _inject_small_shift(e, name: str, raw_name: bytes):
    """S5：数据追加在文件尾，让 BSS 位移 < 4096（1 页）。

    为什么要卡 1 页：.text 的 `adrp` 编码的是页号差。只要 BSS 仍落在同一页，
    adrp 的 imm 就不用改，指令继续有效。位移一旦 >= 4096，页号变，
    adrp 就必须改——而它是指令编码里的立即数，改不了。

    返回 (新内容, 说明) 或 None（位移超 1 页时不适用）。
    """
    loads = e.loads()
    if not loads:
        return None
    last = max(loads, key=lambda s: s['off'] + s['fsz'])
    dyn_seg = next((s for s in e.segments() if s['type'] == PT_DYNAMIC), None)
    if dyn_seg is None:
        return None

    d = bytearray(e.d)
    old_str = e.dynstr()
    new_str = old_str + raw_name
    add_off = len(old_str)
    ents = e.dyn_entries()
    nn = len([1 for _, t, _ in ents if t != DT_NULL])
    dy_sz = (nn + 2) * e.esz

    # 追加到文件尾（与 S3 相同的位置策略）
    str_off = (len(d) + 7) & ~7
    d.extend(b'\0' * (str_off - len(d)))
    d.extend(new_str)
    dy_off = (len(d) + 15) & ~15
    d.extend(b'\0' * (dy_off - len(d)))
    dy_end = dy_off + dy_sz
    d.extend(b'\0' * (dy_end - len(d)))

    bias = last['va'] - last['off']
    str_va = str_off + bias
    dy_va = dy_off + bias

    # ⚠️ 核心约束：新的 p_filesz 让 BSS 位移必须 < 4096
    new_fsz = len(d) - last['off']
    shift = new_fsz - last['fsz']
    PAGE = 4096
    if shift >= PAGE:
        return None                    # 位移超 1 页 → 不适用，交给 S4

    # 写入新 dynamic
    fixed = []
    for _, t, v in ents:
        if t == DT_NULL:
            continue
        if t == DT_STRTAB:
            v = str_va
        elif t == DT_STRSZ:
            v = len(new_str)
        fixed.append((t, v))
    fixed.append((DT_NEEDED, add_off))
    fixed.append((DT_NULL, 0))
    o = dy_off
    for t, v in fixed:
        if e.is64:
            struct.pack_into('<qQ', d, o, t, v)
        else:
            struct.pack_into('<iI', d, o, t, v)
        o += e.esz

    # PT_DYNAMIC 指向新表
    h = dyn_seg['hdr']
    if e.is64:
        struct.pack_into('<Q', d, h + 0x08, dy_off)
        struct.pack_into('<Q', d, h + 0x10, dy_va)
        struct.pack_into('<Q', d, h + 0x20, dy_sz)
        struct.pack_into('<Q', d, h + 0x28, dy_sz)
    else:
        struct.pack_into('<I', d, h + 0x04, dy_off)
        struct.pack_into('<I', d, h + 0x08, dy_va)
        struct.pack_into('<I', d, h + 0x10, dy_sz)
        struct.pack_into('<I', d, h + 0x14, dy_sz)

    # ⚠️ S5 同样要修正重定位：BSS 虽然只挪 < 1 页（adrp 不受影响），
    #    但 R_*_RELATIVE 的 addend 是【精确地址】，差 1 字节都会野指针。
    bss0 = last['va'] + last['fsz']
    bss1 = last['va'] + last['msz']
    if shift > 0 and bss1 > bss0:
        for rs in (v for v in e._secs if v['type'] == SHT_RELA and v['has_data']):
            ent = 24 if e.is64 else 12
            for k in range(rs['size'] // ent):
                o2 = rs['off'] + k * ent
                if e.is64:
                    r_off = struct.unpack_from('<Q', d, o2)[0]
                    r_info = struct.unpack_from('<Q', d, o2 + 8)[0]
                    r_add = struct.unpack_from('<q', d, o2 + 16)[0]
                else:
                    r_off = struct.unpack_from('<I', d, o2)[0]
                    r_info = struct.unpack_from('<I', d, o2 + 4)[0]
                    r_add = struct.unpack_from('<i', d, o2 + 8)[0]
                typ = r_info & (0xffffffff if e.is64 else 0xff)
                REL = 1027 if e.is64 else 23
                if typ == REL and bss0 <= r_add < bss1:
                    if e.is64:
                        struct.pack_into('<q', d, o2 + 16, r_add + shift)
                    else:
                        struct.pack_into('<i', d, o2 + 8, r_add + shift)
                if bss0 <= r_off < bss1:
                    if e.is64:
                        struct.pack_into('<Q', d, o2, r_off + shift)
                    else:
                        struct.pack_into('<I', d, o2, r_off + shift)

    # 扩最后 PT_LOAD：filesz 覆盖新数据，memsz 同步（位移 < 1 页）
    new_msz = last['msz'] + shift
    if e.is64:
        struct.pack_into('<Q', d, last['hdr'] + 0x20, new_fsz)
        struct.pack_into('<Q', d, last['hdr'] + 0x28, new_msz)
    else:
        struct.pack_into('<I', d, last['hdr'] + 0x10, new_fsz)
        struct.pack_into('<I', d, last['hdr'] + 0x14, new_msz)

    # 段头同步（含无名段反查）
    for key, off, va, sz in (('.dynstr', str_off, str_va, len(new_str)),
                             ('.dynamic', dy_off, dy_va, dy_sz)):
        sec = e.sec.get(key)
        if sec is None and key == '.dynamic':
            sec = e.sec_by_type(SHT_DYNAMIC)
        elif sec is None and key == '.dynstr':
            sec = e.sec_by_type(SHT_STRTAB)
        if sec is None or sec.get('hdr') is None:
            continue
        hh = sec['hdr']
        if e.is64:
            struct.pack_into('<Q', d, hh + 0x10, va)
            struct.pack_into('<Q', d, hh + 0x18, off)
            struct.pack_into('<Q', d, hh + 0x20, sz)
        else:
            struct.pack_into('<I', d, hh + 0x0c, va)
            struct.pack_into('<I', d, hh + 0x10, off)
            struct.pack_into('<I', d, hh + 0x14, sz)

    return bytes(d), (f'S5 小位移（+{shift}B < 1页，BSS 页号不变，'
                      f'重定位已随位移修正）')


def _inject_reuse_string(e, name: str):
    """S0：复用 .dynstr 里未被引用的槽位，文件大小完全不变。

    返回 (新内容, 说明) 或 None。
    """
    raw = S0_SHORT_NAME.encode('ascii') + b'\0'
    slots = _unused_dynstr_slots(e)
    # 槽位长度必须正好等于 raw（覆盖后不能留残字节，也不能溢出到下个串）
    cand = [s for s in slots if s[1] + 1 == len(raw)]
    if not cand:
        return None
    # 优先挑 'LIBC'（GNU hash 占位符，语义上最安全）
    cand.sort(key=lambda s: (s[2] != 'LIBC', s[0]))
    off, _, txt = cand[0]

    ents = e.dyn_entries()
    nulls = [o for o, t, _ in ents if t == DT_NULL]
    if len(nulls) < 2:
        # 需要 2 个空槽：DT_NEEDED + 结尾 DT_NULL
        return None

    d = e.d
    ds = e.sec.get('.dynstr')
    str_off = ds['off'] if ds else e.offset_of(
        next(v for _, t, v in ents if t == DT_STRTAB))
    d[str_off + off:str_off + off + len(raw)] = raw

    # 用第一个 DT_NULL 写 DT_NEEDED（后面还有 DT_NULL 收尾）
    _set_dyn_entry(e, nulls[0], DT_NEEDED, off)
    # STRSZ 不变（没扩 dynstr）

    # 同步 .dynstr 段头？内容长度没变，不用动。
    return bytes(d), f'S0 复用空槽（文件不变，槽位 {txt!r}→{S0_SHORT_NAME!r}）'


def _inject_bss_safe(e, name: str, raw_name: bytes):
    """S4：把新 dynstr + 新 dynamic 放在「虚拟地址跳过 BSS」的位置，
    必要时把段头表整体后移给它让路。

    返回 (新内容, 说明) 或 None（不适用）。

    为什么这样能通用：
      · 新数据的文件偏移 = max(段头表之后, last.off + last.msz - bias)
        保证虚拟地址 >= last.va + last.msz → 不碰 BSS
      · 若段头表挡住了这个位置，把段头表搬到新数据之后（纯静态数据，
        dlopen 不读它，搬动无害）
    """
    loads = e.loads()
    if not loads:
        return None
    last = max(loads, key=lambda s: s['off'] + s['fsz'])
    bias = last['va'] - last['off']

    old_str = e.dynstr()
    new_str = old_str + raw_name
    add_off = len(old_str)
    ents = e.dyn_entries()
    nn = len([1 for _, t, _ in ents if t != DT_NULL])
    dy_sz = (nn + 2) * e.esz

    sh_off = e.shoff
    sh_sz = e.shnum * e.shentsize
    sh_end = sh_off + sh_sz

    d = bytearray(e.d)

    # ① 新数据的最小文件偏移：虚拟地址要跳过 BSS
    #
    # ⚠️ 必须取三者最大：
    #   · last.off + last.msz  → 虚拟地址跳过 BSS（核心约束）
    #   · len(d)               → 不覆盖已有文件尾内容
    #   · sh_end               → 不覆盖段头表（若它在中间）
    # 2026-12-10 踩过：只取 max(len(d), sh_end) 会漏掉 BSS 约束，
    # 导致新数据起点 0x3f31e0 仍压住 BSS 末尾 0x3f3310（差 0x130 字节）。
    min_off = max(last['off'] + last['msz'], len(d), sh_end)
    # 对齐 16
    str_off = (min_off + 15) & ~15
    str_end = str_off + len(new_str)
    dy_off = (str_end + 15) & ~15
    dy_end = dy_off + dy_sz

    # ② 若新数据会盖住段头表 → 先把段头表搬到 dy_end 之后
    need_move = not (dy_end <= sh_off or str_off >= sh_end)
    tail_end = dy_end
    if need_move:
        new_sh_off = (dy_end + 15) & ~15
        sh_bytes = bytes(d[sh_off:sh_end])
        d.extend(b'\0' * max(0, new_sh_off - len(d)))
        d[new_sh_off:new_sh_off + sh_sz] = sh_bytes
        tail_end = new_sh_off + sh_sz
        struct.pack_into('<Q' if e.is64 else '<I', d,
                         0x28 if e.is64 else 0x20, new_sh_off)

    # ③ 落盘新数据
    d.extend(b'\0' * max(0, str_off - len(d)))
    d[str_off:str_off + len(new_str)] = new_str
    d.extend(b'\0' * max(0, dy_end - len(d)))     # 预留下整块空间（含 dynamic）
    str_va = str_off + bias
    dy_va = dy_off + bias

    fixed = []
    for _, t, v in ents:
        if t == DT_NULL:
            continue
        if t == DT_STRTAB:
            v = str_va
        elif t == DT_STRSZ:
            v = len(new_str)
        fixed.append((t, v))
    fixed.append((DT_NEEDED, add_off))
    fixed.append((DT_NULL, 0))
    o = dy_off
    for t, v in fixed:
        if e.is64:
            struct.pack_into('<qQ', d, o, t, v)
        else:
            struct.pack_into('<iI', d, o, t, v)
        o += e.esz

    # ④ PT_DYNAMIC 指向新表
    dyn_seg = next((s for s in e.segments() if s['type'] == PT_DYNAMIC), None)
    if dyn_seg is None:
        return None
    h = dyn_seg['hdr']
    if e.is64:
        struct.pack_into('<Q', d, h + 0x08, dy_off)
        struct.pack_into('<Q', d, h + 0x10, dy_va)
        struct.pack_into('<Q', d, h + 0x20, dy_sz)
        struct.pack_into('<Q', d, h + 0x28, dy_sz)
    else:
        struct.pack_into('<I', d, h + 0x04, dy_off)
        struct.pack_into('<I', d, h + 0x08, dy_va)
        struct.pack_into('<I', d, h + 0x10, dy_sz)
        struct.pack_into('<I', d, h + 0x14, dy_sz)

    # ⑤ 扩最后 PT_LOAD 覆盖新数据（filesz/memsz 同步增长，BSS 不变）
    end = len(d)
    new_fsz = end - last['off']
    new_msz = last['msz'] + (new_fsz - last['fsz'])
    if e.is64:
        struct.pack_into('<Q', d, last['hdr'] + 0x20, new_fsz)
        struct.pack_into('<Q', d, last['hdr'] + 0x28, new_msz)
    else:
        struct.pack_into('<I', d, last['hdr'] + 0x10, new_fsz)
        struct.pack_into('<I', d, last['hdr'] + 0x14, new_msz)

    # ⑥ 段头同步（readelf 显示 + linker 一致性校验都要它）
    #
    # ⚠️ 必须同步：bionic linker 会校验「PT_DYNAMIC 与 .dynamic 段头是否一致」，
    #    不一致直接拒绝加载：
    #      ".dynamic section has invalid offset: 0x6d5ac0,
    #       expected to match PT_DYNAMIC offset: 0x8593c0"
    #    （2026-12-10 在 libsupport.so 上实测踩到）
    #
    # ⚠️ 段名可能被抹掉（加固壳 so 常见）：此时按【类型】反查。
    for key, off, va, sz in (('.dynstr', str_off, str_va, len(new_str)),
                             ('.dynamic', dy_off, dy_va, dy_sz)):
        sec = e.sec.get(key)
        if sec is None and key == '.dynamic':
            sec = e.sec_by_type(SHT_DYNAMIC)
        elif sec is None and key == '.dynstr':
            sec = e.sec_by_type(SHT_STRTAB)
        if sec is None or sec.get('hdr') is None:
            continue
        hh = sec['hdr']
        if e.is64:
            struct.pack_into('<Q', d, hh + 0x10, va)
            struct.pack_into('<Q', d, hh + 0x18, off)
            struct.pack_into('<Q', d, hh + 0x20, sz)
        else:
            struct.pack_into('<I', d, hh + 0x0c, va)
            struct.pack_into('<I', d, hh + 0x10, off)
            struct.pack_into('<I', d, hh + 0x14, sz)

    # ⑦ 修正指向 BSS 的重定位（2026-12-10，这一步才是真修复）
    #
    # ⚠️⚠️ 为什么必须做：ELF 里 BSS 的起始虚拟地址 = p_vaddr + p_filesz。
    #   扩大 p_filesz → BSS 整体后移 delta 字节。
    #   而 R_AARCH64_RELATIVE 重定位的 addend 是「绝对虚拟地址」，
    #   指向原 BSS 内部的那些 addend 就全部失效 → 运行期拿到野指针 → SIGSEGV。
    #
    #   实测 libaddressing_ffi.so 有 13 个、libjnidispatch.so 有 41 个、
    #   libzhuque.so 有 4636 个这样的项。**这就是之前所有 SIGSEGV 的真因**，
    #   前三轮修复（BSS 大小 / 段头表 / 无名段）都没碰到它。
    #
    #   修法：delta = new_fsz - old_fsz；所有 addend 落在原 BSS 区间的
    #   RELATIVE 重定位，addend += delta。（r_offset 指向 BSS 的也要 += delta，
    #   实测本仓库样本里没有这种。）
    delta = new_fsz - last['fsz']
    bss0 = last['va'] + last['fsz']
    bss1 = last['va'] + last['msz']
    n_fix = 0
    if delta > 0 and bss1 > bss0:
        # ⚠️ 按【类型】扫全部段，而不是按名字挑 .rela.dyn/.rela.plt：
        #    加固壳 so 的段名常被抹零（实测 12 个样本），此时按名字一个都找不到，
        #    重定位就一条都不会被修正 → 静默失效（正是本轮 SIGSEGV 的真因）。
        #    按类型扫不会漏，且不会重复处理（每段只出现一次）。
        rel_secs = [v for v in e._secs
                    if v['type'] == SHT_RELA and v['has_data']]
        for rs in rel_secs:
            ent = 24 if e.is64 else 12
            for k in range(rs['size'] // ent):
                o = rs['off'] + k * ent
                if e.is64:
                    r_off = struct.unpack_from('<Q', d, o)[0]
                    r_info = struct.unpack_from('<Q', d, o + 8)[0]
                    r_add = struct.unpack_from('<q', d, o + 16)[0]
                else:
                    r_off = struct.unpack_from('<I', d, o)[0]
                    r_info = struct.unpack_from('<I', d, o + 4)[0]
                    r_add = struct.unpack_from('<i', d, o + 8)[0]
                typ = r_info & 0xff if not e.is64 else r_info & 0xffffffff
                RELATIVE = 1027 if e.is64 else 23       # R_ARM_RELATIVE
                # ① addend 指向 BSS 内部 → 跟着后移
                if typ == RELATIVE and bss0 <= r_add < bss1:
                    r_add += delta
                    if e.is64:
                        struct.pack_into('<q', d, o + 16, r_add)
                    else:
                        struct.pack_into('<i', d, o + 8, r_add)
                    n_fix += 1
                # ② r_offset 落在 BSS 内部 → 重定位目标也跟着后移
                if bss0 <= r_off < bss1:
                    r_off += delta
                    if e.is64:
                        struct.pack_into('<Q', d, o, r_off)
                    else:
                        struct.pack_into('<I', d, o, r_off)
                    n_fix += 1

    bss = last['msz'] - last['fsz']
    return bytes(d), (f'S4 BSS安全（+{end - len(e.d)}B，'
                      f'BSS 0x{bss:x} 不变，修正 {n_fix} 个 BSS 重定位'
                      f'{"，段头表已后移" if need_move else ""}）')


def _find_gap_in_loads(e, need: int):
    """在某个 PT_LOAD 内部找一个够大的空洞（两段之间未使用的字节）。

    返回 (load_segment, gap_off, gap_len) 或 None。

    为什么找"LOAD 内部"：写进 LOAD 内部等于自动获得映射，不用改任何程序头。
    空洞 = 相邻两个「有文件内容的 section」之间、且被同一条 PT_LOAD 完整覆盖
    的区间。

    ⚠️ 必须排除：
      · NOBITS(.bss) —— 它不占文件，不是"内容"
      · 段头表/程序头表所在区间 —— 它们不在 LOAD 内（实测大多数 so 如此），
        但有的 so 会覆盖，所以再确认一次
    """
    secs = sorted((s for s in e._secs if s['has_data']),
                  key=lambda x: x['off'])
    if len(secs) < 2:
        return None
    loads = e.loads()
    best = None
    for i in range(len(secs) - 1):
        a, b = secs[i], secs[i + 1]
        g0 = a['off'] + a['size']
        g1 = b['off']
        if g1 - g0 < need:
            continue
        # 空洞必须被同一条 PT_LOAD 完整覆盖
        owner = None
        for L in loads:
            if L['off'] <= g0 and g1 <= L['off'] + L['fsz']:
                owner = L
                break
        if owner is None:
            continue
        # 不能碰段头表 / 程序头表
        if e.shoff and not (g1 <= e.shoff or g0 >= e.shoff + e.shnum * e.shentsize):
            if g0 < e.shoff + e.shnum * e.shentsize and g1 > e.shoff:
                continue
        if e.phoff and e.phnum:
            if g0 < e.phoff + e.phnum * e.phentsize and g1 > e.phoff:
                continue
        cand = (owner, g0, g1 - g0)
        if best is None or cand[2] > best[2]:
            best = cand
    return best


def _inject_into_gap(e, name: str, raw_name: bytes, ents, hit):
    """S2 实现：把新 dynstr + 新 dynamic 都写进 LOAD 内部的空洞。

    只改 PT_DYNAMIC（指向新表）和 .dynstr/.dynamic 两个段头（readelf 显示用）。
    **不改任何 PT_LOAD，文件不增长。**
    """
    owner, g0, glen = hit
    d = e.d
    bias = owner['va'] - owner['off']

    old_str = e.dynstr()
    new_str = old_str + raw_name
    add_off = len(old_str)

    # 布局： [新 dynstr][对齐到 16][新 dynamic]
    str_off = g0
    str_end = str_off + len(new_str)
    dy_off = (str_end + 15) & ~15
    dy_sz = (len([1 for _, t, _ in ents if t != DT_NULL]) + 2) * e.esz
    if dy_off + dy_sz > g0 + glen:
        return None                       # 放不下（调用方回退 S3）
    if dy_off + dy_sz > owner['off'] + owner['fsz']:
        return None

    d[str_off:str_off + len(new_str)] = new_str
    str_va = str_off + bias
    dy_va = dy_off + bias

    # 新 dynamic：去掉 DT_NULL，改写 STRTAB/STRSZ，补 DT_NEEDED + DT_NULL
    fixed = []
    for _, t, v in ents:
        if t == DT_NULL:
            continue
        if t == DT_STRTAB:
            v = str_va
        elif t == DT_STRSZ:
            v = len(new_str)
        fixed.append((t, v))
    fixed.append((DT_NEEDED, add_off))
    fixed.append((DT_NULL, 0))
    o = dy_off
    for t, v in fixed:
        if e.is64:
            struct.pack_into('<qQ', d, o, t, v)
        else:
            struct.pack_into('<iI', d, o, t, v)
        o += e.esz

    # 只改 PT_DYNAMIC 指向
    dyn_seg = next((s for s in e.segments() if s['type'] == PT_DYNAMIC), None)
    if dyn_seg is None:
        return None
    h = dyn_seg['hdr']
    if e.is64:
        struct.pack_into('<Q', d, h + 0x08, dy_off)
        struct.pack_into('<Q', d, h + 0x10, dy_va)
        struct.pack_into('<Q', d, h + 0x20, dy_sz)
        struct.pack_into('<Q', d, h + 0x28, dy_sz)
    else:
        struct.pack_into('<I', d, h + 0x04, dy_off)
        struct.pack_into('<I', d, h + 0x08, dy_va)
        struct.pack_into('<I', d, h + 0x10, dy_sz)
        struct.pack_into('<I', d, h + 0x14, dy_sz)

    # 段头同步（readelf 显示用；不影响加载）
    ds = e.sec.get('.dynstr')
    if ds is not None and ds.get('hdr') is not None:
        if e.is64:
            struct.pack_into('<Q', d, ds['hdr'] + 0x10, str_va)
            struct.pack_into('<Q', d, ds['hdr'] + 0x18, str_off)
            struct.pack_into('<Q', d, ds['hdr'] + 0x20, len(new_str))
        else:
            struct.pack_into('<I', d, ds['hdr'] + 0x0c, str_va)
            struct.pack_into('<I', d, ds['hdr'] + 0x10, str_off)
            struct.pack_into('<I', d, ds['hdr'] + 0x14, len(new_str))
    dysec = e.sec.get('.dynamic')
    if dysec is not None and dysec.get('hdr') is not None:
        if e.is64:
            struct.pack_into('<Q', d, dysec['hdr'] + 0x10, dy_va)
            struct.pack_into('<Q', d, dysec['hdr'] + 0x18, dy_off)
            struct.pack_into('<Q', d, dysec['hdr'] + 0x20, dy_sz)
        else:
            struct.pack_into('<I', d, dysec['hdr'] + 0x0c, dy_va)
            struct.pack_into('<I', d, dysec['hdr'] + 0x10, dy_off)
            struct.pack_into('<I', d, dysec['hdr'] + 0x14, dy_sz)

    return bytes(d), f'S2 洞内（文件不变，@0x{g0:x} 空洞 {glen}B）'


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


    # ── S0：复用 .dynstr 里的既有空槽（2026-12-10，唯一真正零副作用的方案）
    #
    # 前面所有方案（S2/S3/S4）都要改 PT_LOAD 的 p_filesz，而**改 p_filesz
    # 会改变进程内存布局** —— 依赖 ffi_closure_alloc / mmap / brk 的库
    # （JNA、Rust FFI）会因此拿到非法地址：
    #   · libaddressing_ffi.so  fault addr 0x20296537343737a0
    #   · libjnidispatch.so     fault addr 0x40（ffi_closure_alloc+920）
    # 三轮修复（BSS → 段头表 → 无名段）都没解决，因为它们都还在改 p_filesz。
    #
    # S0 的思路：**一个字节都不扩**。
    #   · .dynstr 里有一个「未被任何地方引用」的串 'LIBC'（GNU hash 的占位符），
    #     占 5 字节（含 NUL），实测**每个 so 都有**。
    #   · DT_NEEDED 的值不要求 .so 全名，'a.so' 也是合法 soname（4+NUL=5 字节，正好）。
    #   · 把 'LIBC' 原地改成目标名，DT_NEEDED 指向那个偏移。
    #   · .dynamic 里若没有空槽，复用 PT_DYNAMIC 指的那张表 —— 但要有 2 个空槽
    #     （DT_NEEDED + DT_NULL）。没有就走 S4。
    # 结果：文件大小不变、PT_LOAD 不变、p_filesz 不变 → **内存布局零影响**。
    _s0 = _inject_reuse_string(e, name)
    if _s0 is not None:
        return _s0

    # ── S6：新增 PT_LOAD，现有段一个字节不改（BSS 零位移）────────────
    #
    # 为什么这是最优解：S4/S5 都要扩最后一条 PT_LOAD 的 p_filesz，
    # 而 **p_filesz 一动，BSS 起始地址就动**（BSS = p_vaddr + p_filesz）。
    # BSS 一动，.text 里 adrp 算出的地址就错 —— 实测 15066 处真指向 BSS，
    # 还有 7145 处下一条指令解析不出 lo12（改都不敢改）。
    #
    # S6 换思路：**不碰任何现有 LOAD**，新增一条 PT_LOAD 承载
    # 新 .dynstr + 新 .dynamic。这样：
    #   · 所有 p_filesz 不变 → BSS 位移 0 → adrp 全部继续有效
    #   · 重定位不用改（BSS 没动）
    #   · 内存布局只多出一页（新段），对 ffi_closure_alloc 等影响最小
    #
    # 程序头槽位从 PT_NOTE 借（linker 加载时不读它，只丢 readelf 的 note 显示）。
    _s6 = _inject_new_load(e, name, raw_name)
    if _s6 is not None:
        return _s6

    # ── S5：小位移追加（< 1 页，adrp 不受影响）────────────────────
    #
    # ⚠️⚠️ 关键发现（2026-12-10，解释了"为什么简盒能成功"）：
    #
    #   .text 里的 `adrp Xd, label` 编码的是【页号差】（imm << 12）。
    #   BSS 起始虚拟地址 = p_vaddr + p_filesz，扩 p_filesz 就挪 BSS。
    #   但 **只要位移 < 4096（1 页），BSS 仍在同一页** → adrp 的 imm
    #   不需要变 → 指令仍然有效。
    #
    #   实测对照（同一条注入路径）：
    #     libxcrash.so  位移 1416 B < 4096  → 12-09 真机跑通 ✅
    #     libaddressing_ffi  位移 10056 B   → SIGSEGV ❌
    #     libjnidispatch     位移 5512 B    → SIGSEGV ❌
    #
    #   所以正确做法不是「把数据挪到 BSS 之后」（那样位移必然 >= BSS 大小），
    #   而是「数据直接追加在文件尾，让位移尽量小」——和最初的 S3 一样，
    #   但必须保证位移 < 4096。
    #
    #   代价（如实）：新数据会占用原 BSS 的前 N 字节。
    #   这要求「BSS 前 N 字节没被代码用到」——BSS 通常有大片未用尾部/头部，
    #   而 libxcrash 的实证表明这条路可行。N 越小越安全。
    _small = _inject_small_shift(e, name, raw_name)
    if _small is not None:
        return _small

    # ── S4：挪段头表，把新数据放到 BSS 之后（2026-12-10）──────
    #
    # 这是唯一对「有 BSS 的 so」也安全的方案。
    #
    # 约束链：新数据的虚拟地址必须 >= last.va + last.msz（跳过 BSS）
    #        → 文件偏移必须 >= last.off + last.msz - bias
    #        → 而段头表常常就躺在文件尾（正好挡在这个位置）
    #        → 所以把段头表整体移到新数据之后
    #
    # 为什么挪段头表安全（这点我一开始判断错了）：
    #   **运行期 linker 只读程序头表**（PT_LOAD / PT_DYNAMIC / PT_INTERP…），
    #   段头表（section header）只给 readelf / objdump / 静态分析用。
    #   dlopen 全程不碰它 —— 所以它挪到哪、是否在 PT_LOAD 映射范围内，都不影响加载。
    #   （此前误以为"段头表被纳入映射"是风险，实测无影响。）
    # ⚠️ S4 前必须查 adrp：它会把 BSS 挪超过一页，而 .text 里的 adrp 编码的是
    #    页号差，挪了页 adrp 就失效。
    #
    #    更正（2026-12-10 晚）：adrp 的立即数**并非改不了** —— 它在 bit5-23
    #    与 bit29-30，范围 ±4GB，可以重编码。但真正卡住的是 `add/ldr` 的
    #    lo12 偏移：只有位移是 4096 的整数倍，lo12 才不变，才能用一个常量
    #    统一修所有 adrp。实测这 24 个 so：15066 条真指向 BSS、1492 条是
    #    误报、**7145 条下一条指令解析不出 lo12**（无法判定改对没改对）、
    #    581 条 adr 直接指 BSS。改错没有任何编译期/加载期报错，只能靠真机
    #    崩溃发现 —— 不值得赌。所以这里仍然只放行 adrp→BSS 为 0 的 so，
    #    其余交给 S6（新增 PT_LOAD，BSS 零位移，根本不用改 adrp）。
    if _count_adrp_to_bss(e) > 0:
        raise ElfError(
            f'拒绝注入：本 so 有 {_count_adrp_to_bss(e)} 处 adrp 指向 BSS，'
            f'而需要在 1 页位移外扩段（S5 不适用），adrp 会失效 → 运行期 SIGSEGV')
    _hit2 = _inject_bss_safe(e, name, raw_name)
    if _hit2 is not None:
        return _hit2

    # ── S2：写进现有 PT_LOAD 内部的空洞（2026-12-10，首选）──────────
    #
    # 为什么优先于 S3：S3 要扩 PT_LOAD 的 p_filesz，而**扩它会改变映射范围**，
    # 已经因此出过两次真机故障：
    #   ① 压住 BSS     → 第三方 so 把字符串当指针解引用 → SIGSEGV
    #      （libaddressing_ffi.so，fault addr 0x20296537343737a0）
    #   ② 吞掉段头表   → 原 so 的 shdr 在 PT_LOAD 之外，扩 fsz 后它被映射进
    #      内存，与 BSS 抢地址
    #
    # S2 完全不改 PT_LOAD：找任意一个 PT_LOAD 内部「两个 section 之间的空洞」，
    # 把 新 dynstr + 新 dynamic 都写进去，然后只改 PT_DYNAMIC 指向新 dynamic。
    # 文件不增长、段表不动、BSS 不受影响。
    #
    # 判据：空洞要够放 (len(name)+1) + 新 dynamic 表，且对齐。
    _ents_now = e.dyn_entries()
    _esz = e.esz
    _new_dyn_sz = (len([1 for _, t, _ in _ents_now if t != DT_NULL]) + 2) * _esz
    _need = len(raw_name) + 16 + _new_dyn_sz      # 16 = 对齐余量
    _hit = _find_gap_in_loads(e, _need)
    if _hit is not None:
        _r = _inject_into_gap(e, name, raw_name, _ents_now, _hit)
        if _r is not None:
            return _r
        # 放不下 → 回退 S3（不静默失败）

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

    # ⚠️⚠️ 新数据必须放在【BSS 之后】（2026-12-10 真机 SIGSEGV 的根因）
    #
    # 原实现直接追加到文件尾。对「最后一段没有 BSS」的 so 没问题，但对
    # **有 BSS 的 so** 是灾难：
    #
    #   原始最后段: off=0x3e3ca0 fsz=0x2ce8 msz=0x3670
    #               虚拟 [0x3efca0, 0x3f3310)，其中 BSS = [0x3f2988, 0x3f3310)
    #   追加 7616 B 后 fsz 变成 0x5300，新数据的虚拟地址落在
    #               [0x3f2988, 0x3f4fa0) —— **正好压住原来的 BSS**
    #   → so 读 BSS 变量拿到的是我追加的 .dynstr 垃圾
    #   → 真机表现: libaddressing_ffi.so 里 x7=0x20726f7272652073
    #     （小端解出 "s error "）被当成指针解引用 → SIGSEGV
    #
    # 正确做法：文件里跳过 BSS 那么多字节（填 0），把新数据放到
    #   「虚拟地址 = 原段末尾 + BSS 大小」之后。文件会变大（填 0 的部分
    #   实际是 BSS 的磁盘镜像），但地址语义完全正确。
    #   代价：只对「最后一段有 BSS」的 so 生效，普通 so 仍是最小增长。
    # 新数据的文件偏移必须让它的【虚拟地址】落在 last 段的 memsz 之后。
    # bias = va - off，所以要 va >= last.va + last.msz
    #          → off >= last.off + last.msz
    # 文件尾可能已经在 last.off+last.fsz 之后（含 .comment/.shstrtab 等
    # 不参与 PT_LOAD 映射的内容），但那些字节的虚拟地址是「未映射」的，
    # 所以直接追加到文件尾会让新数据落在 BSS 的虚拟区间里。
    _base = max(len(d), last['off'] + last['msz'])
    new_str_off = (_base + 7) & ~7
    d.extend(b'\0' * (new_str_off - len(d)))     # 含 BSS 填充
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

    # 同上：继续往后排，不与 BSS 重叠（此时已在 BSS 之后，无需再跳）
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
    # memsz 同步增长（详见下方注释）
    #
    # 原实现 `max(msz, fsz)` 在「有 BSS 的段」上会把 BSS 吃掉：
    #   追加前: filesz=0x2ce8  memsz=0x3670  → BSS 有 0x988 字节
    #   追加后: filesz=0x5300  memsz=0x5300  → max() 取了 fsz，BSS 归零
    #   后果: 那段内存被当作「文件数据」映射，内容是我们追加的 dynstr 垃圾，
    #         而 so 里读写的是未初始化变量 → 拿到垃圾值
    #   真机表现: libaddressing_ffi.so 里 x7=0x20726f7272652073
    #             （小端解出 "s error "）被当成指针解引用 → SIGSEGV
    #
    # 正确算法: memsz 是在「原 memsz」基础上增加「文件变长的部分」——
    #   新增文件长度 = new_fsz - 原 filesz
    #   新 memsz    = 原 memsz + 新增文件长度
    # 这样 BSS（memsz - filesz）保持不变。
    new_msz = last['msz'] + (new_fsz - last['fsz'])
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
            # ⚠️ 「拒绝注入」是**预期行为**，不是失败（2026-12-10）。
            #    有些 so 注入必然产出运行期崩溃的包（BSS 位移跨页 → adrp 失效），
            #    这时主动拒绝才是对的。所以用 ⏭️ 而不是 ❌，且不计入退出码 ——
            #    否则 protect.sh 的 `set -e` 会把整条流水线杀掉（CI 实测踩过）。
            if '拒绝注入' in str(exc):
                print(f'  ⏭️  {p}: {exc}')
            else:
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
