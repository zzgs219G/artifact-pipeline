#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""injectneeded.py — inject-needed 的 Rust 解析核心（ctypes 包装）

什么在这里
==========
`inject-needed.py` 里读懂 ELF 的那部分（`Elf` 类 + 相关查询）挪到了 Rust
（`scripts/repack/injectneeded/`，cdylib + C ABI）。

**注入策略（S0/S2/S3/S4/S5/S6 的 `_inject_*`）仍在 Python** —— 那是业务判断
（哪个 so 该拒绝、走哪条路），改起来要快。这里只搬「偏移算错就静默毁产物」
的结构解析层。

为什么放 Rust（判据沿用 nox 的 noxlock，2026-12-19）
====================================================
  · Python 的 `d[a:b]` 越界是**静默短读**；Rust 侧 `read(off, n) -> Result`
  · `FileOff` / `VirtAddr` / `ByteLen` 三个 newtype 互不可赋
    （本文件历史上踩过：`p_vaddr + p_filesz` 算出的**地址**当**偏移**用）
  · 按**字段名**写程序头/段头（`noxin_set_field(h, PHDR, F_P_ALIGN, ...)`）——
    历史上 `struct.pack_into('<QQ', d, h+0x30, ...)` 把 `p_align` 写 16 字节
    覆盖了下一个程序头槽的 `p_type`，毁掉 `.eh_frame`（2026-12-11 实测）

没有 .so 时
===========
`ENABLED = False` → `inject-needed.py` 回落它原有的纯 Python `Elf` 实现
（两边结果逐字节一致，见 `test_inject_needed.py` 的 T-RS 段）。
⚠️ **`ENABLED` 才是判据**（不是 `injectneeded is not None`）—— 没有 .so 时
本模块**仍能 import**（`BACKEND == 'python'`），一调就会 AttributeError。

编译：`bash scripts/repack/build-injectneeded.sh`
"""
import ctypes
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))

# ⚠️ 产物不能与 .py 同名：`injectneeded.so` 与 `injectneeded.py` 同名时
#    Python 的 import 解析会把 .so 排在 .py 前面 → 报
#    「不是 Python 扩展模块」。所以叫 libinjectneeded.so。
_CANDS = [
    os.path.join(_HERE, 'libinjectneeded.so'),
    os.path.join(_HERE, 'injectneeded', 'target', 'release', 'libinjectneeded.so'),
]

_LIB = None
for _p in _CANDS:
    if os.path.isfile(_p):
        try:
            _LIB = ctypes.CDLL(_p)
            break
        except OSError:
            _LIB = None

if _LIB is None:
    print('⚠️ libinjectneeded.so 未找到 → inject-needed.py 走纯 Python 实现'
          '（结果逐字节一致；要 Rust 的类型保护请跑 '
          'scripts/repack/build-injectneeded.sh）', file=sys.stderr)

BACKEND = 'rust' if _LIB is not None else 'python'
# ⚠️ 调用方必须判 ENABLED，不是 `injectneeded is not None`
ENABLED = _LIB is not None

# 字段 id（与 Rust 侧 F_* 常量同值）
F_P_TYPE, F_P_FLAGS, F_P_OFFSET, F_P_VADDR = 1, 2, 3, 4
F_P_PADDR, F_P_FILESZ, F_P_MEMSZ, F_P_ALIGN = 5, 6, 7, 8
F_SH_NAME, F_SH_TYPE, F_SH_ADDR, F_SH_OFFSET, F_SH_SIZE = 9, 10, 11, 12, 13

KIND_PHDR = 1
KIND_SHDR = 2

if _LIB is not None:
    # ⚠️⚠️ argtypes 必须全设（noxlock 侧 2026-12-19 CI 踩过：不设时 Python int
    #    按 c_int(4B) 传，x86_64 第 7 个起走 8 字节栈槽 → 高半是垃圾）。
    _c = ctypes
    _LIB.noxin_open.argtypes = [_c.c_void_p, _c.c_size_t]
    _LIB.noxin_open.restype = _c.c_void_p
    _LIB.noxin_free.argtypes = [_c.c_void_p]
    _LIB.noxin_free.restype = None
    _LIB.noxin_errmsg.argtypes = [_c.c_void_p, _c.c_size_t, _c.c_void_p, _c.c_size_t]
    _LIB.noxin_errmsg.restype = _c.c_int
    _LIB.noxin_is64.argtypes = [_c.c_void_p]
    _LIB.noxin_is64.restype = _c.c_int
    _LIB.noxin_esz.argtypes = [_c.c_void_p]
    _LIB.noxin_esz.restype = _c.c_uint64
    _LIB.noxin_header.argtypes = [_c.c_void_p, _c.c_void_p]
    _LIB.noxin_header.restype = _c.c_int
    _LIB.noxin_shnum.argtypes = [_c.c_void_p]
    _LIB.noxin_shnum.restype = _c.c_uint64
    _LIB.noxin_phnum.argtypes = [_c.c_void_p]
    _LIB.noxin_phnum.restype = _c.c_uint64
    _LIB.noxin_filesize.argtypes = [_c.c_void_p]
    _LIB.noxin_filesize.restype = _c.c_uint64
    _LIB.noxin_shdr.argtypes = [_c.c_void_p, _c.c_uint64, _c.c_void_p]
    _LIB.noxin_shdr.restype = _c.c_int
    _LIB.noxin_shname.argtypes = [_c.c_void_p, _c.c_uint64, _c.c_void_p, _c.c_size_t]
    _LIB.noxin_shname.restype = _c.c_int
    _LIB.noxin_find.argtypes = [_c.c_void_p, _c.c_void_p, _c.c_size_t]
    _LIB.noxin_find.restype = _c.c_int64
    _LIB.noxin_find_type.argtypes = [_c.c_void_p, _c.c_uint32]
    _LIB.noxin_find_type.restype = _c.c_int64
    _LIB.noxin_phdr.argtypes = [_c.c_void_p, _c.c_uint64, _c.c_void_p]
    _LIB.noxin_phdr.restype = _c.c_int
    _LIB.noxin_dyn.argtypes = [_c.c_void_p, _c.c_uint64, _c.c_void_p]
    _LIB.noxin_dyn.restype = _c.c_int
    _LIB.noxin_dyncount.argtypes = [_c.c_void_p]
    _LIB.noxin_dyncount.restype = _c.c_int64
    _LIB.noxin_dynstr_info.argtypes = [_c.c_void_p, _c.c_void_p]
    _LIB.noxin_dynstr_info.restype = _c.c_int
    _LIB.noxin_dynstr.argtypes = [_c.c_void_p, _c.c_void_p, _c.c_size_t]
    _LIB.noxin_dynstr.restype = _c.c_int64
    _LIB.noxin_needed_list.argtypes = [_c.c_void_p, _c.c_void_p, _c.c_size_t]
    _LIB.noxin_needed_list.restype = _c.c_int64
    _LIB.noxin_offset_of.argtypes = [_c.c_void_p, _c.c_uint64]
    _LIB.noxin_offset_of.restype = _c.c_int64
    _LIB.noxin_vaddr_of.argtypes = [_c.c_void_p, _c.c_uint64]
    _LIB.noxin_vaddr_of.restype = _c.c_int64
    _LIB.noxin_load_covers.argtypes = [_c.c_void_p, _c.c_uint64, _c.c_uint64]
    _LIB.noxin_load_covers.restype = _c.c_int
    _LIB.noxin_next_data_start.argtypes = [_c.c_void_p, _c.c_uint64]
    _LIB.noxin_next_data_start.restype = _c.c_uint64
    _LIB.noxin_read.argtypes = [_c.c_void_p, _c.c_uint64, _c.c_uint64, _c.c_void_p]
    _LIB.noxin_read.restype = _c.c_int
    _LIB.noxin_write.argtypes = [_c.c_void_p, _c.c_uint64, _c.c_void_p, _c.c_size_t]
    _LIB.noxin_write.restype = _c.c_int
    _LIB.noxin_append_zeroed.argtypes = [_c.c_void_p, _c.c_uint64, _c.c_void_p, _c.c_size_t]
    _LIB.noxin_append_zeroed.restype = _c.c_int64
    _LIB.noxin_data.argtypes = [_c.c_void_p, _c.c_void_p, _c.c_size_t]
    _LIB.noxin_data.restype = _c.c_int
    _LIB.noxin_set_field.argtypes = [_c.c_void_p, _c.c_uint32, _c.c_uint32,
                                     _c.c_uint64, _c.c_uint64]
    _LIB.noxin_set_field.restype = _c.c_int
    _LIB.noxin_get_field.argtypes = [_c.c_void_p, _c.c_uint32, _c.c_uint32,
                                     _c.c_uint64, _c.c_void_p]
    _LIB.noxin_get_field.restype = _c.c_int
    _LIB.noxin_set_dyn.argtypes = [_c.c_void_p, _c.c_uint64, _c.c_int64, _c.c_uint64]
    _LIB.noxin_set_dyn.restype = _c.c_int
    _LIB.noxin_dyn_all.argtypes = [_c.c_void_p, _c.c_void_p, _c.c_size_t]
    _LIB.noxin_dyn_all.restype = _c.c_int64


class ElfErr(ValueError):
    """ELF 解析失败（与 inject-needed.py 的 ElfError 对齐）。"""


def _buf(b):
    n = len(b)
    if n == 0:
        return (ctypes.c_ubyte * 1)()
    return (ctypes.c_ubyte * n).from_buffer_copy(b)


def _tobytes(a, n):
    return bytes(memoryview(a).cast('B')[:n]) if n else b''


def errmsg(data):
    if _LIB is None:
        return ''
    b = _buf(data)
    out = (ctypes.c_ubyte * 256)()
    rc = _LIB.noxin_errmsg(b, len(data), out, 256)
    if rc == 0:
        return ''
    return _tobytes(out, 256).split(b'\0', 1)[0].decode('utf-8', 'replace')


class Elf:
    """Rust 解析核心的薄壳 —— 与 inject-needed.py 的 `Elf` 同 API。

    ⚠️ 所有「改文件」都走 `set_field` / `set_dyn` / `write` / `append`
       （有界 + 按字段名），**不暴露裸偏移写入**。
    """

    def __init__(self, data: bytes):
        if _LIB is None:
            raise ElfErr('libinjectneeded.so 未加载（ENABLED=False）')
        self._b = _buf(data)
        self._h = _LIB.noxin_open(self._b, len(data))
        if not self._h:
            raise ElfErr(errmsg(data) or '不是 ELF 文件')
        h = self._h
        hdr = (ctypes.c_uint64 * 7)()
        if _LIB.noxin_header(h, hdr) != 0:
            _LIB.noxin_free(h)
            raise ElfErr('elf header 读取失败')
        (self.phoff, self.phentsize, self.phnum,
         self.shoff, self.shentsize, self.shnum, self.shstrndx) = tuple(hdr)
        self.is64 = bool(_LIB.noxin_is64(h))
        self.esz = int(_LIB.noxin_esz(h))

    # ── 生命周期 ────────────────────────────────────────────────
    def close(self):
        if getattr(self, '_h', None):
            _LIB.noxin_free(self._h)
            self._h = None

    def __del__(self):
        try:
            self.close()
        except Exception:
            pass

    # ── 读 ──────────────────────────────────────────────────────
    @property
    def d(self):
        """整个文件（**可变副本**）。

        ⚠️⚠️ 这个副本与 Rust 侧是**两份**（`bytearray(d)` 是复制）。
        `inject-needed.py` 里 `d = e.d; d[a:b] = ...` 这种「改完直接
        `bytes(d)` 返回」的写法仍然对（改的是这一份，返回的也是它）；
        但**改完还回头读 `e.xxx()` 就会读到旧值**。
        要改 Rust 那份 → 用 `set_sh_field` / `set_ph_field` / `write` / `append`。
        """
        n = int(_LIB.noxin_filesize(self._h))
        out = (ctypes.c_ubyte * n)()
        if _LIB.noxin_data(self._h, out, n) != 0:
            raise ElfErr('noxin_data 失败')
        return bytearray(_tobytes(out, n))

    def bytes(self):
        """整份文件（bytes）。"""
        return bytes(self.d)

    # ── 与 inject-needed.py 的 `Elf` 同形的**只读**快照属性 ────────
    #
    # 测试与 `_inject_*` 直接访问 `e._secs` / `e.sec` / `e.d`（几十处）。
    # 为了 drop-in，这里给三个同名属性。
    #
    # ⚠️ `_secs` / `sec` 是**快照**（每次访问重新从 Rust 取），不是活对象：
    #    改完字段（`set_sh_field`）要重新取。这是刻意的 —— Python 那边
    #    原地改 `e.d` 后 dict 里的 off/size 也要手工同步，两边一样。
    @property
    def _secs(self):
        """段头列表（dict 列表；与 Python 侧 `entry` 的键同形）。"""
        return self.sections()

    @property
    def sec(self):
        """{段名: 段 dict}。⚠️ 空名不入表（与 Python 侧同 —— 抹零名的 so 不能
        用 '' 当键，否则 25 个段互相覆盖成 1 个）。"""
        out = {}
        for s in self.sections():
            if s['name']:
                out[s['name']] = s
        return out

    def read(self, off, n):
        out = (ctypes.c_ubyte * max(n, 1))()
        if _LIB.noxin_read(self._h, off, n, out) != 0:
            raise ElfErr(f'read 越界: off=0x{off:x} n={n}')
        return _tobytes(out, n)

    def header(self):
        return dict(phoff=self.phoff, phentsize=self.phentsize, phnum=self.phnum,
                    shoff=self.shoff, shentsize=self.shentsize, shnum=self.shnum,
                    shstrndx=self.shstrndx)

    def sections(self):
        """[(hdr, type, addr, off, size, has_data, name)]"""
        out = []
        n = int(_LIB.noxin_shnum(self._h))
        for i in range(n):
            f = (ctypes.c_uint64 * 6)()
            if _LIB.noxin_shdr(self._h, i, f) != 0:
                break
            nb = (ctypes.c_ubyte * 256)()
            ln = _LIB.noxin_shname(self._h, i, nb, 256)
            nm = _tobytes(nb, ln).decode('utf-8', 'replace') if ln >= 0 else ''
            out.append(dict(hdr=int(f[0]), type=int(f[1]), addr=int(f[2]),
                            off=int(f[3]), size=int(f[4]),
                            has_data=bool(f[5]), name=nm, index=i))
        return out

    def find(self, name):
        """按名查段 → dict / None"""
        for s in self.sections():
            if s['name'] == name:
                return s
        return None

    def find_type(self, sh_type):
        for s in self.sections():
            if s['type'] == sh_type and s['has_data']:
                return s
        return None

    def segments(self):
        out = []
        n = int(_LIB.noxin_phnum(self._h))
        for i in range(n):
            f = (ctypes.c_uint64 * 7)()
            if _LIB.noxin_phdr(self._h, i, f) != 0:
                break
            out.append(dict(i=i, hdr=int(f[0]), type=int(f[1]), flags=int(f[2]),
                            off=int(f[3]), va=int(f[4]), fsz=int(f[5]),
                            msz=int(f[6])))
        return out

    def loads(self):
        return [s for s in self.segments() if s['type'] == 1]

    def dyn_entries(self):
        cnt = int(_LIB.noxin_dyncount(self._h))
        if cnt < 0:
            raise ElfErr('没有 .dynamic / PT_DYNAMIC（这不是可加载的 so）')
        out = []
        for k in range(cnt):
            f = (ctypes.c_uint64 * 3)()
            if _LIB.noxin_dyn(self._h, k, f) != 0:
                break
            t = int(f[1])
            if t >= 1 << 63:
                t -= 1 << 64
            out.append((int(f[0]), t, int(f[2])))
        return out

    def dynstr(self):
        n = int(_LIB.noxin_filesize(self._h))
        out = (ctypes.c_ubyte * max(n, 1))()
        ln = _LIB.noxin_dynstr(self._h, out, n)
        if ln < 0:
            raise ElfErr('没有 .dynstr 段，且 DT_STRTAB/DT_STRSZ 不全')
        return _tobytes(out, ln)

    def needed(self):
        out = (ctypes.c_ubyte * 4096)()
        ln = _LIB.noxin_needed_list(self._h, out, 4096)
        if ln < 0:
            # ⚠️ 错误文案要与 Python 侧的**判据词**一致（测试 grep 'DT_STRTAB'）：
            #    `needed()` 在 Python 侧是走 `dynstr()`，缺 DT_STRTAB 时抛的是
            #    「没有 .dynstr 段，且 DT_STRTAB/DT_STRSZ 不全 ...」。
            raise ElfErr('没有 .dynstr 段，且 DT_STRTAB/DT_STRSZ 不全'
                         '（该 so 的字符串表被剥离/加密，静态注入不可行）')
        raw = _tobytes(out, ln)
        if not raw:
            return []
        return [p.decode('ascii', 'replace') for p in raw.split(b'\0')[:-1]]

    def offset_of(self, vaddr):
        r = int(_LIB.noxin_offset_of(self._h, vaddr))
        if r < 0:
            raise ElfErr(f'虚址 0x{vaddr:x} 不在任何 PT_LOAD 内')
        return r

    def vaddr_of(self, off):
        r = int(_LIB.noxin_vaddr_of(self._h, off))
        if r < 0:
            raise ElfErr(f'偏移 0x{off:x} 不在任何 PT_LOAD 内')
        return r

    def load_covers(self, offset, length=1):
        return _LIB.noxin_load_covers(self._h, offset, length) == 1

    def next_data_start(self, tail):
        r = int(_LIB.noxin_next_data_start(self._h, tail))
        return r if r != (1 << 64) - 1 else len(self.d)

    # ── 写（按字段名 → 宽度由 Rust 侧定死，不可能写超长） ────────
    def set_sh_field(self, hdr_off, field, val):
        rc = _LIB.noxin_set_field(self._h, KIND_SHDR, field, hdr_off, val)
        if rc == -2:
            raise ElfErr(f'未知段头字段 {field}')
        if rc != 0:
            raise ElfErr('set_sh_field 越界')

    def set_ph_field(self, hdr_off, field, val):
        rc = _LIB.noxin_set_field(self._h, KIND_PHDR, field, hdr_off, val)
        if rc == -2:
            raise ElfErr(f'未知程序头字段 {field}')
        if rc != 0:
            raise ElfErr('set_ph_field 越界')

    def get_ph_field(self, hdr_off, field):
        v = ctypes.c_uint64(0)
        rc = _LIB.noxin_get_field(self._h, KIND_PHDR, field, hdr_off, ctypes.byref(v))
        if rc == -2:
            raise ElfErr(f'未知程序头字段 {field}')
        if rc != 0:
            raise ElfErr('get_ph_field 越界')
        return int(v.value)

    def set_dyn(self, off, tag, val):
        if _LIB.noxin_set_dyn(self._h, off, tag, val) != 0:
            raise ElfErr('set_dyn 越界')

    def write(self, off, data):
        b = _buf(data)
        if _LIB.noxin_write(self._h, off, b, len(data)) != 0:
            raise ElfErr(f'write 越界: off=0x{off:x} n={len(data)}')

    def append_zeroed(self, data, at=None):
        """在 `at`（默认文件尾）处写 data，中间 0 填充。返回实际偏移。"""
        if at is None:
            at = int(_LIB.noxin_filesize(self._h))
        b = _buf(data)
        r = int(_LIB.noxin_append_zeroed(self._h, at, b, len(data)))
        if r < 0:
            raise ElfErr('append_zeroed 失败')
        return r
