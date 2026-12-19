#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""zipformat_core.py — `zip-format.py` 的 Rust 核心（ctypes 包装）

什么在这里
==========
ZIP 底层常量 + 纯函数：`find_eocd` / `read_eocd_summary` /
`iter_central_directory` / `build_lfh` / `build_cd`。实现见
`scripts/lib/zipformat/`。

**两个 reuse 脚本的核心业务不在本文件也不在 Rust**（哪些条目该共享、
偏移怎么算、中央目录怎么补）—— 它们各自的上游 ZIP 结构不同，留在原地。

为什么放 Rust（判据沿用 nox 的 noxlock，2026-12-19）
====================================================
  · Python 的 `data[pos:pos+2]` 越界是**静默短读**（只有 `struct.unpack`
    才炸）；Rust 侧所有读都是 `Result`
  · `cd_off` 是**偏移**、`total` 是**条目数** —— 两者搞混是 ZIP 解析
    最常见的错（历史实现里出现过把 `cd_size` 当条目数传）
  · 字段宽度是类型（`csize: u32`），不会像 `struct.pack('<I', ...)` 那样
    塞错类型才发现

⚠️ 没有 `libzipformat.so` 时：`ENABLED = False` → `zip-format.py` 回落它
   原有的纯 Python 实现（逐字节一致）。
⚠️ **判据是 `ENABLED`**（不是 `zipformat_core is not None`）—— 没有 .so 时
   本模块**仍能 import**（`BACKEND == 'python'`），一调就会 AttributeError。

编译：`bash scripts/lib/build-zipformat.sh`
"""
import ctypes
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))

# ⚠️ 产物不能与 .py 同名（`zipformat.so` 与 `zipformat.py` 同名 → import 会先中
#    .so → 报「不是 Python 扩展模块」）。所以叫 libzipformat.so。
_CANDS = [
    os.path.join(_HERE, 'libzipformat.so'),
    os.path.join(_HERE, 'zipformat', 'target', 'release', 'libzipformat.so'),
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
    print('⚠️ libzipformat.so 未找到 → zip-format.py 走纯 Python 实现'
          '（结果逐字节一致；要 Rust 的类型保护请跑 '
          'scripts/lib/build-zipformat.sh）', file=sys.stderr)

BACKEND = 'rust' if _LIB is not None else 'python'
ENABLED = _LIB is not None

if _LIB is not None:
    # ⚠️⚠️ argtypes 必须全设（noxlock 侧 2026-12-19 CI 踩过：不设时 Python int
    #    按 c_int(4B) 传，x86_64 第 7 个起走 8 字节栈槽 → 高半是垃圾）。
    _c = ctypes
    _LIB.zf_find_eocd.argtypes = [_c.c_void_p, _c.c_size_t]
    _LIB.zf_find_eocd.restype = _c.c_int64
    _LIB.zf_eocd_summary.argtypes = [_c.c_void_p, _c.c_size_t, _c.c_void_p]
    _LIB.zf_eocd_summary.restype = _c.c_int
    _LIB.zf_iter_cd.argtypes = [
        _c.c_void_p, _c.c_size_t, _c.c_uint32, _c.c_uint16, _c.c_int,
        _c.c_void_p, _c.c_size_t, _c.c_void_p, _c.c_size_t]
    _LIB.zf_iter_cd.restype = _c.c_int64
    _LIB.zf_build_lfh.argtypes = [
        _c.c_void_p, _c.c_size_t, _c.c_uint16, _c.c_uint16, _c.c_uint16,
        _c.c_uint32, _c.c_uint32, _c.c_uint32, _c.c_void_p, _c.c_size_t,
        _c.c_uint16, _c.c_void_p, _c.c_size_t]
    _LIB.zf_build_lfh.restype = _c.c_int64
    _LIB.zf_build_cd.argtypes = [
        _c.c_void_p, _c.c_size_t, _c.c_uint16, _c.c_uint32, _c.c_uint32,
        _c.c_uint32, _c.c_uint32, _c.c_uint16, _c.c_uint16, _c.c_uint16,
        _c.c_void_p, _c.c_size_t, _c.c_void_p, _c.c_size_t,
        _c.c_void_p, _c.c_size_t]
    _LIB.zf_build_cd.restype = _c.c_int64


class ZipFormatErr(ValueError):
    """ZIP 结构异常（与 zip-format.py 的 ZipFormatError 对齐）。"""


def _buf(b):
    n = len(b)
    if n == 0:
        return (ctypes.c_ubyte * 1)()
    return (ctypes.c_ubyte * n).from_buffer_copy(b)


def _tobytes(a, n):
    return bytes(memoryview(a).cast('B')[:n]) if n else b''


def find_eocd(data):
    """定位 EOCD，返回起始偏移；找不到返回 None。

    ⚠️ 不能简单 rfind：comment 字段可含 EOCD 签名的字面字节。
    """
    b = _buf(data)
    r = int(_LIB.zf_find_eocd(b, len(data)))
    return r if r >= 0 else None


def read_eocd_summary(data):
    """{total, cd_size, cd_off} 或 None。"""
    out = (ctypes.c_uint64 * 4)()
    rc = _LIB.zf_eocd_summary(_buf(data), len(data), out)
    if rc != 0:
        return None
    return {'total': int(out[0]), 'cd_size': int(out[1]), 'cd_off': int(out[2])}


def iter_central_directory(data, cd_off=None, total=None):
    """迭代中央目录：dict(name, method, crc, csize, fsize, lfh_off, cd_hdr_off)。"""
    use_args = 1 if (cd_off is not None and total is not None) else 0
    co = int(cd_off or 0)
    tot = int(total or 0)
    b = _buf(data)
    cap = 256
    while True:
        out = (ctypes.c_uint64 * (cap * 7))()
        nm = (ctypes.c_ubyte * (cap * 64))()
        n = int(_LIB.zf_iter_cd(b, len(data), co, tot, use_args,
                                out, cap, nm, cap * 64))
        if n == -2:              # cap 不够 → 加倍重试
            cap *= 2
            continue
        if n < 0:
            raise ZipFormatErr('找不到 EOCD' if use_args == 0
                               else '中央目录条目非法或越界')
        names = _tobytes(nm, cap * 64)
        pos = 0
        for i in range(n):
            ln = int(out[i * 7])
            yield {'name': names[pos:pos + ln].decode('utf-8', 'replace'),
                   'method': int(out[i * 7 + 1]), 'crc': int(out[i * 7 + 2]),
                   'csize': int(out[i * 7 + 3]), 'fsize': int(out[i * 7 + 4]),
                   'lfh_off': int(out[i * 7 + 5]),
                   'cd_hdr_off': int(out[i * 7 + 6])}
            pos += ln
        return


def build_lfh(name, method=0, mtime=0, mdate=0, crc=0, csize=0, fsize=0,
              extra=b'', version=20):
    """构造 Local File Header（不含数据）。"""
    nb = name.encode('utf-8')
    cap = 30 + len(nb) + len(extra) + 64
    out = (ctypes.c_ubyte * cap)()
    n = int(_LIB.zf_build_lfh(_buf(nb), len(nb), method, mtime, mdate,
                              crc, csize, fsize, _buf(extra), len(extra),
                              version, out, cap))
    if n == -2:
        out = (ctypes.c_ubyte * (cap * 4))()
        n = int(_LIB.zf_build_lfh(_buf(nb), len(nb), method, mtime, mdate,
                                  crc, csize, fsize, _buf(extra), len(extra),
                                  version, out, cap * 4))
    if n < 0:
        raise ZipFormatErr('build_lfh 失败')
    return _tobytes(out, n)


def build_cd(name, method, crc, csize, fsize, lfh_off,
             flags=0, mtime=0, mdate=0x0021, extra=b'', comment=b''):
    """构造 Central Directory Header 记录。"""
    nb = name.encode('utf-8')
    cap = 46 + len(nb) + len(extra) + len(comment) + 64
    out = (ctypes.c_ubyte * cap)()
    n = int(_LIB.zf_build_cd(_buf(nb), len(nb), method, crc, csize, fsize,
                             lfh_off, flags, mtime, mdate,
                             _buf(extra), len(extra), _buf(comment),
                             len(comment), out, cap))
    if n == -2:
        out = (ctypes.c_ubyte * (cap * 4))()
        n = int(_LIB.zf_build_cd(_buf(nb), len(nb), method, crc, csize, fsize,
                                 lfh_off, flags, mtime, mdate,
                                 _buf(extra), len(extra), _buf(comment),
                                 len(comment), out, cap * 4))
    if n < 0:
        raise ZipFormatErr('build_cd 失败')
    return _tobytes(out, n)
