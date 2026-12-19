#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""axmlcore.py — `axml_edit.py` 的 Rust 核心（ctypes 包装）

什么在这里
==========
二进制 AXML 的**结构读写层**：字符串池（UTF-8 / UTF-16 两套长度前缀）、
chunk 遍历、START_ELEMENT 的属性数组。实现见 `scripts/uncheck/axmlcore/`。

**改写策略仍留在 `axml_edit.py`**（`set_app_name` / `add_provider` /
`_rewrite` 的 resourceId 升序插入 ……）—— 那些是业务判断。

为什么放 Rust（判据沿用 nox 的 noxlock，2026-12-19）
====================================================
  · Python 的 `data[a:b]` 越界是**静默短读**；这里的读是 `Result`
  · 字符串池 `serialize()` 要**重算每个字符串的 offset** —— 算错就是
    「格式对但语义错」（系统读不出属性 / androguard 解析崩）
  · UTF-8 池有**两个长度前缀**（先是字符数、再是字节数）—— 写反了池全错
  · `base = elem_off + hsize + attr_start`（不是 `+ attr_start`）——
    实测踩过：chunk@5064 hsize=16 attrStart=20 → 5064+16+20=5100 才对

⚠️ 没有 `libaxmlcore.so` 时：`ENABLED = False` → `axml_edit.py` 回落它原有的
   纯 Python 实现（逐字节一致）。
⚠️ **判据是 `ENABLED`**（不是 `axmlcore is not None`）—— 没有 .so 时本模块
   **仍能 import**（`BACKEND == 'python'`），一调就会 AttributeError。

编译：`bash scripts/uncheck/build-axmlcore.sh`
"""
import ctypes
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))

# ⚠️ 产物不能与 .py 同名（`axmlcore.so` 与 `axmlcore.py` 同名 → import 会先中
#    .so → 报「不是 Python 扩展模块」）。所以叫 libaxmlcore.so。
_CANDS = [
    os.path.join(_HERE, 'libaxmlcore.so'),
    os.path.join(_HERE, 'axmlcore', 'target', 'release', 'libaxmlcore.so'),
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
    print('⚠️ libaxmlcore.so 未找到 → axml_edit.py 走纯 Python 实现'
          '（结果逐字节一致；要 Rust 的类型保护请跑 '
          'scripts/uncheck/build-axmlcore.sh）', file=sys.stderr)

BACKEND = 'rust' if _LIB is not None else 'python'
ENABLED = _LIB is not None

if _LIB is not None:
    # ⚠️⚠️ argtypes 必须全设（noxlock 侧 2026-12-19 CI 踩过：不设时 Python int
    #    按 c_int(4B) 传，x86_64 第 7 个起走 8 字节栈槽 → 高半是垃圾）。
    _c = ctypes
    _LIB.axn_pool_open.argtypes = [_c.c_void_p, _c.c_size_t, _c.c_size_t]
    _LIB.axn_pool_open.restype = _c.c_void_p
    _LIB.axn_pool_free.argtypes = [_c.c_void_p]
    _LIB.axn_pool_free.restype = None
    _LIB.axn_pool_errmsg.argtypes = [_c.c_void_p, _c.c_size_t, _c.c_size_t,
                                     _c.c_void_p, _c.c_size_t]
    _LIB.axn_pool_errmsg.restype = _c.c_int
    _LIB.axn_pool_header.argtypes = [_c.c_void_p, _c.c_void_p]
    _LIB.axn_pool_header.restype = _c.c_int
    _LIB.axn_pool_count.argtypes = [_c.c_void_p]
    _LIB.axn_pool_count.restype = _c.c_uint64
    _LIB.axn_pool_get.argtypes = [_c.c_void_p, _c.c_uint64, _c.c_void_p,
                                  _c.c_size_t]
    _LIB.axn_pool_get.restype = _c.c_int
    _LIB.axn_pool_index_of.argtypes = [_c.c_void_p, _c.c_void_p, _c.c_size_t]
    _LIB.axn_pool_index_of.restype = _c.c_int
    _LIB.axn_pool_add.argtypes = [_c.c_void_p, _c.c_void_p, _c.c_size_t]
    _LIB.axn_pool_add.restype = _c.c_int
    _LIB.axn_pool_serialize.argtypes = [_c.c_void_p, _c.c_void_p, _c.c_size_t]
    _LIB.axn_pool_serialize.restype = _c.c_int64
    _LIB.axn_iter_chunks.argtypes = [_c.c_void_p, _c.c_size_t, _c.c_size_t,
                                     _c.c_void_p, _c.c_size_t]
    _LIB.axn_iter_chunks.restype = _c.c_int64
    _LIB.axn_read_attrs.argtypes = [
        _c.c_void_p, _c.c_size_t, _c.c_size_t, _c.c_uint16, _c.c_uint16,
        _c.c_uint16, _c.c_uint16, _c.c_void_p, _c.c_size_t]
    _LIB.axn_read_attrs.restype = _c.c_int64
    _LIB.axn_find_application.argtypes = [_c.c_void_p, _c.c_size_t,
                                          _c.c_void_p, _c.c_void_p]
    _LIB.axn_find_application.restype = _c.c_int
    _LIB.axn_encode_string.argtypes = [_c.c_void_p, _c.c_size_t, _c.c_int,
                                       _c.c_void_p, _c.c_size_t]
    _LIB.axn_encode_string.restype = _c.c_int64


class AxmlErr(ValueError):
    """AXML 解析失败（与 axml_edit.py 的 AxmlError 对齐）。"""


def _buf(b):
    n = len(b)
    if n == 0:
        return (ctypes.c_ubyte * 1)()
    return (ctypes.c_ubyte * n).from_buffer_copy(b)


def _tobytes(a, n):
    return bytes(memoryview(a).cast('B')[:n]) if n else b''


def pool_errmsg(data, off):
    """池解析失败原因。"""
    if _LIB is None:
        return ''
    b = _buf(data)
    out = (ctypes.c_ubyte * 256)()
    rc = _LIB.axn_pool_errmsg(b, len(data), off, out, 256)
    if rc == 0:
        return ''
    return _tobytes(out, 256).split(b'\0', 1)[0].decode('utf-8', 'replace')


class StringPool:
    """字符串池（与 axml_edit.py 的 `StringPool` 同 API 子集）。

    ⚠️ 与 Python 版不同的是：`strings` 是 Python list（每次读快照）；
       `add()` 会**同时**改 Rust 侧与这份 list（两边同步）。
    """

    def __init__(self, data, off):
        self._b = _buf(data)
        self._h = _LIB.axn_pool_open(self._b, len(data), off)
        if not self._h:
            raise AxmlErr(pool_errmsg(data, off) or '字符串池解析失败')
        hdr = (ctypes.c_uint64 * 8)()
        if _LIB.axn_pool_header(self._h, hdr) != 0:
            self._close()
            raise AxmlErr('字符串池头部读取失败')
        (self.utf8, self.strcount, self.stylecount, self.flags,
         self.strstart, self.stylestart, self.chunk_size,
         self.header_size) = tuple(hdr)
        self.utf8 = bool(self.utf8)
        self.off = off
        self.base = off + self.strstart

    def _close(self):
        if getattr(self, '_h', None):
            _LIB.axn_pool_free(self._h)
            self._h = None

    def __del__(self):
        try:
            self._close()
        except Exception:
            pass

    @property
    def strings(self):
        """当前池里的全部字符串（**快照** —— 每次访问从 Rust 取）。"""
        n = int(_LIB.axn_pool_count(self._h))
        out = []
        for i in range(n):
            ob = (ctypes.c_ubyte * 4096)()
            ln = _LIB.axn_pool_get(self._h, i, ob, 4096)
            out.append(_tobytes(ob, ln).decode('utf-8', 'replace') if ln >= 0 else '')
        return out

    @property
    def offsets(self):
        """占位兼容（Python 版有 `self.offsets`；Rust 侧不暴露逐项 offset）。"""
        return []

    def index_of(self, s):
        b = _buf(s.encode('utf-8'))
        return int(_LIB.axn_pool_index_of(self._h, b, len(s.encode('utf-8'))))

    def add(self, s):
        b = _buf(s.encode('utf-8'))
        idx = int(_LIB.axn_pool_add(self._h, b, len(s.encode('utf-8'))))
        self.strcount = int(_LIB.axn_pool_count(self._h))
        return idx

    def serialize(self):
        # 先探大小（cap=0 → -2 表示不够）
        n = int(_LIB.axn_pool_serialize(self._h, None, 0))
        if n < 0:
            # -2 = cap 不够 → 用一个大缓冲重试
            big = 1 << 20
            out = (ctypes.c_ubyte * big)()
            n = int(_LIB.axn_pool_serialize(self._h, out, big))
            if n < 0:
                raise AxmlErr('字符串池序列化失败')
            return _tobytes(out, n)
        out = (ctypes.c_ubyte * max(n, 1))()
        n2 = int(_LIB.axn_pool_serialize(self._h, out, n))
        if n2 < 0:
            raise AxmlErr('字符串池序列化失败')
        return _tobytes(out, n2)


def iter_chunks(data, start=8):
    """产出 (chunk_type, offset, header_size, size)。

    ⚠️ 默认从 8 开始：AXML 文件最外层是 RES_XML_TYPE 容器 chunk（head 8 字节），
    真正的字符串池/元素都在它内部。从 0 开始只看得到容器本身。
    """
    cap = 4096
    while True:
        out = (ctypes.c_uint64 * (cap * 4))()
        n = int(_LIB.axn_iter_chunks(_buf(data), len(data), start, out, cap))
        if n == -2:          # cap 不够 → 加倍重试
            cap *= 2
            continue
        if n < 0:
            raise AxmlErr('chunk 遍历失败（尺寸异常）')
        for i in range(n):
            yield (int(out[i * 4]), int(out[i * 4 + 1]),
                   int(out[i * 4 + 2]), int(out[i * 4 + 3]))
        return


def read_attrs(data, elem_off, hsize, attr_start, attr_count, attr_size):
    """读出一个 START_ELEMENT 的所有属性：[(ns, name, raw, vtype, vdata)]。

    ⚠️ `vtype` 是 `data[p+12]`（Res_value.size，恒 8）——axml_edit 的读法。
       要真正的 dataType 用 `read_attrs_full()`（第 6 列 dtype，0x12=BOOLEAN）。
    """
    cap = max(int(attr_count), 1) + 8
    out = (ctypes.c_uint64 * (cap * 6))()
    n = int(_LIB.axn_read_attrs(_buf(data), len(data), elem_off, hsize,
                                attr_start, attr_count, attr_size, out, cap))
    if n == -2:
        return read_attrs(data, elem_off, hsize, attr_start, attr_count,
                          attr_size)
    if n < 0:
        raise AxmlErr('属性读取失败')
    return [(int(out[i * 6]), int(out[i * 6 + 1]), int(out[i * 6 + 2]),
             int(out[i * 6 + 3]), int(out[i * 6 + 4])) for i in range(n)]


def read_attrs_full(data, elem_off, hsize, attr_start, attr_count, attr_size):
    """同 read_attrs，但多一列 dtype（真正的 dataType, data[p+15]）。

    `axml-read.py` 的 `iter_start_elements` 要的就是这个语义：
    它的 attrs[3] 是 dataType（0x12=BOOLEAN），而 `set_boolean_attr`
    会校验 attr type == 0x12 —— 用 vtype（恒 8）会全部判成「类型异常」。
    """
    cap = max(int(attr_count), 1) + 8
    out = (ctypes.c_uint64 * (cap * 6))()
    n = int(_LIB.axn_read_attrs(_buf(data), len(data), elem_off, hsize,
                                attr_start, attr_count, attr_size, out, cap))
    if n == -2:
        return read_attrs_full(data, elem_off, hsize, attr_start, attr_count,
                               attr_size)
    if n < 0:
        raise AxmlErr('属性读取失败')
    return [(int(out[i * 6]), int(out[i * 6 + 1]), int(out[i * 6 + 2]),
             int(out[i * 6 + 3]), int(out[i * 6 + 4]), int(out[i * 6 + 5]))
            for i in range(n)]


def find_application_element(data, pool):
    """找 <application> 的 START_ELEMENT，返回 (off,hsize,size,attrStart,attrCount,attrSize) 或 None。"""
    out = (ctypes.c_uint64 * 6)()
    rc = _LIB.axn_find_application(_buf(data), len(data), pool._h, out)
    if rc < 0:
        raise AxmlErr('找 <application> 失败')
    if rc == 0:
        return None
    return (int(out[0]), int(out[1]), int(out[2]), int(out[3]),
            int(out[4]), int(out[5]))


def encode_string(s, utf8=True):
    """编码一条池内字符串（与 Rust 侧同规则）。"""
    b = s.encode('utf-8')
    out = (ctypes.c_ubyte * 4096)()
    n = int(_LIB.axn_encode_string(_buf(b), len(b), 1 if utf8 else 0, out, 4096))
    if n < 0:
        raise AxmlErr('encode_string 失败')
    return _tobytes(out, n)
