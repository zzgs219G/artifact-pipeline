#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""axml-read.py — 二进制 AXML **读取**的单一真相（2026-12-13）

═══════════════════════════════════════════════════════════════════════
为什么需要（用户问「还有没有重复的地方」，扫描发现）
═══════════════════════════════════════════════════════════════════════
行级相似度扫描（6 行窗口跨文件比对）显示，重复最严重的一对是：

    repack/patch-debuggable.py  ⟷  repack/patch-extractnativelibs.py
    → 33 个重复代码块

两者都是「二进制 AXML 原位改写某个 boolean 属性」，核心解析层完全一样：
`_iter_chunks` / `_parse_string_pool`。而 `uncheck/axml_edit.py` 里还有
第三份更完善的实现（`iter_chunks` / `StringPool`）。

═══════════════════════════════════════════════════════════════════════
⚠️ 本模块只做「读取」——刻意不含「改写」
═══════════════════════════════════════════════════════════════════════
改写（`axml_edit.set_app_name` / `add_provider`）留在 `uncheck/axml_edit.py`：

    · 读取错了 = 结论错（能测出来）
    · 改写错了 = **产物坏**（装机才发现，且可能静默）

两者风险等级不同，合并到一个模块会让人以为「读懂了就能改」。
这是 `AGENTS.md` §2.9 里「换个调用方答案是否一样」之外的第二条边界：
**风险等级不同的代码，即使算法相似也不合并。**

═══════════════════════════════════════════════════════════════════════
API
═══════════════════════════════════════════════════════════════════════
    is_axml(data)                   → bool（头 4 字节 03 00 08 00）
    iter_chunks(data, strict=...)   → (ctype, off, hsize, size) 迭代
    read_string_pool(data, off)     → [str] 字符串池（UTF-8 顺序）
    find_string_index(pool, s)      → int 或 None
    iter_start_elements(data, pool) → (off, hsize, size, name, attrs) 迭代

`strict` 的语义（这是三份实现唯一的真实差异，做成参数而不是分叉）：
    strict=True  → chunk 尺寸异常**抛 AxmlError**（axml_edit 的行为：
                   结构损坏必须让调用方知道，否则会静默读到半截）
    strict=False → 静默停止迭代（两个 patch 脚本的行为：它们只需要找
                   一个属性，遇到不认识的结构跳过即可，不该因此失败）

═══════════════════════════════════════════════════════════════════════
Rust 核心（2026-12-19，候选①）
═══════════════════════════════════════════════════════════════════════
结构**读取**层接 `scripts/uncheck/axmlcore/`（复用 axml_edit 那份，零新增 Rust）。
`_AC.ENABLED` 为真走 Rust，否则回落本文件的纯 Python 实现（逐字节一致）。

⚠️ 两边的属性元组**语义不同**，别接错：
      本文件 iter_start_elements 的 attrs[3] = **dataType**（0x12=BOOLEAN）
      axml_edit.read_attrs 的 vtype              = data[p+12] = size 低字节（恒 8）
   → 所以用 `axmlcore.read_attrs_full()`（第 6 列 dtype），不是 `read_attrs()`。
     `set_boolean_attr` 校验 `type == 0x12`，用错列会把所有属性判成「类型异常」。
"""
import os as _os
import struct

# ── Rust 核心（2026-12-19，候选①）────────────────────────────────────
# `scripts/uncheck/axmlcore/`（axml_edit 那份）+ ctypes 包装 axmlcore.py。
# ⚠️ 没有 libaxmlcore.so → `_AC.ENABLED=False` → 回落本文件纯 Python
#    （逐字节一致，由 test_axml_read.py 的 Rust↔Python 对拍钉住）。
# ⚠️ 判据是 `ENABLED` 不是 `_AC is not None` —— 没 .so 时模块仍能 import。
_HERE = _os.path.dirname(_os.path.abspath(__file__))
_AC = None
try:
    import importlib.util as _ilu
    _p = _os.path.join(_os.path.dirname(_HERE), 'uncheck', 'axmlcore.py')
    if _os.path.isfile(_p):
        _sp = _ilu.spec_from_file_location('_axmlcore', _p)
        _mm = _ilu.module_from_spec(_sp)
        _sp.loader.exec_module(_mm)
        _AC = _mm
except Exception:                 # noqa: BLE001
    _AC = None

BACKEND = ('rust' if (_AC is not None and getattr(_AC, 'ENABLED', False))
           else 'python')
ENABLED = BACKEND == 'rust'

# chunk 类型（AXML 规范）
RES_STRING_POOL_TYPE = 0x0001
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103
NO_INDEX = 0xFFFFFFFF


class AxmlError(Exception):
    """AXML 结构异常。与 uncheck/axml_edit.py 的 AxmlError 同名同义 ——
    调用方可以 `except axml_read.AxmlError` 统一处理读取错误。"""


def is_axml(data):
    """头 4 字节是否为 AXML 魔数 0x00080003（小端 03 00 08 00）。"""
    return isinstance(data, (bytes, bytearray)) and len(data) >= 8 \
        and data[:4] == b'\x03\x00\x08\x00'


def iter_chunks(data, strict=True, start=8):
    """迭代 AXML 的顶层 chunk，产出 (ctype, off, hsize, size)。

    ⚠️ 默认从 8 开始：文件最外层是 RES_XML_TYPE 容器 chunk（8 字节头，
    size 覆盖整个文件），真正的字符串池/元素都在它**内部**。
    从 0 开始遍历只会看到容器自己（实测踩过：报「找不到字符串池」）。

    strict=True  → 尺寸异常抛 AxmlError（结构损坏不可静默）
    strict=False → 静默停止（调用方只是找一个属性，容忍未知结构）

    ⚠️ 2026-12-19：只有 `strict=True` 才走 Rust —— Rust 的 `axn_iter_chunks`
      是「先全量解析成 Vec，任一 chunk 坏就整体 Err」，而 `strict=False`
      要的语义是「**边给边停**」（前面好的 chunk 要照给）。两者不同，
      所以 strict=False 保留纯 Python 路径（不能把它的调用方改成 fail-closed）。
    """
    if ENABLED and strict:
        try:
            for c in _AC.iter_chunks(data, start):
                yield c
        except AxmlError:
            raise
        except Exception as e:                       # _AC.AxmlErr 等
            raise AxmlError(str(e)) from e
        return
    off = start
    n = len(data)
    while off + 8 <= n:
        ctype, hsize, size = struct.unpack_from('<HHI', data, off)
        if size < 8 or off + size > n:
            if strict:
                raise AxmlError(
                    f'chunk 尺寸异常 @0x{off:x}: type=0x{ctype:04x} size={size}')
            return
        yield (ctype, off, hsize, size)
        off += size


def read_string_pool(data, off):
    """读字符串池。off 是 STRING_POOL chunk 的起始偏移。

    返回字符串列表（按索引顺序）。AXML 的字符串池是「长度前缀 + UTF-8」
    或「UTF-16」两种编码，由 chunk 头的 flags 决定（0x100 = UTF-8）。
    """
    if ENABLED:
        try:
            return list(_AC.StringPool(data, off).strings)
        except AxmlError:
            raise
        except Exception as e:                       # _AC.AxmlErr
            raise AxmlError(str(e)) from e
    _ctype, hsize, size = struct.unpack_from('<HHI', data, off)
    if _ctype != RES_STRING_POOL_TYPE:
        raise AxmlError(f'@0x{off:x} 不是字符串池 (type=0x{_ctype:04x})')

    # ResStringPool_header: type(2) hsize(2) size(4) count(4) styles(4) flags(4)
    #                       stringsStart(4) stylesStart(4)  → 共 28 字节
    count, _styles, flags, strings_start = struct.unpack_from(
        '<IIII', data, off + 8)
    utf8 = bool(flags & 0x100)
    base = off + strings_start

    out = []
    # 偏移表紧跟 header（每项 4 字节）
    for i in range(count):
        sp_off = struct.unpack_from('<I', data, off + hsize + i * 4)[0]
        p = base + sp_off
        if utf8:
            # UTF-8：先 1~2 字节的 UTF-16 长度，再 1~2 字节的字节长度
            # ⚠️ 这两个长度都可能是 2 字节（& 0x80 标志），不能只读 1 字节
            n1 = data[p]
            p += 1
            if n1 & 0x80:
                p += 1                       # 跳过长度的高字节
            n2 = data[p]
            p += 1
            if n2 & 0x80:
                blen = ((n2 & 0x7f) << 8) | data[p]
                p += 1
            else:
                blen = n2
            out.append(data[p:p + blen].decode('utf-8', 'replace'))
        else:
            # UTF-16：长度是 **2 字节小端**（不是规范文档说的「1~2 字节、高位
            # 0x80 控制」）。2026-12-13 实测 样本.apk 的 manifest：
            #
            #   05 00 74 00 68 00 65 00 6d 00 65 00 00 00
            #   └len┘ └────── "theme" 的 UTF-16LE ──────┘ └终止┘
            #   共 14 字节 = 2(长度) + 10(字符) + 2(终止)
            #
            # 按「1 字节长度 + 高位判断」读会错位一个字节，把 "theme" 解成
            # 「琀栀攀洀攀」（每个字符被当成上一个的低字节+下一个的 00）。
            n = data[p] | (data[p + 1] << 8)
            p += 2
            out.append(data[p:p + n * 2].decode('utf-16-le', 'replace'))
    return out


def find_string_index(pool, s):
    """在字符串池里找 s，返回索引；找不到返回 None（不是 -1 —— 调用方
    用 `is None` 判断，避免「忘了检查 -1」这类 bug）。"""
    try:
        return pool.index(s)
    except ValueError:
        return None


def iter_start_elements(data, pool, strict=False):
    """迭代所有 START_ELEMENT，产出 (off, hsize, size, name, attrs)。

    attrs: [(ns, name, raw, type, data)]，字段含义同 AXML 规范：
      ns/name/raw 是字符串池索引（NO_INDEX 表示无），
      type 是值类型（0x12 = BOOLEAN），data 是原始 4 字节值。

    ⚠️ 只给「读」用。要改属性请用 uncheck/axml_edit.py 的 set_app_name /
       add_provider —— 那需要重算偏移、重建 chunk，不是本模块的职责。
    """
    for (ctype, off, hsize, size) in iter_chunks(data, strict=strict):
        if ctype != RES_XML_START_ELEMENT_TYPE:
            continue
        # ResXMLTree_node: header(8) lineNumber(4) comment(4)  → node 头 16 字节
        # 之后是 ResXMLTree_attrExt: ns(4) name(4) attrStart(2) attrSize(2)
        #                            attrCount(2) idIndex(2) ...
        ns_i, name_i = struct.unpack_from('<II', data, off + hsize)
        attr_start, attr_size, attr_count, _id = struct.unpack_from(
            '<HHHH', data, off + hsize + 8)

        name = pool[name_i] if name_i < len(pool) else ''
        attrs = []
        if ENABLED:
            # ⚠️ 必须用 read_attrs_full（第 6 列 = 真正的 dataType），不是
            #    read_attrs（那个第 4 列是 size 低字节=恒 8，语义不同）。
            try:
                full = _AC.read_attrs_full(data, off, hsize, attr_start,
                                           attr_count, attr_size)
            except AxmlError:
                raise
            except Exception as e:                   # _AC.AxmlErr
                raise AxmlError(str(e)) from e
            attrs = [(a[0], a[1], a[2], a[5], a[4]) for a in full]
        else:
            # ⚠️ 属性基址是 elem_off + hsize + attr_start，不是 elem_off + attr_start
            #    （实测：chunk@5064 hsize=16 attrStart=20 →
            #      5064+20=5084 读到 ns=58 是错的，5064+16+20=5100 才对）
            base = off + hsize + attr_start
            for k in range(attr_count):
                a = base + k * attr_size
                if a + 20 > len(data):
                    break
                a_ns, a_name, a_raw = struct.unpack_from('<III', data, a)
                _vsize, _res0, a_type = struct.unpack_from('<HBB', data, a + 12)
                a_data = struct.unpack_from('<I', data, a + 16)[0]
                attrs.append((a_ns, a_name, a_raw, a_type, a_data))
        yield (off, hsize, size, name, attrs)

# ── boolean 属性的原位改写（2026-12-13 合并）────────────────────────────
#
# patch-extractnativelibs.py 与 patch-debuggable.py 的 patch_manifest
# 各有 ~55 行真实代码、行级重复 16 块。核心算法**完全相同**：
#   找字符串池 → 找属性名索引 → 遍历 START_ELEMENT 定位属性
#   → 改 4 字节 data 字段（原位，不重建 AXML）
#
# 差异只有四处，全部参数化：
#   属性名 / 目标值 / 属性不存在时的行为 / 字符串池无该名时的行为
#
# ⚠️ 最初我判定「缺省语义相反（一个抛错一个放行）→ 不该合并」。
#    那是只看差异、没看共同部分的 52 行。判据（AGENTS.md §2.9）说的是
#    「换个调用方答案是否一样」—— **核心算法一样**，差异可用参数表达，
#    所以该合并。
#
# ⚠️ 改写是**原位等尺寸**：只改 attribute 的 data 字段（4 字节），
#    不动 AXML 结构、不改任何偏移、文件大小不变。
#    这是本函数最关键的约束 —— 重建 AXML 需要重算全部 chunk 偏移，
#    历史上手拼 AXML 失败过 6 轮。

# attribute 结构：ns(4) name(4) rawValue(4) valueSize(2) res0(1) type(1) data(4)
_ATTR_FIXED = 20
_ATTR_TYPE_BOOLEAN = 0x12


def set_boolean_attr(path, attr_name, target_true,
                     missing_is_ok=False, pool_missing_is_ok=False,
                     android_ns_only=True):
    """把二进制 AXML 里某个 boolean 属性原位改成目标值。

    Args:
        path:               AXML 文件路径（会被原地改写）
        attr_name:          属性名（如 'debuggable'），**不含** android: 前缀
        target_true:        True → 写成 0xFFFFFFFF；False → 写成 0
        missing_is_ok:      属性在 manifest 里不存在时是否算成功
                            （True = 未设置即默认值，无需改写）
        pool_missing_is_ok: 字符串池里根本没有该属性名时是否算成功
        android_ns_only:    只改 android 命名空间下的属性（默认 True）
                            —— 防同名非 android 属性被误改

    Returns:
        (changed_count, message)

    Raises:
        AxmlError: 结构异常、属性类型不是 BOOLEAN、或 missing_is_ok=False
                   且找不到属性
    """
    with open(path, 'rb') as fp:
        data = bytearray(fp.read())
    if not is_axml(data):
        raise AxmlError('不是二进制 AXML（头 4 字节应为 03 00 08 00）')

    # 1) 找字符串池，定位属性名索引
    pool = None
    for (ctype, off, _hs, _sz) in iter_chunks(data, strict=False):
        if ctype == RES_STRING_POOL_TYPE:
            pool = read_string_pool(data, off)
            break
    if pool is None:
        raise AxmlError('AXML 中未找到字符串池')

    name_idx = find_string_index(pool, attr_name)
    if name_idx is None:
        if pool_missing_is_ok:
            return 0, f'字符串池无 {attr_name} 条目（未设置 = 默认值，无需改写）'
        raise AxmlError(
            f'字符串池中无 {attr_name} 条目'
            '(极少见的精简 manifest，暂不支持新增属性)')

    # 2) 遍历 START_ELEMENT，收集该属性的绝对偏移
    hits = []      # (attr_off, type, data)
    for (off, hs, _sz, elem, attrs) in iter_start_elements(data, pool):
        # 只要 android 命名空间下的（防同名非 android 属性）
        for (ns, nm, _rw, tp, dt) in attrs:
            if nm != name_idx:
                continue
            if android_ns_only and ns != NO_INDEX and ns < len(pool) \
                    and 'schemas.android.com/apk/res/android' not in pool[ns]:
                continue
            # 属性绝对偏移 = 元素属性区基址 + 序号 * 属性尺寸
            a_start, a_size = struct.unpack_from(
                '<HH', data, off + hs + 8)
            base = off + hs + a_start
            for k in range(len(attrs)):
                ao = base + k * a_size
                an = struct.unpack_from('<I', data, ao + 4)[0]
                if an == name_idx:
                    hits.append((ao, tp, dt))
                    break

    if not hits:
        if missing_is_ok:
            return 0, f'{attr_name} 未被任何元素使用（默认值，无需改写）'
        raise AxmlError(
            f'manifest 中不存在 {attr_name} 属性'
            '(原包没写该属性；需新增属性必须重建 AXML，超出本函数职责)')

    # 3) 原位改值（等尺寸，不动结构）
    want = 0xFFFFFFFF if target_true else 0
    changed = 0
    for (ao, tp, dt) in hits:
        if tp != _ATTR_TYPE_BOOLEAN:
            raise AxmlError(
                f'{attr_name} 类型异常: type=0x{tp:02x}（应为 BOOLEAN 0x12）'
                ' —— 不重建 AXML，宁失败也不产出错包')
        if dt != want:
            struct.pack_into('<I', data, ao + 16, want)
            changed += 1

    if changed:
        with open(path, 'wb') as fp:
            fp.write(bytes(data))
    return changed, f'{changed} 处改写(共 {len(hits)} 处该属性)'
