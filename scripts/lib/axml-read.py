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
"""
import struct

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
    """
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
