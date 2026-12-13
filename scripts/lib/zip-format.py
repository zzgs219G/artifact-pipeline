#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""zip-format.py — ZIP 格式的底层常量与序列化（2026-12-13）

═══════════════════════════════════════════════════════════════════════
为什么需要
═══════════════════════════════════════════════════════════════════════
行级相似度扫描发现 `repack/partial-reuse.py` ⟷ `uncheck/zip-reuse.py`
有 10 个重复代码块，全都是 ZIP 格式的底层细节：

    · 签名常量（LFH / CD / EOCD）
    · Local File Header 的字段顺序与 struct.pack 参数
    · EOCD 定位（rfind 签名 + 校验 comment 长度）

ZIP 格式是**固定规范**（PKWARE APPNOTE），与业务无关 —— 换个调用方
答案完全一样，属于该统一的那类。

═══════════════════════════════════════════════════════════════════════
⚠️ 边界：本模块**只放格式常量与纯函数**
═══════════════════════════════════════════════════════════════════════
两个 reuse 脚本的核心业务（哪些条目该共享、偏移怎么算、中央目录怎么补）
**不在这里**，也不该合并 —— 它们的上游 ZIP 结构不同（一个有加固壳、
一个是去校验产物），将来会各自演化。

判据仍是 AGENTS.md §2.9 那条：**换个调用方，答案是否完全一样**。
"LFH 的字段顺序" 一样 → 进来；"哪些条目值得共享" 不一样 → 留在原地。
"""
import struct

# ── 签名（PKWARE APPNOTE 4.3.x）──────────────────────────────────────
LFH_SIG = b'PK\x03\x04'          # Local File Header
CD_SIG = b'PK\x01\x02'           # Central Directory Header
EOCD_SIG = b'PK\x05\x06'         # End of Central Directory
EOCD_MIN_SIZE = 22               # EOCD 固定部分（不含 comment）

# Local File Header 固定部分之外的字段宽度（用于算「LFH 总长」）
LFH_FIXED = 30                   # sig(4) ver(2) flags(2) method(2) time(2)
                                 # date(2) crc(4) csize(4) fsize(4) nlen(2) elen(2)


def build_lfh(name, method=0, mtime=0, mdate=0, crc=0, csize=0, fsize=0,
              extra=b'', version=20):
    """构造一个 Local File Header（不含数据）。

    Args:
        name:     条目名（str，按 UTF-8 编码；调用方负责决定是否设 flag 0x800）
        method:   压缩方法（0 = stored，8 = deflate）
        mtime/mdate: DOS 时间/日期
        crc/csize/fsize: 与中央目录必须**逐字节一致**，否则解压失败
        extra:    extra field 原始字节
        version:  version needed to extract（20 = 2.0）

    ⚠️ 字段顺序是 ZIP 规范的硬约束，不是随便排的：
        sig(4) version(2) flags(2) method(2) mtime(2) mdate(2)
        crc(4) csize(4) fsize(4) name_len(2) extra_len(2) name extra
    """
    nb = name.encode('utf-8')
    return (LFH_SIG
            + struct.pack('<HHHHH', version, 0, method, mtime, mdate)
            + struct.pack('<III', crc, csize, fsize)
            + struct.pack('<HH', len(nb), len(extra))
            + nb + extra)


def find_eocd(data):
    """定位 EOCD，返回起始偏移；找不到返回 None。

    ⚠️ 不能简单 `data.rfind(EOCD_SIG)`：ZIP 的 comment 字段**可以包含
       EOCD 签名的字面字节**（用户/工具写入的注释），rfind 可能命中注释里的
       假签名。正确做法是从尾部往前扫，每个命中都验证「comment 长度是否
       恰好等于文件尾剩余字节数」。

    这是 `file(1)` / `zipfile` 的标准做法，两个 reuse 脚本各自实现了一份。
    """
    n = len(data)
    if n < EOCD_MIN_SIZE:
        return None
    tail = n - EOCD_MIN_SIZE
    # comment 最长 65535，所以最多往前扫 65535+22 字节
    lo = max(0, n - EOCD_MIN_SIZE - 0xFFFF)
    pos = tail
    while pos >= lo:
        pos = data.rfind(EOCD_SIG, lo, pos + 4)
        if pos < 0:
            return None
        if pos + EOCD_MIN_SIZE > n:
            pos -= 1
            continue
        comment_len = struct.unpack('<H', data[pos + 20:pos + 22])[0]
        if pos + EOCD_MIN_SIZE + comment_len == n:
            return pos                   # 长度对上了，这才是真 EOCD
        pos -= 1
    return None
