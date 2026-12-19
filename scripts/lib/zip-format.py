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

# ── Rust 核心（2026-12-19）────────────────────────────────────────────
#
# 本模块的纯函数（find_eocd / read_eocd_summary / iter_central_directory /
# build_lfh / build_cd）有 Rust 版：`scripts/lib/zipformat/`，包装在
# `scripts/lib/zipformat_core.py`（ctypes）。
#
# 为什么：Python 的 `data[pos:pos+2]` 越界是**静默短读**（只有
# `struct.unpack` 才炸）；Rust 侧所有读都是 `Result`。`cd_off`（偏移）与
# `total`（条目数）在 Rust 侧是两个不同类型/名字，混不起来。
#
# ⚠️ 没有 libzipformat.so → `_ZF.ENABLED=False` → 走本文件原来的纯 Python
#    实现（逐字节一致）。判据是 `ENABLED` 不是 `is not None`。
_ZF = None
try:
    from scripts.lib import zipformat_core as _ZF  # noqa: E402
except Exception:
    try:
        import importlib.util as _ilu
        import os as _os
        _p = _os.path.join(_os.path.dirname(_os.path.abspath(__file__)),
                           'zipformat_core.py')
        if _os.path.isfile(_p):
            _sp = _ilu.spec_from_file_location('_zipformat_core', _p)
            _mm = _ilu.module_from_spec(_sp)
            _sp.loader.exec_module(_mm)
            _ZF = _mm
    except Exception:
        _ZF = None


def _rust():
    return _ZF is not None and getattr(_ZF, 'ENABLED', False)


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
    if _rust():
        return _ZF.build_lfh(name, method, mtime, mdate, crc, csize, fsize,
                             extra, version)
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
    if _rust():
        return _ZF.find_eocd(data)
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

# ── 中央目录解析（2026-12-13 合并）────────────────────────────────────
#
# `repack/partial-reuse.py` 与 `uncheck/zip-reuse.py` 各自实现了同一套
# ZIP 中央目录解析（行级重复 10 块）：EOCD 字段布局、CD 记录字段偏移、
# 名字/extra/comment 长度累加。ZIP 格式是固定规范 —— 换调用方答案一样。
#
# ⚠️ 只抽**解析**，不抽业务：两个脚本各自的"哪些条目值得共享、偏移怎么算"
#    留在原地（上游 ZIP 结构不同，将来会各自演化）。

EOCD_FIXED = 22
CD_FIXED = 46


def read_eocd_summary(data):
    """读 EOCD 里的汇总字段。

    Returns:
        dict(total, cd_size, cd_off) 或 None（找不到 EOCD）

    布局（EOCD 起始处）：
        +0  sig(4)  +4 disk(2)  +6 cd_disk(2)  +8 entries_disk(2)
        +10 entries_total(2)  +12 cd_size(4)  +16 cd_off(4)  +20 comment_len(2)
    """
    if _rust():
        return _ZF.read_eocd_summary(data)
    off = find_eocd(data)
    if off is None:
        return None
    return {
        'total': struct.unpack('<H', data[off + 10:off + 12])[0],
        'cd_size': struct.unpack('<I', data[off + 12:off + 16])[0],
        'cd_off': struct.unpack('<I', data[off + 16:off + 20])[0],
    }


def iter_central_directory(data, cd_off=None, total=None):
    """迭代中央目录条目，产出 dict(name, method, crc, csize, fsize, off, cd_off)。

    Args:
        cd_off, total: 不传则从 EOCD 读

    Raises:
        ZipFormatError: CD 条目签名非法或越界

    中央目录条目布局（CD_FIXED = 46 字节固定部分）：
        +0  sig(4)=PK\x01\x02   +4 ver_made(2)     +6 ver_need(2)
        +8  flags(2)             +10 method(2)      +12 time(2)
        +14 date(2)              +16 crc(4)         +20 csize(4)
        +24 fsize(4)             +28 namelen(2)     +30 elen(2)
        +32 clen(2)              +34 disk(2)        +36 iattr(2)
        +38 eattr(4)             +42 lfh_off(4)     +46 name...
    """
    if _rust():
        try:
            yield from _ZF.iter_central_directory(data, cd_off, total)
        except _ZF.ZipFormatErr as exc:
            raise ZipFormatError(str(exc))
        return
    if cd_off is None or total is None:
        summ = read_eocd_summary(data)
        if summ is None:
            raise ZipFormatError('找不到 EOCD')
        cd_off = summ['cd_off']
        total = summ['total']

    p = cd_off
    n = len(data)
    for _ in range(total):
        if p + CD_FIXED > n:
            raise ZipFormatError(f'中央目录越界 @ {p}')
        if data[p:p + 4] != CD_SIG:
            raise ZipFormatError(f'中央目录条目非法 @ {p}')
        method = struct.unpack('<H', data[p + 10:p + 12])[0]
        crc = struct.unpack('<I', data[p + 16:p + 20])[0]
        csize = struct.unpack('<I', data[p + 20:p + 24])[0]
        fsize = struct.unpack('<I', data[p + 24:p + 28])[0]
        namelen = struct.unpack('<H', data[p + 28:p + 30])[0]
        elen = struct.unpack('<H', data[p + 30:p + 32])[0]
        clen = struct.unpack('<H', data[p + 32:p + 34])[0]
        lfh_off = struct.unpack('<I', data[p + 42:p + 46])[0]
        name = data[p + CD_FIXED:p + CD_FIXED + namelen].decode('utf-8', 'replace')
        yield {'name': name, 'method': method, 'crc': crc, 'csize': csize,
               'fsize': fsize, 'lfh_off': lfh_off, 'cd_hdr_off': p}
        p += CD_FIXED + namelen + elen + clen


class ZipFormatError(ValueError):
    """ZIP 结构异常。继承 ValueError 以便旧 except 兼容。"""

def build_cd(name, method, crc, csize, fsize, lfh_off,
             flags=0, mtime=0, mdate=0x0021, extra=b'', comment=b''):
    """构造一个 Central Directory Header 记录。

    ⚠️ 字段顺序是 ZIP 规范硬约束（APPNOTE 4.3.12），不是随便排的。
       两个 reuse 脚本各自写了一份相同的 pack 序列（行级重复 6 块之一）。

    version_needed 按压缩方法自动取：deflate(8) → 20，其它 → 10。
    """
    if _rust():
        return _ZF.build_cd(name, method, crc, csize, fsize, lfh_off, flags,
                            mtime, mdate, extra, comment)
    nb = name.encode('utf-8')
    return (CD_SIG
            + struct.pack('<H', 20)                       # version made by
            + struct.pack('<H', 20 if method == 8 else 10)  # version needed
            + struct.pack('<H', flags)
            + struct.pack('<H', method)
            + struct.pack('<HH', mtime, mdate)
            + struct.pack('<I', crc)
            + struct.pack('<I', csize)
            + struct.pack('<I', fsize)
            + struct.pack('<H', len(nb))
            + struct.pack('<H', len(extra))
            + struct.pack('<H', len(comment))
            + struct.pack('<H', 0)                        # disk number start
            + struct.pack('<H', 0)                        # internal attrs
            + struct.pack('<I', 0)                        # external attrs
            + struct.pack('<I', lfh_off)
            + nb + extra + comment)
