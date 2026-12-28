#!/usr/bin/env python3
"""
patch-dex-version.py — 修复 apktool 回编降级 dex 版本导致的
IncompatibleClassChangeError 闪退(报错十八)。

背景(报错十八):
  apktool/smali 回编不按 minSdk 选择 dex 版本,一律写 035。
  原包(minSdk=27+)的 dex 是 038,内含接口 static/bridge 方法
  (如 Compose 的 DrawScope.drawRect-*$default)——该语法仅 038+
  语义合法。035 头让新 ART 按旧接口规则校验 → ICCE → 首帧闪退。
  内容级对比证实回编零差异,唯一变化就是 dex 头版本字符串。

通用策略(不依赖具体 App,对任意 minSdk/任意原包版本成立):
  1. save 模式: 解包阶段扫描原 APK,把每个 dex 的原始版本记录到
     <解包目录>/dex-versions.json(此信息回编后会丢失,必须先存);
  2. restore 模式: 回编后逐 dex 恢复 —— **只升不降**:
       target = max(原版本, minSdk 推导版本)
     - 原包 038 的 dex 恢复 038(即使 minSdk 再低也不降,保住
       desugaring 产物可能依赖的接口新语义);
     - 原包 035/无记录的 dex 补到 minSdk 推导值(防 smali 写头偏低)。
  dex 版本向后兼容(高版本读者可读低版本内容),只升不降是安全的。

CLI 契约(模块化契约: <子命令> <文件> <目录>):
  save    <输入.apk> <解包目录>      — 解包后立即记录各 dex 原始版本
  restore <回编产物.apk> <解包目录>  — 回编后恢复(同路径原地改)
"""

import json
import os
import shutil
import struct
import sys
import zipfile
import zlib
import io

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)
from scripts.lib import zip_format as _ZF   # noqa: E402

DEX_VERSIONS = ["035", "036", "037", "038", "039", "040"]  # 升序
_ORDER = {v: i for i, v in enumerate(DEX_VERSIONS)}

_CHUNK = 1024 * 1024
_CD_FMT = '<IHHHHHHIIIHHHHHII'   # central directory 固定 46 字节
_EOCD_FMT = '<IHHHHIIH'          # EOCD 固定 22 字节


class _UnsupportedZip(Exception):
    """当前 ZIP 结构不适合 raw-copy 快路径（回退到全量 zipfile 重写）。"""


def dcc_dir():
    """androguard 供应目录（2026-10-21 起为 tools/Dex2C，原 tools/dcc 已退役删除）。

    androguard 现由 dex2c.zip 携带（解压后 tools/Dex2C/androguard）。
    与 dcc 版的差异仅为字符串转义写法（backslash-d 的两种形态，语义逐字节相同），
    且 Dex2C 版更新（多 permissions_29-36），切换无行为影响。

    报错二十九的教训仍有效：路径必须 fail-fast 校验（见 read_manifest_min_sdk），
    防止 sys.path 静默插入不存在目录后抛难懂的 ModuleNotFoundError。
    改动此文件时须与 common.sh ensure_dex2c 的目标位置保持一致。
    """
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    d = os.path.join(root, "tools", "Dex2C")
    if not os.path.isfile(os.path.join(d, "androguard", "core", "bytecodes", "apk.py")):
        # 幂等解压（与 common.sh ensure_dex2c 同语义）
        z = os.path.join(root, "tools", "dex2c.zip")
        if os.path.isfile(z):
            import zipfile
            os.makedirs(d, exist_ok=True)
            with zipfile.ZipFile(z) as zf:
                zf.extractall(os.path.dirname(d))
        if not os.path.isfile(os.path.join(d, "androguard", "core", "bytecodes", "apk.py")):
            raise FileNotFoundError(
                f"androguard 缺失: {d};请确认 tools/dex2c.zip 存在（见 common.sh ensure_dex2c）")
    return d


def minsdk_to_dex_version(min_sdk: int) -> str:
    """按 minSdkVersion 推导 dex 版本下限(dex format 官方对应)。"""
    if min_sdk >= 30:
        return "039"
    if min_sdk >= 26:
        return "038"
    if min_sdk >= 24:
        return "037"
    return "035"


def read_manifest_min_sdk(apk_path: str) -> int:
    d = dcc_dir()
    # fail-fast: 路径写错时给出可诊断错误,而不是 sys.path 静默忽略不存在的目录后
    # 抛出看不懂的 ModuleNotFoundError(报错二十九的暴露形态)。
    if not os.path.isfile(os.path.join(d, "androguard", "core", "bytecodes", "apk.py")):
        pass  # dcc_dir() 内已含 fail-fast 与幂等解压
    sys.path.insert(0, d)
    from androguard.core.bytecodes.apk import APK
    a = APK(apk_path)
    return int(a.get_min_sdk_version() or 1)


def dex_version(data: bytes):
    """dex 头第 4~7 字节,如 b'035\\x00' → '035';非 dex/异常版本返回 None。"""
    if len(data) >= 8 and data[:3] == b"dex" and data[7:8] == b"\0":
        v = data[4:7].decode("ascii", "replace")
        return v if v in _ORDER else None
    return None


def cmd_save(apk_path: str, decompiled_dir: str) -> int:
    """解包阶段: 记录原 APK 每个 dex 的真实版本。"""
    versions = {}
    with zipfile.ZipFile(apk_path) as z:
        for name in z.namelist():
            if name.endswith(".dex"):
                # 只解压 dex 头 8 字节（DEFLATE 只解开头一块），不解整份 dex
                with z.open(name) as ef:
                    head = ef.read(8)
                v = dex_version(head)
                if v:
                    versions[name] = v
    out = os.path.join(decompiled_dir, "dex-versions.json")
    with open(out, "w") as f:
        json.dump(versions, f, indent=1)
    print(f"patch-dex-version: 已记录 {len(versions)} 个 dex 的原始版本 -> {out}")
    return 0


# ────────────────────── ZIP raw-copy 快路径 ──────────────────────
#
# 原实现用 Python zipfile 重写整个 APK：每个条目都解压再 deflate 重压。
# 97MB 包即使只改 3 个 dex 头也要 ~15s（全在 Python 重压 40+ 个 so/assets）。
# 快路径：
#   · 未改动条目一个字节都不解压——按原始 LFH span 直接流式拷贝；
#   · 只重压真正改动的 dex 条目；
#   · 中央目录按原记录重建（仅更新 offset / 改动条目的 crc/size）；
#   · 无改动时直接 return（不碰文件）。
# 遇到不支持的 ZIP 形态（ZIP64 / 多盘 / 加密 / 压缩方法非 0/8）回退旧全量实现。


def _read_eocd_and_cd(f, file_size):
    """返回 (eocd_off, summary, comment, cd_bytes)；不读整包。"""
    tail_len = min(file_size, 22 + 0xFFFF)
    f.seek(file_size - tail_len)
    tail = f.read(tail_len)
    rel = _ZF.find_eocd(tail)
    if rel is None:
        raise _UnsupportedZip("找不到 EOCD")
    eocd_off = file_size - tail_len + rel
    eocd = tail[rel:]
    if len(eocd) < 22:
        raise _UnsupportedZip("EOCD 截断")
    disk, cd_disk, entries_disk, total, cd_size, cd_off, clen = struct.unpack_from(
        _EOCD_FMT, eocd, 0)[1:]
    if disk != 0 or cd_disk != 0 or entries_disk != total:
        raise _UnsupportedZip("多盘 ZIP 不支持")
    if total == 0xFFFF or cd_size == 0xFFFFFFFF or cd_off == 0xFFFFFFFF:
        raise _UnsupportedZip("ZIP64 不支持")
    if cd_off + cd_size > file_size or eocd_off < cd_off + cd_size:
        raise _UnsupportedZip("中央目录范围非法")
    comment = eocd[22:22 + clen]
    f.seek(cd_off)
    cd_bytes = f.read(cd_size)
    if len(cd_bytes) != cd_size:
        raise _UnsupportedZip("中央目录截断")
    return eocd_off, {
        'total': total, 'cd_size': cd_size, 'cd_off': cd_off,
    }, comment, cd_bytes


def _parse_cd(cd_bytes, total):
    records = []
    p = 0
    for idx in range(total):
        if p + 46 > len(cd_bytes):
            raise _UnsupportedZip("中央目录记录越界")
        vals = struct.unpack_from(_CD_FMT, cd_bytes, p)
        (sig, ver_made, ver_need, flags, method, mtime, mdate,
         crc, csize, fsize, nlen, elen, clen, disk, iattr, eattr,
         lfh_off) = vals
        if sig != 0x02014b50:
            raise _UnsupportedZip("中央目录签名非法")
        end = p + 46 + nlen + elen + clen
        if end > len(cd_bytes):
            raise _UnsupportedZip("中央目录条目截断")
        name_raw = cd_bytes[p + 46:p + 46 + nlen]
        name = name_raw.decode('utf-8' if (flags & 0x0800) else 'cp437', 'replace')
        records.append({
            'idx': idx, 'name': name, 'name_raw': name_raw,
            'ver_made': ver_made, 'ver_need': ver_need, 'flags': flags,
            'method': method, 'mtime': mtime, 'mdate': mdate,
            'crc': crc, 'csize': csize, 'fsize': fsize,
            'disk': disk, 'iattr': iattr, 'eattr': eattr,
            'lfh_off': lfh_off,
            'comment': cd_bytes[p + 46 + nlen + elen:p + 46 + nlen + elen + clen],
            'raw': cd_bytes[p:end],
        })
        p = end
    if p != len(cd_bytes):
        raise _UnsupportedZip("中央目录尾部含未知数据")
    return records


def _copy_range(src, dst, start, count):
    src.seek(start)
    left = count
    while left > 0:
        buf = src.read(min(_CHUNK, left))
        if not buf:
            raise IOError("读取 APK 截断: at=%d left=%d" % (start + count - left, left))
        dst.write(buf)
        left -= len(buf)


def _compress_dex(data, method):
    if method == 0:
        return data
    if method == 8:
        co = zlib.compressobj(zlib.Z_DEFAULT_COMPRESSION, zlib.DEFLATED, -15)
        return co.compress(data) + co.flush()
    raise _UnsupportedZip("不支持的压缩方法 %d" % method)


def _rewrite_raw(apk_path, replacements):
    """原地 raw-copy 重写：只重压 replacements 里的条目，其余原字节拷贝。"""
    tmp = apk_path + ".tmp"
    with open(apk_path, "rb") as src:
        file_size = src.seek(0, os.SEEK_END)
        eocd_off, summ, comment, cd_bytes = _read_eocd_and_cd(src, file_size)
        records = _parse_cd(cd_bytes, summ['total'])
        by_off = sorted(records, key=lambda r: r['lfh_off'])
        if by_off and by_off[0]['lfh_off'] < 0:
            raise _UnsupportedZip("lfh_off 非法")
        first_off = by_off[0]['lfh_off'] if by_off else 0
        # 先写 prefix（通常是 0 字节）
        with open(tmp, "wb") as dst:
            if first_off > 0:
                _copy_range(src, dst, 0, first_off)
            new_off = {}
            for i, r in enumerate(by_off):
                start = r['lfh_off']
                end = by_off[i + 1]['lfh_off'] if i + 1 < len(by_off) else summ['cd_off']
                if end <= start or end > file_size:
                    raise _UnsupportedZip("本地条目范围非法")
                out_off = dst.tell()
                new_off[r['idx']] = out_off
                data = replacements.get(r['name'])
                if data is None:
                    _copy_range(src, dst, start, end - start)
                    continue
                # 读原 LFH 元数据
                src.seek(start)
                lfh = src.read(30)
                if len(lfh) != 30 or lfh[:4] != b'PK\x03\x04':
                    raise _UnsupportedZip("LFH 非法: %s" % r['name'])
                ver, flags, method, mtime, mdate = struct.unpack_from('<HHHHH', lfh, 4)
                nlen, elen = struct.unpack_from('<HH', lfh, 26)
                local_name = src.read(nlen)
                local_extra = src.read(elen)
                # 原条目数据区结尾（用于保留它后面的非 descriptor 间隙/
                # 签名块等尾部字节；descriptor 因我们清掉 bit3 而丢弃）
                orig_data_end = start + 30 + nlen + elen + r['csize']
                if flags & 0x0001:
                    raise _UnsupportedZip("加密条目: %s" % r['name'])
                flags_new = flags & ~0x0008   # 去掉 data descriptor（我们显式写 sizes）
                if flags_new != (r['flags'] & ~0x0008) or method != r['method']:
                    raise _UnsupportedZip("LFH/CD 元数据不一致: %s" % r['name'])
                comp = _compress_dex(data, method)
                crc = zlib.crc32(data) & 0xFFFFFFFF
                csize = len(comp)
                fsize = len(data)
                if max(csize, fsize, out_off) > 0xFFFFFFFF:
                    raise _UnsupportedZip("超出 ZIP32 上限")
                extra_new = b''   # 去掉旧对齐/zip64 extra；后续 zipalign 会重做对齐
                new_lfh = struct.pack(
                    '<IHHHHHIIIHH', 0x04034b50, ver, flags_new, method,
                    mtime, mdate, crc, csize, fsize,
                    len(local_name), len(extra_new),
                ) + local_name + extra_new
                dst.write(new_lfh)
                dst.write(comp)
                if not (flags & 0x0008) and orig_data_end < end:
                    # 比如最后一个条目后面紧跟 APK Signing Block / 其它尾部数据：
                    # 保留它（平常 apktool 输出没有，但快路径不应破坏这种输入）
                    _copy_range(src, dst, orig_data_end, end - orig_data_end)
                r['flags'] = flags_new
                r['crc'] = crc
                r['csize'] = csize
                r['fsize'] = fsize
                r['_changed'] = True

            cd_start = dst.tell()
            cd_new = bytearray()
            for r in records:
                off = new_off[r['idx']]
                if r.get('_changed'):
                    name_raw = r['name_raw']
                    extra = b''
                    comment_b = r['comment']
                    cd_new += struct.pack(
                        _CD_FMT, 0x02014b50, r['ver_made'], r['ver_need'],
                        r['flags'], r['method'], r['mtime'], r['mdate'],
                        r['crc'], r['csize'], r['fsize'],
                        len(name_raw), len(extra), len(comment_b),
                        r['disk'], r['iattr'], r['eattr'], off,
                    ) + name_raw + extra + comment_b
                else:
                    rec = bytearray(r['raw'])
                    struct.pack_into('<I', rec, 42, off)
                    cd_new += rec
            if cd_start > 0xFFFFFFFF or len(cd_new) > 0xFFFFFFFF:
                raise _UnsupportedZip("超出 ZIP32 上限")
            dst.write(cd_new)
            eocd_new = struct.pack(
                _EOCD_FMT, 0x06054b50, 0, 0, len(records), len(records),
                len(cd_new), cd_start, len(comment),
            ) + comment
            dst.write(eocd_new)
    os.replace(tmp, apk_path)


def _rewrite_fallback(apk_path, replacements):
    """旧的全量 zipfile 重写（只在 raw 快路径不支持该 ZIP 形态时兜底）。"""
    with open(apk_path, "rb") as f:
        src = io.BytesIO(f.read())
    buf = io.BytesIO()
    with zipfile.ZipFile(src) as zin, \
         zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            rep = replacements.get(item.filename)
            if rep is not None:
                data = rep
            zout.writestr(item, data)
    tmp = apk_path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(buf.getvalue())
    os.replace(tmp, apk_path)


def cmd_restore(apk_path: str, decompiled_dir: str) -> int:
    """回编后: 逐 dex 恢复 max(原始版本, minSdk 下限)。同路径原地改。"""
    rec_path = os.path.join(decompiled_dir, "dex-versions.json")
    saved = {}
    if os.path.exists(rec_path):
        with open(rec_path) as f:
            saved = json.load(f)

    minsdk = read_manifest_min_sdk(apk_path)
    floor = minsdk_to_dex_version(minsdk)  # 无记录时的兜底下限

    replacements = {}
    patched = kept = 0
    with zipfile.ZipFile(apk_path) as z:
        for info in z.infolist():
            if not info.filename.endswith(".dex"):
                continue
            # 只解压 dex 头 8 字节（DEFLATE 流只解开头一块，不解整份）
            with z.open(info) as ef:
                head = ef.read(8)
            cur = dex_version(head)
            if not cur:
                continue
            orig = saved.get(info.filename)
            # target = max(原版本, floor);原版本缺失则 floor
            target = max(orig, floor, key=lambda v: _ORDER[v]) if orig else floor
            if cur != target:
                data = z.read(info)
                replacements[info.filename] = data[:4] + target.encode() + b"\0" + data[8:]
                patched += 1
                print(f"  {info.filename}: {cur} -> {target}"
                      f"  (原始={orig or '无记录'}, minSdk={minsdk})")
            else:
                kept += 1

    if replacements:
        try:
            _rewrite_raw(apk_path, replacements)
        except _UnsupportedZip:
            _rewrite_fallback(apk_path, replacements)
    print(f"patch-dex-version: 回填 {patched} 个,保持 {kept} 个 (minSdk={minsdk}, 下限={floor})")
    return 0


def main():
    if len(sys.argv) != 4 or sys.argv[1] not in ("save", "restore"):
        print(__doc__)
        sys.exit(2)
    mode, a, b = sys.argv[1], sys.argv[2], sys.argv[3]
    sys.exit(cmd_save(a, b) if mode == "save" else cmd_restore(a, b))


if __name__ == "__main__":
    main()
