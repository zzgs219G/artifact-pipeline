#!/usr/bin/env python3
"""fast-repack.py — 字节层(-s)增量 ZIP 重打包

替代 `apktool b` 的全量重建 ZIP：
  · 以原 APK 为底：未改动的条目按原始压缩字节直接拷贝（不解压、不重压）；
  · 只对真正改动的条目（以及新增条目）重新压缩；
  · 删除原 APK 里存在但解包目录里没有的条目（与 apktool b 一致：签名
    META-INF/CERT.* 等会被丢掉，后续由 keep-sig-block 重新保留 v2 块）；
  · 支持 apktool `unknown/` 目录映射回根路径、跳过 apktool.yml / original /
    build 目录；
  · 改动检测按「文件大小 + CRC32」与底包条目比对（不依赖 mtime）；
  · 多线程压缩（zlib 释放 GIL），默认最多 4 线程（FAST_REPACK_JOBS 可覆盖）。

用法:
  fast-repack.py <base.apk> <decompiled_dir> <out.apk>

退出码:
  0 成功
  3 不适用（如 smali 模式 / ZIP 形态不支持）—— 调用方应回落 apktool b
  其他 / 异常：调用方同样回落 apktool b
"""
import concurrent.futures
import json
import os
import re
import struct
import sys
import zlib

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)
from scripts.lib import zip_format as _ZF   # noqa: E402
from scripts.lib import manifest as _manifest   # noqa: E402

_CD_FMT = '<IHHHHHHIIIHHHHHII'
_EOCD_FMT = '<IHHHHIIH'
_LFH_FMT = '<IHHHHHIIIHH'
_CHUNK = 1024 * 1024
_MAX_WORKERS = max(1, int(os.environ.get('FAST_REPACK_JOBS',
                                         min(4, os.cpu_count() or 2))))


class Unsupported(Exception):
    pass


def _copy_range(src, dst, start, count):
    src.seek(start)
    left = count
    while left > 0:
        buf = src.read(min(_CHUNK, left))
        if not buf:
            raise IOError('读取底包截断: at=%d left=%d' % (start + count - left, left))
        dst.write(buf)
        left -= len(buf)


def _read_base(base_path):
    """读底包 ZIP 结构：条目元数据 + 每个本地条目实际字节区间（不含 CD/签名块）。"""
    with open(base_path, 'rb') as f:
        file_size = f.seek(0, os.SEEK_END)
        tail_len = min(file_size, 22 + 0xFFFF)
        f.seek(file_size - tail_len)
        tail = f.read(tail_len)
        rel = _ZF.find_eocd(tail)
        if rel is None:
            raise Unsupported('底包找不到 EOCD')
        eocd_off = file_size - tail_len + rel
        sig, disk, cd_disk, entries_disk, total, cd_size, cd_off, clen = \
            struct.unpack_from(_EOCD_FMT, tail, rel)
        if disk != 0 or cd_disk != 0 or entries_disk != total:
            raise Unsupported('多盘 ZIP')
        if total == 0xFFFF or cd_size == 0xFFFFFFFF or cd_off == 0xFFFFFFFF:
            raise Unsupported('ZIP64')
        if cd_off + cd_size > file_size:
            raise Unsupported('CD 越界')
        comment = tail[rel + 22:rel + 22 + clen]
        f.seek(cd_off)
        cd_bytes = f.read(cd_size)

        records = []
        p = 0
        for idx in range(total):
            if p + 46 > len(cd_bytes):
                raise Unsupported('CD 截断')
            vals = struct.unpack_from(_CD_FMT, cd_bytes, p)
            (s, ver_made, ver_need, flags, method, mtime, mdate,
             crc, csize, fsize, nlen, elen, clen2, disk_no, iattr, eattr,
             lfh_off) = vals
            if s != 0x02014b50:
                raise Unsupported('CD 签名非法')
            end = p + 46 + nlen + elen + clen2
            if end > len(cd_bytes):
                raise Unsupported('CD 条目截断')
            name_raw = cd_bytes[p + 46:p + 46 + nlen]
            name = name_raw.decode('utf-8' if (flags & 0x0800) else 'cp437', 'replace')
            rec = {
                'idx': idx, 'name': name, 'name_raw': name_raw,
                'raw_cd': cd_bytes[p:end],
                'comment': cd_bytes[p + 46 + nlen + elen:end],
                'ver_made': ver_made, 'ver_need': ver_need,
                'flags': flags, 'method': method,
                'mtime': mtime, 'mdate': mdate,
                'crc': crc, 'csize': csize, 'fsize': fsize,
                'disk': disk_no, 'iattr': iattr, 'eattr': eattr,
                'lfh_off': lfh_off,
            }
            records.append(rec)
            p = end
        if p != len(cd_bytes):
            raise Unsupported('CD 尾部有未知数据')

        # 读每个条目本地头，算实际本地字节区间 [lfh_off, entry_end)
        for rec in records:
            off = rec['lfh_off']
            f.seek(off)
            lh = f.read(30)
            if len(lh) != 30 or lh[:4] != b'PK\x03\x04':
                raise Unsupported('LFH 非法: %s' % rec['name'])
            (ver, lflags, lmethod, lmtime, lmdate,
             lcrc, lcsize, lfsize, lnlen, lelen) = struct.unpack_from(
                '<HHHHHIIIHH', lh, 4)
            local_name = f.read(lnlen)
            data_off = off + 30 + lnlen + lelen
            data_end = data_off + rec['csize']
            if rec['csize'] == 0xFFFFFFFF or rec['fsize'] == 0xFFFFFFFF:
                raise Unsupported('ZIP64 条目')
            desc_len = 0
            if lflags & 0x0008:
                f.seek(data_end)
                s4 = f.read(4)
                desc_len = 16 if s4 == b'PK\x07\x08' else 12
            entry_end = data_end + desc_len
            if entry_end > file_size:
                raise Unsupported('条目区间越界')
            rec.update({
                'local_name': local_name, 'local_ver': ver,
                'local_flags': lflags, 'local_method': lmethod,
                'local_mtime': lmtime, 'local_mdate': lmdate,
                'data_off': data_off, 'entry_end': entry_end,
            })
    return {
        'path': base_path, 'file_size': file_size, 'comment': comment,
        'records': records,
    }


def _list_dec(dec_dir):
    if not os.path.isdir(dec_dir):
        raise Unsupported('解包目录不存在')
    for n in os.listdir(dec_dir):
        if n == 'smali' or (n.startswith('smali_') and os.path.isdir(os.path.join(dec_dir, n))):
            raise Unsupported('smali 目录存在（非 -s 解包）')
    out = []
    for root, dirs, files in os.walk(dec_dir):
        relroot = os.path.relpath(root, dec_dir)
        if relroot == '.':
            # apktool b 只收已知根文件 + 目录；工具在解包目录里写的辅助
            # json（dex-versions.json / dex-capacity.json / …）不能被包进去。
            dirs[:] = sorted(d for d in dirs if d not in ('original', 'build'))
        else:
            dirs.sort()
        for fn in sorted(files):
            if relroot == '.':
                if not (fn == 'AndroidManifest.xml' or fn == 'resources.arsc'
                        or (fn.startswith('classes') and fn.endswith('.dex'))):
                    continue
                rel = fn
            else:
                rel = os.path.join(relroot, fn)
            mapped = rel[len('unknown/'):] if rel.startswith('unknown/') else rel
            mapped = mapped.replace(os.sep, '/')
            out.append((mapped, os.path.join(root, fn)))
    return out


def _parse_do_not_compress(dec_dir):
    rules = []
    yml = os.path.join(dec_dir, 'apktool.yml')
    if not os.path.isfile(yml):
        return rules
    in_do = False
    with open(yml, encoding='utf-8', errors='replace') as f:
        for line in f:
            s = line.rstrip('\n')
            if not in_do:
                if s.strip() == 'doNotCompress:':
                    in_do = True
                continue
            if s.startswith('- '):
                rules.append(s[2:].strip())
            elif s.strip() == '' or s.lstrip().startswith('#'):
                continue
            else:
                break
    return rules


def _should_store(name, rules):
    for r in rules:
        if name == r:
            return True
        if name.endswith('.' + r) or name.endswith('/' + r):
            return True
    return False


def _crc_file(path):
    crc = 0
    size = 0
    with open(path, 'rb') as f:
        while True:
            b = f.read(_CHUNK)
            if not b:
                break
            crc = zlib.crc32(b, crc)
            size += len(b)
    return crc & 0xFFFFFFFF, size


_DEX_ORDER = {v: i for i, v in enumerate(['035', '036', '037', '038', '039', '040'])}


def _minsdk_to_dex_version(min_sdk):
    if min_sdk >= 30:
        return '039'
    if min_sdk >= 26:
        return '038'
    if min_sdk >= 24:
        return '037'
    return '035'


def _manifest_min_sdk(dec_dir):
    raw = _manifest.read_manifest_bytes(dec_dir)
    if raw is None:
        raise Unsupported('缺 AndroidManifest.xml（无法确定 minSdk）')
    if _manifest.is_binary_axml(raw):
        text = _manifest.axml_to_text(raw)
    else:
        text = raw.decode('utf-8', 'replace')
    if text is None:
        raise Unsupported('AndroidManifest.xml 解不出文本')
    m = re.search(r'minSdkVersion="(\d+)"', text)
    return int(m.group(1)) if m else 1


def _dex_version_from_head(head):
    if len(head) >= 8 and head[:3] == b'dex' and head[7:8] == b'\0':
        v = head[4:7].decode('ascii', 'replace')
        return v if v in _DEX_ORDER else None
    return None


def _dex_patch_head(path, mapped, saved, floor, minsdk):
    """返回 (旧版本, 新版本, 新头 8 字节) 或 None（不需要改）。"""
    with open(path, 'rb') as f:
        head = f.read(8)
    cur = _dex_version_from_head(head)
    if not cur:
        return None
    orig = saved.get(mapped)
    target = max(orig, floor, key=lambda v: _DEX_ORDER[v]) if orig else floor
    if cur == target:
        return None
    return cur, target, head[:4] + target.encode() + b'\0', orig


def _compress_task(task):
    """流式读取文件并压缩（zlib 释放 GIL）→ (comp, crc, fsize)。"""
    path = task['path']
    method = task['method']
    override = task.get('override_head')      # 8 字节 dex 头替换（版本修复）
    crc = 0
    size = 0
    if method == 0:
        out = bytearray()
        first = True
        with open(path, 'rb') as f:
            while True:
                b = f.read(_CHUNK)
                if not b:
                    break
                if first and override is not None:
                    b = override + b[8:]
                first = False
                crc = zlib.crc32(b, crc)
                size += len(b)
                out += b
        return bytes(out), crc & 0xFFFFFFFF, size
    if method != 8:
        raise Unsupported('不支持的压缩方法 %d' % method)
    co = zlib.compressobj(6, zlib.DEFLATED, -15)
    out = bytearray()
    first = True
    with open(path, 'rb') as f:
        while True:
            b = f.read(_CHUNK)
            if not b:
                break
            if first and override is not None:
                b = override + b[8:]
            first = False
            crc = zlib.crc32(b, crc)
            size += len(b)
            out += co.compress(b)
    out += co.flush()
    return bytes(out), crc & 0xFFFFFFFF, size


def run(base_path, dec_dir, out_path):
    base = _read_base(base_path)
    base_records = base['records']
    by_name = {}
    for r in base_records:
        by_name.setdefault(r['name'], r)

    dec_items = _list_dec(dec_dir)      # [(mapped_name, fullpath)]
    rules = _parse_do_not_compress(dec_dir)
    saved_versions = {}
    dv_path = os.path.join(dec_dir, 'dex-versions.json')
    if os.path.isfile(dv_path):
        with open(dv_path, encoding='utf-8') as f:
            saved_versions = json.load(f)
    minsdk = _manifest_min_sdk(dec_dir)
    floor = _minsdk_to_dex_version(minsdk)

    assigned = {}       # base idx -> ('same'|'changed', fullpath)
    dec_used = set()    # mapped_name index used
    tasks = []          # dict: kind/base/path/name/method
    new_items = []      # (mapped, path)
    omitted_unmatched = []
    dex_patched = dex_kept = 0

    # dex 版本修复（与 patch-dex-version.py restore 同语义：只升不降）
    patch_heads = {}
    for di, (mapped, path) in enumerate(dec_items):
        if not mapped.endswith('.dex'):
            continue
        res = _dex_patch_head(path, mapped, saved_versions, floor, minsdk)
        if res is None:
            dex_kept += 1
        else:
            cur, target, head_new, orig = res
            patch_heads[di] = head_new
            dex_patched += 1
            print(f'  {mapped}: {cur} -> {target}  (原始={orig or "无记录"}, minSdk={minsdk})')

    # 第一轮：按名字直接命中底包条目
    for di, (mapped, path) in enumerate(dec_items):
        r = by_name.get(mapped)
        if r is None or r['idx'] in assigned:
            continue
        try:
            fsize = os.path.getsize(path)
        except OSError as ex:
            raise Unsupported('stat 失败: %s' % ex)
        ph = patch_heads.get(di)
        if fsize != r['fsize'] or ph is not None:
            assigned[r['idx']] = ('changed', path, mapped)
            dec_used.add(di)
            t = {'kind': 'change', 'rec': r, 'path': path,
                 'name': mapped, 'method': r['local_method']}
            if ph is not None:
                t['override_head'] = ph
            tasks.append(t)
            continue
        crc, _ = _crc_file(path)
        if crc == r['crc']:
            assigned[r['idx']] = ('same', path, mapped)
            dec_used.add(di)
        else:
            assigned[r['idx']] = ('changed', path, mapped)
            dec_used.add(di)
            tasks.append({'kind': 'change', 'rec': r, 'path': path,
                          'name': mapped, 'method': r['local_method']})

    # 第二轮：未命中的解包文件尝试按 (size, crc) 匹配未分配的底包条目
    # （处理 apktool 对非 UTF-8 名字的命名差异；唯一匹配才认）
    unmatched_base = [r for r in base_records if r['idx'] not in assigned]
    cand_by_size = {}
    for r in unmatched_base:
        cand_by_size.setdefault(r['fsize'], []).append(r)
    for di, (mapped, path) in enumerate(dec_items):
        if di in dec_used:
            continue
        try:
            fsize = os.path.getsize(path)
        except OSError:
            fsize = -1
        cands = cand_by_size.get(fsize, [])
        if len(cands) == 1:
            crc, _ = _crc_file(path)
            r = cands[0]
            if crc == r['crc']:
                assigned[r['idx']] = ('same', path, mapped)
                dec_used.add(di)
                cand_by_size.pop(fsize, None)
                continue
        new_method = 0 if _should_store(mapped, rules) else 8
        new_items.append((mapped, path))
        dec_used.add(di)
        t = {'kind': 'new', 'path': path, 'name': mapped,
             'method': new_method}
        if di in patch_heads:
            t['override_head'] = patch_heads[di]
        tasks.append(t)

    for r in base_records:
        if r['idx'] not in assigned:
            omitted_unmatched.append(r['name'])

    # 并行压缩改动的/新增的条目
    if tasks:
        if _MAX_WORKERS > 1 and len(tasks) > 1:
            with concurrent.futures.ThreadPoolExecutor(max_workers=_MAX_WORKERS) as ex:
                results = list(ex.map(_compress_task, tasks))
        else:
            results = [_compress_task(t) for t in tasks]
        for t, res in zip(tasks, results):
            t['comp'], t['crc'], t['fsize'] = res
    task_by_change = {t['rec']['idx']: t for t in tasks if t['kind'] == 'change'}
    new_task_by_name = {t['name']: t for t in tasks if t['kind'] == 'new'}

    # 写新 ZIP
    tmp = out_path + '.tmp'
    by_off = sorted(base_records, key=lambda r: r['lfh_off'])
    with open(base_path, 'rb') as src, open(tmp, 'wb') as dst:
        if by_off and by_off[0]['lfh_off'] > 0:
            _copy_range(src, dst, 0, by_off[0]['lfh_off'])
        new_off = {}
        new_cd_records = {}
        for r in by_off:
            a = assigned.get(r['idx'])
            if a is None:
                continue        # apktool b 会丢掉的条目（如旧 v1 签名文件）
            out_off = dst.tell()
            new_off[r['idx']] = out_off
            if a[0] == 'same':
                _copy_range(src, dst, r['lfh_off'], r['entry_end'] - r['lfh_off'])
                continue
            t = task_by_change[r['idx']]
            comp, crc, fsize = t['comp'], t['crc'], t['fsize']
            flags_new = r['local_flags'] & ~0x0008
            name_raw = r['local_name']
            lfh = struct.pack(
                _LFH_FMT, 0x04034b50, r['local_ver'], flags_new,
                t['method'], r['local_mtime'], r['local_mdate'],
                crc, len(comp), fsize, len(name_raw), 0,
            ) + name_raw
            dst.write(lfh)
            dst.write(comp)
            r['_new_flags'] = flags_new
            r['_new_crc'] = crc
            r['_new_csize'] = len(comp)
            r['_new_fsize'] = fsize

        # 新条目
        new_order = []
        for mapped, path in new_items:
            t = new_task_by_name[mapped]
            out_off = dst.tell()
            name_raw = mapped.encode('utf-8')
            flags = 0x0800 if any(b >= 0x80 for b in name_raw) else 0
            ver = 20 if t['method'] == 8 else 10
            lfh = struct.pack(
                _LFH_FMT, 0x04034b50, ver, flags, t['method'], 0, 0x21,
                t['crc'], len(t['comp']), t['fsize'], len(name_raw), 0,
            ) + name_raw
            dst.write(lfh)
            dst.write(t['comp'])
            new_order.append((mapped, name_raw, t, out_off, flags, ver))

        if dst.tell() > 0xFFFFFFFF:
            raise Unsupported('超出 ZIP32 上限')
        cd_start = dst.tell()
        cd = bytearray()
        # 底包条目按原 CD 顺序（保留原始 CD 记录的字段/extra/comment）
        for r in base_records:
            if r['idx'] not in assigned:
                continue
            off = new_off[r['idx']]
            if r['idx'] in task_by_change:
                name_raw = r['name_raw']
                comment_b = r['comment']
                cd += struct.pack(
                    _CD_FMT, 0x02014b50, r['ver_made'], r['ver_need'],
                    r['_new_flags'], r['local_method'], r['mtime'], r['mdate'],
                    r['_new_crc'], r['_new_csize'], r['_new_fsize'],
                    len(name_raw), 0, len(comment_b),
                    r['disk'], r['iattr'], r['eattr'], off,
                ) + name_raw + comment_b
            else:
                rec = bytearray(r['raw_cd'])
                struct.pack_into('<I', rec, 42, off)
                cd += rec
        for mapped, name_raw, t, off, flags, ver in new_order:
            cd += struct.pack(
                _CD_FMT, 0x02014b50, 20, ver, flags, t['method'], 0, 0x21,
                t['crc'], len(t['comp']), t['fsize'],
                len(name_raw), 0, 0, 0, 0, 0, off,
            ) + name_raw
        total_entries = len(assigned) + len(new_order)
        if total_entries > 0xFFFF or cd_start > 0xFFFFFFFF or len(cd) > 0xFFFFFFFF:
            raise Unsupported('超出 ZIP32 上限')
        dst.write(cd)
        comment = base['comment']
        dst.write(struct.pack(
            _EOCD_FMT, 0x06054b50, 0, 0, total_entries, total_entries,
            len(cd), cd_start, len(comment),
        ) + comment)
    os.replace(tmp, out_path)
    print(f'patch-dex-version: 回填 {dex_patched} 个,保持 {dex_kept} 个 (minSdk={minsdk}, 下限={floor})')
    recomp = sum(t['fsize'] for t in tasks)
    print('fast-repack: 复用 %d 条 / 改动 %d 条 / 新增 %d 条 / 省略 %d 条；重压 %.1f MB'
          % (sum(1 for a in assigned.values() if a[0] == 'same'),
             sum(1 for a in assigned.values() if a[0] == 'changed'),
             len(new_order), len(omitted_unmatched), recomp / 1048576.0))
    if omitted_unmatched:
        print('  [省略] 解包目录里不存在的底包条目: %s%s'
              % (', '.join(omitted_unmatched[:5]),
                 ' ...' if len(omitted_unmatched) > 5 else ''))
    return 0


def main(argv):
    if len(argv) != 4:
        print(__doc__, file=sys.stderr)
        return 2
    base_path, dec_dir, out_path = argv[1], argv[2], argv[3]
    tmp = out_path + '.tmp'
    try:
        return run(base_path, dec_dir, out_path)
    except Unsupported as ex:
        print('fast-repack: 不适用（%s）' % ex)
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except OSError:
            pass
        return 3
    except Exception as ex:
        # 保留堆栈给调用方日志；清理半成品
        import traceback
        traceback.print_exc()
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except OSError:
            pass
        return 1


if __name__ == '__main__':
    sys.exit(main(sys.argv))
