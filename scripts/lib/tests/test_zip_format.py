#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_zip_format.py — zip-format.py 的回归测试（纯 stdlib）

为什么要有（2026-12-13）：`repack/partial-reuse.py` 和
`uncheck/zip-reuse.py` 各行写一份 ZIP 底层序列化（10 个重复块）。
抽出本模块后必须钉住行为 —— ZIP 字段顺序写错的表现是
「产物能生成但解压失败」，最难查的一类。

★ 重点覆盖 `find_eocd`：EOCD 的 comment 字段**可以包含 EOCD 签名的字面
  字节**。简单用 `data.rfind(EOCD_SIG)` 会命中注释里的假签名 ——
  这是 ZIP 解析的经典坑，两个 reuse 脚本的历史实现都踩过。

用法：python3 scripts/lib/tests/test_zip_format.py
退出码 0 = 全过
"""
import io
import os
import struct
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, ROOT)

from scripts.lib import zip_format as Z

_pass = _fail = 0


def check(desc, cond, detail=''):
    global _pass, _fail
    if cond:
        _pass += 1
        print(f'  ✅ {desc}')
    else:
        _fail += 1
        print(f'  ❌ {desc}' + (f'  ← {detail}' if detail else ''))


def make_zip(entries, comment=b''):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name, data)
        if comment:
            z.comment = comment
    return buf.getvalue()


print('═══ 1. 签名常量符合 ZIP 规范 ═══')
check('LFH_SIG = PK\\x03\\x04', Z.LFH_SIG == b'PK\x03\x04')
check('CD_SIG  = PK\\x01\\x02', Z.CD_SIG == b'PK\x01\x02')
check('EOCD_SIG= PK\\x05\\x06', Z.EOCD_SIG == b'PK\x05\x06')
check('EOCD_MIN_SIZE = 22', Z.EOCD_MIN_SIZE == 22)

print('\n═══ 2. find_eocd 与标准库一致 ═══')
data = make_zip([('a.txt', 'hello'), ('b.txt', 'x' * 1000)])
off = Z.find_eocd(data)
check('无 comment 时定位正确', off == len(data) - 22, f'{off} vs {len(data)-22}')
check('命中的确实是 EOCD 签名', data[off:off + 4] == Z.EOCD_SIG)
check('comment 长度字段为 0',
      struct.unpack('<H', data[off + 20:off + 22])[0] == 0)

print('\n═══ 3. ★ comment 里有假 EOCD 签名时必须跳过 ═══')
fake = b'PK\x05\x06 this looks like an EOCD but is only a comment'
data2 = make_zip([('a.txt', 'hello')], comment=fake)
off2 = Z.find_eocd(data2)
real_eocd = len(data2) - 22 - len(fake)
check('定位到真 EOCD（不是注释里的假签名）',
      off2 == real_eocd, f'{off2} vs {real_eocd}')
check('朴素 rfind 确实会中招（证明本测试有意义）',
      data2.rfind(Z.EOCD_SIG) != off2,
      f'rfind={data2.rfind(Z.EOCD_SIG)} 正确={off2}')
check('取出的 comment 长度与实际相符',
      struct.unpack('<H', data2[off2 + 20:off2 + 22])[0] == len(fake))

print('\n═══ 4. 边界：太短 / 空 / 无 EOCD ═══')
check('空数据 → None', Z.find_eocd(b'') is None)
check('短于 22 字节 → None', Z.find_eocd(b'PK\x05\x06' + b'\x00' * 10) is None)
check('无签名 → None', Z.find_eocd(b'\x00' * 100) is None)

print('\n═══ 5. build_lfh 字段顺序（ZIP 规范硬约束）═══')
lfh = Z.build_lfh('test.txt', method=8, mtime=0x1234, mdate=0x5678,
                  crc=0xDEADBEEF, csize=100, fsize=200)
check('签名在开头', lfh[:4] == Z.LFH_SIG)
ver, flags, method, t, d = struct.unpack_from('<HHHHH', lfh, 4)
check('version=20（默认）', ver == 20, str(ver))
check('flags=0', flags == 0, str(flags))
check('method=8（deflate）', method == 8, str(method))
check('mtime/mdate 顺序正确', (t, d) == (0x1234, 0x5678), f'{t:#x} {d:#x}')
crc, csize, fsize = struct.unpack_from('<III', lfh, 14)
check('crc/csize/fsize 顺序正确',
      (crc, csize, fsize) == (0xDEADBEEF, 100, 200),
      f'{crc:#x} {csize} {fsize}')
nlen, elen = struct.unpack_from('<HH', lfh, 26)
check('nlen/elen 正确', (nlen, elen) == (len('test.txt'), 0), f'{nlen} {elen}')
check('文件名紧随其后', lfh[30:30 + nlen] == b'test.txt')
check('总长 = 30 + nlen + elen', len(lfh) == 30 + nlen + elen, str(len(lfh)))

print('\n═══ 6. build_lfh 能被标准库读回（真实验证）═══')
# 手工拼一个完整的最小 zip：LFH + 数据 + CD + EOCD，让 zipfile 读
name = 'x.txt'
payload = b'hello'
crc = zipfile.crc32(payload) & 0xFFFFFFFF
lfh = Z.build_lfh(name, method=0, crc=crc, csize=len(payload), fsize=len(payload))
# Central Directory Header 字段顺序（APPNOTE 4.3.12）：
#   sig(4) ver_made(2) ver_need(2) flags(2) method(2) time(2) date(2)
#   crc(4) csize(4) fsize(4) nlen(2) elen(2) clen(2) disk(2)
#   iattr(2) eattr(4) lfh_offset(4) name extra comment
cd = (Z.CD_SIG
      + struct.pack('<HHHHHH', 20, 20, 0, 0, 0, 0x4821)   # 6 个 H
      + struct.pack('<III', crc, len(payload), len(payload))
      + struct.pack('<HHH', len(name), 0, 0)
      + struct.pack('<HH', 0, 0)                           # disk, iattr
      + struct.pack('<I', 0)                               # eattr
      + struct.pack('<I', 0)                               # lfh offset
      + name.encode())
eocd = (Z.EOCD_SIG + struct.pack('<HHHH', 0, 0, 1, 1)
        + struct.pack('<II', len(cd), len(lfh) + len(payload))
        + struct.pack('<H', 0))
blob = lfh + payload + cd + eocd
try:
    z = zipfile.ZipFile(io.BytesIO(blob))
    got = z.read(name)
    check('标准库能读回手工拼的 zip', got == payload, repr(got))
    check('find_eocd 也认得它', Z.find_eocd(blob) == len(lfh) + len(payload) + len(cd),
          str(Z.find_eocd(blob)))
except Exception as e:
    check('标准库能读回手工拼的 zip', False, f'{type(e).__name__}: {e}')

print('\n═══ 7. 中央目录解析（2026-12-13 合并）与标准库一致 ═══')
import io as _io
buf = _io.BytesIO()
with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as z:
    z.writestr('a.txt', 'hello')
    z.writestr('dir/b.bin', b'x' * 500)
    z.writestr('empty.txt', '')
data2 = buf.getvalue()

summ = Z.read_eocd_summary(data2)
check('EOCD total 正确', summ['total'] == 3, str(summ))
check('EOCD cd_off 在文件内', 0 < summ['cd_off'] < len(data2), str(summ))

entries = list(Z.iter_central_directory(data2))
check('解析出 3 条目', len(entries) == 3, str(len(entries)))
zf = zipfile.ZipFile(_io.BytesIO(data2))
std = {i.filename: (i.compress_size, i.file_size) for i in zf.infolist()}
got = {e['name']: (e['csize'], e['fsize']) for e in entries}
check('★ 条目名/大小与 zipfile 完全一致', got == std, f'{got} vs {std}')

# LFH 偏移正确性：指向的确实是 PK\x03\x04
for e in entries:
    check(f"{e['name']!r} 的 lfh_off 指向 LFH 签名",
          data2[e['lfh_off']:e['lfh_off'] + 4] == Z.LFH_SIG,
          f"off={e['lfh_off']}")

print('\n═══ 8. 中央目录解析的边界 ═══')
check('无 EOCD → read_eocd_summary 返回 None',
      Z.read_eocd_summary(b'\x00' * 100) is None)
try:
    list(Z.iter_central_directory(data2, cd_off=0, total=1))
    check('CD 偏移指向非 CD 签名 → 抛错', False, '没抛')
except Z.ZipFormatError:
    check('CD 偏移指向非 CD 签名 → 抛错', True)
check('ZipFormatError 是 ValueError 子类',
      issubclass(Z.ZipFormatError, ValueError))

print('\n═══ 9. ★ build_cd 字段顺序（2026-12-13 补 —— 此前完全没测）═══')
# ⚠️ 这是真实缺口：我加了 build_cd 却忘了写测试。验证方式是
#    「故意把 csize/fsize 对调」，34 条断言居然全过 —— 才发现没测。
cd = Z.build_cd('x.txt', method=8, crc=0xDEADBEEF, csize=100, fsize=200,
                lfh_off=42, mtime=0x1234, mdate=0x5678)
check('签名在开头', cd[:4] == Z.CD_SIG)
check('长度 = 46 + 名字长度', len(cd) == 46 + len('x.txt'), str(len(cd)))

ver_made, ver_need, flags, method = struct.unpack_from('<HHHH', cd, 4)
check('version made by = 20', ver_made == 20, str(ver_made))
check('version needed = 20（deflate）', ver_need == 20, str(ver_need))
check('flags = 0', flags == 0, str(flags))
check('method = 8', method == 8, str(method))

tm, dm = struct.unpack_from('<HH', cd, 12)
check('mtime/mdate 顺序正确', (tm, dm) == (0x1234, 0x5678), f'{tm:#x} {dm:#x}')

crc, csize, fsize = struct.unpack_from('<III', cd, 16)
check('★ crc/csize/fsize 顺序正确（对调即解压失败）',
      (crc, csize, fsize) == (0xDEADBEEF, 100, 200),
      f'{crc:#x} {csize} {fsize}')
check('★ csize 在前 fsize 在后（不是反的）',
      csize == 100 and fsize == 200, f'csize={csize} fsize={fsize}')

nlen, elen, clen = struct.unpack_from('<HHH', cd, 28)
check('nlen/elen/clen 正确', (nlen, elen, clen) == (5, 0, 0), f'{nlen} {elen} {clen}')
check('lfh 偏移在 +42', struct.unpack_from('<I', cd, 42)[0] == 42)
check('文件名紧随其后', cd[46:51] == b'x.txt')

# version needed 按压缩方法：stored(0) → 10
cd0 = Z.build_cd('a', method=0, crc=0, csize=0, fsize=0, lfh_off=0)
check('method=0(stored) → version needed 10',
      struct.unpack_from('<H', cd0, 6)[0] == 10)

print('\n═══ 10. ★ build_cd 能被标准库读回（端到端）═══')
name = 'y.bin'
payload = b'abcdef'
crc_y = zipfile.crc32(payload) & 0xFFFFFFFF
lfh_y = Z.build_lfh(name, method=0, crc=crc_y,
                    csize=len(payload), fsize=len(payload))
cd_y = Z.build_cd(name, method=0, crc=crc_y,
                  csize=len(payload), fsize=len(payload), lfh_off=0)
eocd_y = (Z.EOCD_SIG + struct.pack('<HHHH', 0, 0, 1, 1)
          + struct.pack('<II', len(cd_y), len(lfh_y) + len(payload))
          + struct.pack('<H', 0))
blob_y = lfh_y + payload + cd_y + eocd_y
try:
    got = zipfile.ZipFile(io.BytesIO(blob_y)).read(name)
    check('标准库读回手工拼的 zip（build_cd 字段全对）', got == payload, repr(got))
except Exception as e:
    check('标准库读回手工拼的 zip（build_cd 字段全对）', False,
          f'{type(e).__name__}: {e}')

print('\n' + '─' * 50)
print(f'通过 {_pass}，失败 {_fail}')
sys.exit(0 if _fail == 0 else 1)
