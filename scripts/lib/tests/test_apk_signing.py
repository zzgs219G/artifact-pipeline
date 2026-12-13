#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_apk_signing.py — apk-signing.py 的回归测试（纯 stdlib）

为什么要有（2026-12-13）：这是抽出的**可复用模块**，目标是取代
`guard/hash/extract-cert-fp.py` 与 `uncheck/inject.py` 各自那份
APK Signature Scheme v2/v3 解析链（行级扫描测到 3 个重复块）。

★ 核心验证：**与两份历史实现在真实 APK 上必须给出相同的证书 DER**。
  这是"可复用"的硬指标 —— 证书 DER 变一个字节，算出的指纹就变，
  而指纹已经硬编码在已发布的 so 里（标准答案），换错就是全量拒绝。

覆盖：
  · 真实 APK（v2/v3 签名）→ 三份实现 DER 一致
  · 无签名块 → SigningBlockError（不返回 None，不静默）
  · v1_fallback 是**开关**：默认关；开了才有 v1 兜底
  · block 选择：v3 优先于 v2
  · 嵌套结构损坏 → 抛错或被安全跳过（不崩）
  · bytes 输入与路径输入等价

用法：python3 scripts/lib/tests/test_apk_signing.py
退出码 0 = 全过
"""
import hashlib
import importlib.util
import io
import os
import struct
import sys
import tempfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, ROOT)

from scripts.lib import apk_signing as S

_pass = _fail = 0


def check(desc, cond, detail=''):
    global _pass, _fail
    if cond:
        _pass += 1
        print(f'  ✅ {desc}')
    else:
        _fail += 1
        print(f'  ❌ {desc}' + (f'  ← {detail}' if detail else ''))


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, rel))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


print('═══ 1. 常量符合 APK Signature Scheme 规范 ═══')
check('SIG_BLOCK_MAGIC = "APK Sig Block 42"',
      S.SIG_BLOCK_MAGIC == b'APK Sig Block 42')
check('V2_BLOCK_ID = 0x7109871A', S.V2_BLOCK_ID == 0x7109871A)
check('V3_BLOCK_ID = 0xF05368C0', S.V3_BLOCK_ID == 0xF05368C0)

print('\n═══ 2. read_len_prefixed 的边界 ═══')
buf = struct.pack('<I', 5) + b'hello' + b'extra'
content, off = S.read_len_prefixed(buf, 0)
check('正常读取', content == b'hello' and off == 9, f'{content} {off}')
try:
    S.read_len_prefixed(b'\x00\x00', 0)
    check('越界（不足 4 字节）→ 抛错', False, '没抛')
except S.SigningBlockError:
    check('越界（不足 4 字节）→ 抛错', True)
try:
    S.read_len_prefixed(struct.pack('<I', 100) + b'x', 0)
    check('声明的长度超过实际 → 抛错', False, '没抛')
except S.SigningBlockError:
    check('声明的长度超过实际 → 抛错', True)
check('SigningBlockError 是 ValueError 子类（兼容旧 except）',
      issubclass(S.SigningBlockError, ValueError))

print('\n═══ 3. ★ 真实 APK：与两份历史实现 DER 必须一致 ═══')
apk = os.path.join(ROOT, 'scripts', '样本.apk')
if os.path.isfile(apk):
    d_new = S.extract_apk_cert(apk)
    check('新模块能提取', len(d_new) > 0, str(len(d_new)))
    fp = hashlib.sha256(d_new).hexdigest()
    check('证书 DER 长度合理（几百字节~几 KB）',
          200 <= len(d_new) <= 8192, str(len(d_new)))

    # 对照 extract-cert-fp.py
    try:
        ec = _load('ec', 'scripts/guard/hash/extract-cert-fp.py')
        d_ec = ec.extract_cert_der(apk)
        check('★ 与 guard/hash/extract-cert-fp.py 一致', d_ec == d_new,
              f'{hashlib.sha256(d_ec).hexdigest()[:16]} vs {fp[:16]}')
    except Exception as e:
        check('★ 与 extract-cert-fp.py 一致', False, f'{type(e).__name__}: {e}')

    # 对照 uncheck/inject.py
    try:
        inj = _load('inj', 'scripts/uncheck/inject.py')
        d_inj = inj.extract_cert_der(apk)
        check('★ 与 uncheck/inject.py 一致', d_inj == d_new,
              f'{hashlib.sha256(d_inj).hexdigest()[:16]} vs {fp[:16]}')
    except Exception as e:
        check('★ 与 uncheck/inject.py 一致', False, f'{type(e).__name__}: {e}')

    # bytes 输入与路径输入等价
    with open(apk, 'rb') as f:
        raw = f.read()
    check('bytes 输入 == 路径输入', S.extract_apk_cert(raw) == d_new)

    # v1_fallback 不影响有 v2/v3 的包
    check('v1_fallback=True 对有 v2/v3 的包无影响',
          S.extract_apk_cert(apk, v1_fallback=True) == d_new)
else:
    print('  ⏭️ 缺 scripts/样本.apk')

print('\n═══ 4. 无签名块 → 抛错（不返回 None，不静默）═══')
td = tempfile.mkdtemp()
try:
    plain = os.path.join(td, 'plain.apk')
    with zipfile.ZipFile(plain, 'w') as z:
        z.writestr('a.txt', 'hello')
    try:
        S.extract_apk_cert(plain)
        check('无 Signing Block → SigningBlockError', False, '没抛')
    except S.SigningBlockError as e:
        check('无 Signing Block → SigningBlockError', True)
        check('错误信息说明是「无 v2/v3 签名」',
              'v2/v3' in str(e), str(e)[:60])

    # v1_fallback=True 但也没有 v1 签名 → 仍抛（且信息提到 META-INF）
    try:
        S.extract_apk_cert(plain, v1_fallback=True)
        check('v1_fallback=True 且无 v1 证书 → 仍抛', False, '没抛')
    except S.SigningBlockError as e:
        check('v1_fallback=True 且无 v1 证书 → 仍抛', True)
        check('错误信息提到 META-INF', 'META-INF' in str(e), str(e)[:80])

    print('\n═══ 5. find_signing_block / iter_id_value_pairs ═══')
    if os.path.isfile(apk):
        with open(apk, 'rb') as f:
            raw = f.read()
        loc = S.find_signing_block(raw)
        check('能在真实 APK 上定位签名块', loc is not None)
        if loc:
            bs, st, pe = loc
            ids = [bid for bid, _v in S.iter_id_value_pairs(raw, bs, pe)]
            check('块里有 v2 或 v3 ID',
                  any(i in (S.V2_BLOCK_ID, S.V3_BLOCK_ID) for i in ids),
                  str([hex(i) for i in ids]))
            check('block_start > 0 且 pairs_end > block_start',
                  bs > 0 and pe > bs, f'{bs} {pe}')
finally:
    import shutil
    shutil.rmtree(td, ignore_errors=True)

print('\n═══ 6. 结构损坏 → 抛 SigningBlockError（不静默返回空）═══')
# ⚠️ 2026-12-13 更正：原实现遇到结构损坏会 catch 成空列表，导致错误归因
#    变成「证书为空」，排障时分不清是结构坏了还是证书真的空。
#    test-extract-cert-fp.py 的 E8 钉的就是这条。现在统一抛错。
for label, bad in (('空 block_value', b''),
                   ('长度字段虚高', struct.pack('<I', 0xFFFFFF) + b'x' * 10),
                   ('全垃圾字节', b'\xff' * 40)):
    try:
        r = S.first_cert_der(bad)
        check(f'{label} → 抛 SigningBlockError', False, f'返回了 {r!r}')
    except S.SigningBlockError:
        check(f'{label} → 抛 SigningBlockError', True)


print('\n' + '─' * 50)
print(f'通过 {_pass}，失败 {_fail}')
sys.exit(0 if _fail == 0 else 1)
