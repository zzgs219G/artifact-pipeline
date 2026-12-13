#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_patch_axml_attr.py — 两个 AXML 原位改写脚本的行为回归（纯 stdlib）

为什么要有（2026-12-13）：
`patch-extractnativelibs.py` 和 `patch-debuggable.py` **此前都没有独立测试**，
而它们在生产流水线里（`lib-repack.sh:82` 和 `:283`）。改动前先钉住行为，
否则"重构完发现产物坏了"只能装机才知道。

两个脚本干的是同一件事：**二进制 AXML 原位改写某个 boolean 属性**。
但缺省语义相反 —— 这正是它们**不该合并**的理由：

    extractNativeLibs: 属性不存在 → 抛错（原包没写，需重建 AXML，超出职责）
    debuggable:       属性不存在 → 返回成功（未设置 = 默认 false，无需改写）

⚠️ 用**真实 manifest**（scripts/样本.apk）做夹具，不手造 AXML ——
   我手造错了三次（chunk size / attrExt 布局 / 属性区偏移），而真实数据
   一次就跑通。造夹具的成本远大于"直接拿真实样本裁字段"。

   本样本恰好覆盖两个关键场景：
     · extractNativeLibs 已存在且为 true → 可验幂等
     · debuggable 不存在              → 可验"未设置=默认false"

用法：python3 scripts/repack/tests/test_patch_axml_attr.py
退出码 0 = 全过
"""
import os
import shutil
import struct
import sys
import tempfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, ROOT)

from scripts.lib import axml_read as A

import importlib.util as _u


def _load(name, rel):
    spec = _u.spec_from_file_location(name, os.path.join(ROOT, rel))
    m = _u.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


PE = _load('pe', 'scripts/repack/patch-extractnativelibs.py')
PD = _load('pd', 'scripts/repack/patch-debuggable.py')

SAMPLE = os.path.join(ROOT, 'scripts', '样本.apk')

_pass = _fail = 0


def check(desc, cond, detail=''):
    global _pass, _fail
    if cond:
        _pass += 1
        print(f'  ✅ {desc}')
    else:
        _fail += 1
        print(f'  ❌ {desc}' + (f'  ← {detail}' if detail else ''))


def real_manifest():
    return zipfile.ZipFile(SAMPLE).read('AndroidManifest.xml')


def read_attr(raw, attr_name):
    """返回 (type, data) 或 None。"""
    pool = None
    for (ct, off, hs, sz) in A.iter_chunks(raw):
        if ct == A.RES_STRING_POOL_TYPE:
            pool = A.read_string_pool(raw, off)
            break
    for (off, hs, sz, name, attrs) in A.iter_start_elements(raw, pool):
        for (ns, nm, rw, tp, dt) in attrs:
            if nm < len(pool) and pool[nm] == attr_name:
                return (tp, dt)
    return None


def write_tmp(data):
    fd, p = tempfile.mkstemp(suffix='.xml')
    os.write(fd, data)
    os.close(fd)
    return p


def set_attr(raw, attr_name, new_type, new_data):
    """把 attr_name 的 (type, data) 改掉，返回新 bytes（用于造场景）。"""
    buf = bytearray(raw)
    pool = None
    for (ct, off, hs, sz) in A.iter_chunks(raw):
        if ct == A.RES_STRING_POOL_TYPE:
            pool = A.read_string_pool(raw, off)
            break
    for (off, hs, sz, name, attrs) in A.iter_start_elements(raw, pool):
        base = off + hs
        a_start, a_size, a_cnt, _id = struct.unpack_from('<HHHH', buf, base + 8)
        abase = base + a_start
        for k in range(a_cnt):
            ao = abase + k * a_size
            aname = struct.unpack_from('<I', buf, ao + 4)[0]
            if aname < len(pool) and pool[aname] == attr_name:
                struct.pack_into('<HBB', buf, ao + 12, 8, 0, new_type)
                struct.pack_into('<I', buf, ao + 16, new_data)
                return bytes(buf)
    raise AssertionError(f'real manifest 里没有 {attr_name} 属性')


if not os.path.isfile(SAMPLE):
    print('⏭️ 缺 scripts/样本.apk，无法测试（本测试依赖真实 AXML 夹具）')
    sys.exit(0)

RAW = real_manifest()

print('═══ 0. 前置：真实 manifest 的初始状态 ═══')
check('是二进制 AXML', A.is_axml(RAW), 'apktool 可能用了完整解包')
en0 = read_attr(RAW, 'extractNativeLibs')
check('extractNativeLibs 存在且为 true', en0 == (0x12, 0xFFFFFFFF), str(en0))
check('debuggable 不存在（覆盖"未设置"场景）',
      read_attr(RAW, 'debuggable') is None)

print('\n═══ 1. patch-extractnativelibs: 已是 true → 幂等 ═══')
p = write_tmp(RAW)
try:
    changed, msg = PE.patch_manifest(p)
    check('已是 true 时 changed=0', changed == 0, f'changed={changed} msg={msg}')
    check('message 提到找到 1 处', '共 1 处' in msg, msg)
    check('文件内容未被改动', open(p, 'rb').read() == RAW)
finally:
    os.unlink(p)

print('\n═══ 2. patch-extractnativelibs: false → true ═══')
p = write_tmp(set_attr(RAW, 'extractNativeLibs', 0x12, 0))
try:
    check('改前是 false', read_attr(open(p, 'rb').read(), 'extractNativeLibs')
          == (0x12, 0), str(read_attr(open(p, 'rb').read(), 'extractNativeLibs')))
    changed, msg = PE.patch_manifest(p)
    check('changed=1', changed == 1, f'changed={changed} msg={msg}')
    after = open(p, 'rb').read()
    check('改后是 true', read_attr(after, 'extractNativeLibs') == (0x12, 0xFFFFFFFF),
          str(read_attr(after, 'extractNativeLibs')))
    check('仍是合法 AXML（能解析回来）', A.is_axml(after))
    check('文件大小不变（原位改写）', len(after) == len(RAW),
          f'{len(after)} vs {len(RAW)}')
finally:
    os.unlink(p)

print('\n═══ 3. ★ patch-debuggable: 属性不存在 → 成功返回（与 ② 相反）═══')
p = write_tmp(RAW)
try:
    changed, msg = PD.patch_manifest(p)
    check('属性不存在 → changed=0 且不抛（未设置=默认false）',
          changed == 0, f'changed={changed} msg={msg}')
    check('message 说明原因', '无需改写' in msg or '默认' in msg, msg)
finally:
    os.unlink(p)

print('\n═══ 4. patch-debuggable: 先插入 true，再改回 false ═══')
# 用 axml 的原始字节把 debuggable 加进去不容易（要扩字符串池），
# 所以反向验证：确认 patch 后文件不变（因为本来就没有该属性）。
p = write_tmp(RAW)
try:
    PD.patch_manifest(p)
    check('无该属性时文件不被改动', open(p, 'rb').read() == RAW)
finally:
    os.unlink(p)

print('\n═══ 5. 非 AXML 输入必须抛错（不能静默）═══')
p = write_tmp(b'PK\x03\x04not-an-axml-at-all')
try:
    for name, mod in (('extractnativelibs', PE), ('debuggable', PD)):
        try:
            mod.patch_manifest(p)
            check(f'{name}: 非 AXML → 抛异常', False, '没抛')
        except Exception:
            check(f'{name}: 非 AXML → 抛异常', True)
finally:
    os.unlink(p)

print('\n═══ 6. 文件不存在 → 抛异常 ═══')
missing = os.path.join(tempfile.gettempdir(), 'no-such-manifest-xyz.xml')
for name, mod in (('extractnativelibs', PE), ('debuggable', PD)):
    try:
        mod.patch_manifest(missing)
        check(f'{name}: 文件不存在 → 抛异常', False, '没抛')
    except Exception:
        check(f'{name}: 文件不存在 → 抛异常', True)

print('\n' + '─' * 50)
print(f'通过 {_pass}，失败 {_fail}')
sys.exit(0 if _fail == 0 else 1)
