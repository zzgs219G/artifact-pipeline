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

print('\n═══ 7. ★ extractNativeLibs 属性不存在 →「补」而不是抛错（2026-12-22）═══')
# 起因：com.yanben.App 的 manifest 压根没有 extractNativeLibs（targetSdk=23
# → 缺省 false → so 安装时不解压），旧语义 missing_is_ok=False 直接抛
# AxmlError → 整条流水线终止（云端 run 50972824663）。
# ⚠️ 不能当「默认值不用改」跳过 —— 那会让 so 压缩后装不上。
#
# 夹具：把真实样本 manifest 里 extractNativeLibs 的**属性名索引**改成一个
# 池里没别的用处的字符串？不行（属性名索引是池索引，改了就变别的属性）。
# 改为：用 axml_edit 的 add_boolean_attr 造一个「有该属性」的文件不行 ——
# 反了。用另一条路：把样本的 extractNativeLibs 属性**整体删掉**太复杂。
# 最简可靠的做法：拿 yanben 那种「没有该属性」的形态 —— 用 axml_read
# 自己写的 `set_boolean_attr(..., pool_missing_is_ok=True)` 读一把就知道
# 该夹具缺属性。**这里直接用合成缺属性夹具**（不需要 aapt）。
def _mk_no_extract_manifest():
    """造一份没有 extractNativeLibs 的 AXML（从样本改：把该属性从
    <application> 的 attr 数组里删掉 —— 只动 attrCount/attrStart/chunk size，
    另加删掉池里的名字没必要，读属性名索引时用不到）。"""
    d = bytearray(RAW)
    pool_off = None
    for (ctype, off, hsize, size) in A.iter_chunks(d, strict=False):
        if ctype == A.RES_STRING_POOL_TYPE:
            pool_off = off
            pool = A.read_string_pool(d, off)
            break
    idx = A.find_string_index(pool, 'extractNativeLibs')
    # <application> 的 START_ELEMENT
    for (off, hs, sz, elem, attrs) in A.iter_start_elements(d, pool, strict=False):
        if elem != 'application':
            continue
        a_start, a_size = struct.unpack_from('<HH', d, off + hs + 8)
        base = off + hs + a_start
        for k, (ns, nm, rw, tp, dt) in enumerate(attrs):
            if nm != idx:
                continue
            ao = base + k * a_size
            # 删 20 字节属性：后面整体前移
            d[ao:ao + a_size] = b''
            # attrCount -1（chunk 内 headerSize+8+4 处）
            cnt = struct.unpack_from('<H', d, off + hs + 8 + 4)[0]
            struct.pack_into('<H', d, off + hs + 8 + 4, cnt - 1)
            # chunk size -20
            csz = struct.unpack_from('<I', d, off + 4)[0]
            struct.pack_into('<I', d, off + 4, csz - a_size)
            # 文件头 total size -20
            struct.pack_into('<I', d, 4, len(d))
            return bytes(d)
    return None


no_en = _mk_no_extract_manifest()
check('夹具造出来了（没有 extractNativeLibs）', no_en is not None)
if no_en:
    p = write_tmp(no_en)
    try:
        try:
            changed, msg = PE.patch_manifest(p)
            check('不再抛错', True)
            check('changed=1', changed == 1, f'changed={changed} {msg}')
            after = open(p, 'rb').read()
            check('文件被改写（变长）', after != no_en)
            check('文件头 size == 实际长度',
                  struct.unpack_from('<I', after, 4)[0] == len(after))
            # 补出来的属性必须真的能被读回来、且类型是 BOOLEAN true
            pool2 = None
            for (ctype, off, hs, sz) in A.iter_chunks(after, strict=False):
                if ctype == A.RES_STRING_POOL_TYPE:
                    pool2 = A.read_string_pool(after, off)
                    break
            got = None
            for (off, hs, sz, elem, attrs) in A.iter_start_elements(
                    after, pool2, strict=False):
                if elem != 'application':
                    continue
                for (ns, nm, rw, tp, dt) in attrs:
                    if pool2[nm] == 'extractNativeLibs':
                        got = (tp, dt)
            check('补回来的属性 type=0x12 且 data=0xFFFFFFFF（true）',
                  got == (0x12, 0xFFFFFFFF), str(got))
            # 幂等
            ch2, _m2 = PE.patch_manifest(p)
            check('幂等：再跑一次 changed=0', ch2 == 0, f'changed={ch2}')
        except Exception as e:      # noqa: BLE001
            check('不再抛错', False, f'{type(e).__name__}: {e}')
    finally:
        os.unlink(p)

print('\n' + '─' * 50)
print(f'通过 {_pass}，失败 {_fail}')
sys.exit(0 if _fail == 0 else 1)
