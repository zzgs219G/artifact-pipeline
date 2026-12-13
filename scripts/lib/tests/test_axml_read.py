#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_axml_read.py — axml-read.py 的回归测试（纯 stdlib + 真实 AXML）

为什么要有（2026-12-13 用户问「还有没有重复的地方」）：
行级相似度扫描发现 patch-debuggable / patch-extractnativelibs 有 33 个
重复代码块，加上 axml_edit.py 第三份，三处各写 AXML 解析。抽出本模块后
必须钉住行为 —— 因为解析错了是**静默错结论**（读到错的属性值而不报错）。

⚠️ 本模块开发时踩到的真坑（必须被测试覆盖）：
   UTF-16 字符串池的长度字段是 **2 字节小端**，不是规范文档说的
   「1~2 字节、高位 0x80 控制」。按后者读会错位一个字节，把 "theme"
   解成「琀栀攀洀攀」（每个字符 = 上一字符的低字节 + 下一字符的 00）。

用法：python3 scripts/lib/tests/test_axml_read.py
退出码 0 = 全过
"""
import os
import struct
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, ROOT)

from scripts.lib import axml_read as A

_pass = _fail = 0


def check(desc, cond, detail=''):
    global _pass, _fail
    if cond:
        _pass += 1
        print(f'  ✅ {desc}')
    else:
        _fail += 1
        print(f'  ❌ {desc}' + (f'  ← {detail}' if detail else ''))


def build_pool_demo():
    """手工造一个最小 AXML：只有外层容器 + 字符串池（UTF-16 模式）。

    ResStringPool_header 共 28 字节：
        type(2) hsize(2) size(4) count(4) styles(4) flags(4)
        stringsStart(4) stylesStart(4)
    之后紧跟 count 个 u32 偏移表，再往后是字符串数据区。
    """
    strs = ['theme', 'label']
    # 每条：2 字节长度 + UTF-16LE 字符 + 2 字节终止
    blobs, offsets, pos = [], [], 0
    for s in strs:
        offsets.append(pos)
        b = struct.pack('<H', len(s)) + s.encode('utf-16-le') + b'\x00\x00'
        blobs.append(b)
        pos += len(b)
    data_blob = b''.join(blobs)
    offsets_blob = b''.join(struct.pack('<I', o) for o in offsets)

    hsize = 28
    strings_start = hsize + len(offsets_blob)
    chunk_size = hsize + len(offsets_blob) + len(data_blob)

    header = struct.pack('<HHIIIIII', A.RES_STRING_POOL_TYPE, hsize, chunk_size,
                         len(strs), 0, 0, strings_start, 0)
    pool_chunk = header + offsets_blob + data_blob

    total = 8 + len(pool_chunk)
    return struct.pack('<HHI', 0x0003, 8, total) + pool_chunk



print('═══ 1. is_axml ═══')
check('空 bytes → False', A.is_axml(b'') is False)
check('None → False', A.is_axml(None) is False)
check('zip 数据 → False', A.is_axml(b'PK\x03\x04xxxx') is False)
check('AXML 魔数 → True', A.is_axml(b'\x03\x00\x08\x00' + b'\x00' * 8) is True)

print('\n═══ 2. iter_chunks 的 strict 语义 ═══')
good = build_pool_demo()
check('正常数据能迭代出 chunk', len(list(A.iter_chunks(good))) == 1)
# 造一个尺寸越界的 chunk
bad = bytearray(good)
struct.pack_into('<I', bad, 12, 0xFFFFFF)      # 改 size 为超大
try:
    list(A.iter_chunks(bytes(bad), strict=True))
    check('strict=True → 尺寸异常抛 AxmlError', False, '没抛')
except A.AxmlError:
    check('strict=True → 尺寸异常抛 AxmlError', True)
try:
    got = list(A.iter_chunks(bytes(bad), strict=False))
    check('strict=False → 静默停止（不抛）', True)
except Exception as e:
    check('strict=False → 静默停止（不抛）', False, str(e))
check('从 8 开始（跳过外层容器）',
      list(A.iter_chunks(good))[0][1] == 8,
      str(list(A.iter_chunks(good))))

print('\n═══ 3. ★ 字符串池 UTF-16 长度是 2 字节（本轮踩的坑）═══')
demo = build_pool_demo()
_ch, pool_off, _hs, _sz = list(A.iter_chunks(demo))[0]
pool = A.read_string_pool(demo, pool_off)
check('解出 2 条', len(pool) == 2, str(pool))
check('第 0 条 = theme（不是「琀栀攀洀攀」）', pool[0] == 'theme', repr(pool[0]))
check('第 1 条 = label', pool[1] == 'label', repr(pool[1]))

print('\n═══ 4. ★ 真实 AXML（scripts/样本.apk）═══')
apk = os.path.join(ROOT, 'scripts', '样本.apk')
if os.path.isfile(apk):
    raw = zipfile.ZipFile(apk).read('AndroidManifest.xml')
    check('真实 manifest 是 AXML', A.is_axml(raw), '如果不是说明 apktool 用了完整解包')
    real_pool = None
    for (ct, off, hs, sz) in A.iter_chunks(raw):
        if ct == A.RES_STRING_POOL_TYPE:
            real_pool = A.read_string_pool(raw, off)
            break
    check('读到字符串池', real_pool is not None and len(real_pool) > 50,
          str(len(real_pool) if real_pool else 0))
    # 这些是 manifest 里必然出现的英文标识符，解错了会变成乱码
    for kw in ('theme', 'label', 'icon', 'name', 'application'):
        check(f'池里含 {kw!r}（解码正确）', kw in real_pool)

    # 元素 + 属性
    elems = {}
    for (off, hs, sz, name, attrs) in A.iter_start_elements(raw, real_pool):
        if name in ('manifest', 'application') and name not in elems:
            elems[name] = attrs
    check('找到 <manifest>', 'manifest' in elems)
    check('找到 <application>', 'application' in elems)

    def attr_of(elem, want):
        for (ns, nm, rw, tp, dt) in elems.get(elem, []):
            if nm < len(real_pool) and real_pool[nm] == want:
                return (tp, dt)
        return None

    pkg = attr_of('manifest', 'package')
    check('manifest 有 package 属性（type=0x03 STRING）',
          pkg is not None and pkg[0] == 0x03, str(pkg))
    en = attr_of('application', 'extractNativeLibs')
    check('application 有 extractNativeLibs（type=0x12 BOOLEAN）',
          en is not None and en[0] == 0x12, str(en))
else:
    print('  ⏭️ 缺 scripts/样本.apk，跳过真实 AXML 测试')

print('\n═══ 5. find_string_index ═══')
check('找到返回索引', A.find_string_index(['a', 'b'], 'b') == 1)
check('找不到返回 None（不是 -1）', A.find_string_index(['a'], 'z') is None)

print('\n' + '─' * 50)
print(f'通过 {_pass}，失败 {_fail}')
sys.exit(0 if _fail == 0 else 1)
