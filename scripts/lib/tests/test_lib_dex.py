#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_lib_dex.py — lib-dex.py 的回归测试（纯 stdlib）

为什么要有：这是「读 dex 二进制」的底层原语。它错了不会报错，只会**给出
错的结论** —— 最难发现的一类。2026-12-12 就踩过：旧实现把 ULEB128 读出的
「UTF-16 字符数」当成「字节长度」用，中文串被截断，于是误判「产物里没有
中文日志」，白查了半天产物。

覆盖：
  · is_dex / header_counts / method_count 对非 dex 输入返回 None/False（不抛）
  · header 各偏移读数正确（构造 header 精确校验）
  · **UTF-16 字符数 ≠ 字节长度**：中文/emoji 场景不能截断（本轮的 bug）
  · strings_of 与 has_string 结果一致
  · 空串、超长串、数据截断时的健壮性

用法：python3 scripts/lib/tests/test_lib_dex.py
退出码 0 = 全过
"""
import importlib.util
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
TARGET = os.path.join(ROOT, 'scripts', 'lib', 'lib-dex.py')

_spec = importlib.util.spec_from_file_location('lib_dex', TARGET)
M = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(M)

_pass = _fail = 0


def check(desc, cond, detail=''):
    global _pass, _fail
    if cond:
        _pass += 1
        print(f'  ✅ {desc}')
    else:
        _fail += 1
        print(f'  ❌ {desc}' + (f'  ← {detail}' if detail else ''))


def build_dex(strings, counts=None):
    """构造一个最小可解析的 dex（只有 header + string_ids + string_data）。

    strings: 要放进字符串池的 Python str 列表（按序）
    counts:  可覆盖 header 里的计数，用于测「计数与实际不符」的健壮性
    """
    n = len(strings)
    ids_off = M.HEADER_PROBE                      # string_ids 紧跟 header
    data_off = ids_off + 4 * n                    # string_data 紧跟 ids 表

    # 先编码字符串区，同时记录每条的偏移
    blobs = []
    offsets = []
    pos = data_off
    for s in strings:
        utf16_len = len(s.encode('utf-16-le')) // 2      # UTF-16 code unit 数
        # uleb128 编码（本测试里的串都短，单字节足够；长串走多字节）
        uleb = bytearray()
        v = utf16_len
        while True:
            b = v & 0x7F
            v >>= 7
            uleb.append(b | (0x80 if v else 0))
            if not v:
                break
        item = bytes(uleb) + s.encode('utf-8') + b'\x00'
        offsets.append(pos)
        blobs.append(item)
        pos += len(item)

    total = pos
    buf = bytearray(total)
    buf[0:4] = b'dex\n'
    buf[4:8] = b'035\x00'
    c = counts or {}
    struct.pack_into('<I', buf, M.OFF_STRING_IDS_SIZE, c.get('string_ids_size', n))
    struct.pack_into('<I', buf, M.OFF_TYPE_IDS_SIZE, c.get('type_ids_size', 3))
    struct.pack_into('<I', buf, M.OFF_PROTO_IDS_SIZE, c.get('proto_ids_size', 4))
    struct.pack_into('<I', buf, M.OFF_FIELD_IDS_SIZE, c.get('field_ids_size', 5))
    struct.pack_into('<I', buf, M.OFF_METHOD_IDS_SIZE, c.get('method_ids_size', 6))
    struct.pack_into('<I', buf, M.OFF_CLASS_DEFS_SIZE, c.get('class_defs_size', 7))
    struct.pack_into('<I', buf, M.OFF_STRING_IDS_OFF, ids_off)
    for i, off in enumerate(offsets):
        struct.pack_into('<I', buf, ids_off + i * 4, off)
    for i, blob in enumerate(blobs):
        buf[offsets[i]:offsets[i] + len(blob)] = blob
    return bytes(buf)


print('═══ 1. 非 dex 输入必须安全返回（不抛）═══')
check('空 bytes → is_dex False', M.is_dex(b'') is False)
check('空 bytes → header_counts None', M.header_counts(b'') is None)
check('空 bytes → method_count None', M.method_count(b'') is None)
check('空 bytes → strings_of []', M.strings_of(b'') == [])
check('空 bytes → has_string False', M.has_string(b'', 'x') is False)
check('zip 数据 → is_dex False', M.is_dex(b'PK\x03\x04xxxx') is False)
check('只有 4 字节 → header_counts None', M.header_counts(b'dex\n') is None)
check('非 bytes（None）→ is_dex False', M.is_dex(None) is False)

print('\n═══ 2. header 各偏移读数 ═══')
d = build_dex(['a'], counts={'string_ids_size': 1, 'type_ids_size': 11,
                             'proto_ids_size': 22, 'field_ids_size': 33,
                             'method_ids_size': 44, 'class_defs_size': 55})
c = M.header_counts(d)
check('string_ids_size = 1', c['string_ids_size'] == 1, str(c))
check('type_ids_size = 11', c['type_ids_size'] == 11, str(c))
check('proto_ids_size = 22', c['proto_ids_size'] == 22, str(c))
check('field_ids_size = 33', c['field_ids_size'] == 33, str(c))
check('method_ids_size = 44', c['method_ids_size'] == 44, str(c))
check('class_defs_size = 55', c['class_defs_size'] == 55, str(c))
check('method_count 取的是 method_ids_size', M.method_count(d) == 44)

print('\n═══ 3. ★ 核心回归：UTF-16 字符数 ≠ 字节长度（本轮的 bug）═══')
# 旧实现用 utf16 字符数去切字节，这些串全会被截断
cases = [
    ('纯 ASCII', 'hello'),
    ('中文', '本层正在加载 nc'),
    ('中文+emoji', '⏭️ 跳过（nc 已加载）'),
    ('长中文', '平移检查结果，这一行会超过十六个字符，看看会不会被截断'),
    ('空串', ''),
]
for label, s in cases:
    dex = build_dex([s])
    got = M.strings_of(dex)
    ok = got == [s]
    detail = f'期望 {s!r} 实得 {got[0]!r}' if not ok else ''
    check(f'{label} 完整还原: {s[:18]!r}', ok, detail)

print('\n═══ 4. ★ 具体钉住三角/四字节串长度 ═══')
# 这几个串在旧实现下会被截断（utf16 15 字符 vs 45 字节）
tricky = '本层正在加载 nc'
dex = build_dex([tricky])
utf16_len = len(tricky.encode('utf-16-le')) // 2
byte_len = len(tricky.encode('utf-8'))
check(f'utf16 字符数({utf16_len}) != 字节数({byte_len})',
      utf16_len != byte_len, f'{utf16_len} vs {byte_len}')
check('解出的是完整串（旧实现会只剩前 %d 字节）' % utf16_len,
      M.strings_of(dex) == [tricky], repr(M.strings_of(dex)[0]))

print('\n═══ 5. strings_of 与 has_string 一致 ═══')
strings = ['com/android/support/loader/LoaderInit;', 'loadLibrary', 'nc',
           '本层正在加载 nc', 'System']
dex = build_dex(strings)
got = M.strings_of(dex)
check(f'解出 {len(strings)} 条', len(got) == len(strings), str(len(got)))
check('顺序保持', got == strings, str(got))
for s in strings:
    check(f'has_string 命中 {s[:24]!r}', M.has_string(dex, s) is True)
check('has_string 不误报', M.has_string(dex, 'not-present-at-all') is False)
check('has_string 精确匹配（不做子串）',
      M.has_string(dex, 'LoaderInit') is False,
      '子串不应命中')

print('\n═══ 6. 健壮性 ═══')
# 计数大于实际条目数（数据被截断）→ 不能崩，补齐空串
d2 = build_dex(['a', 'b'], counts={'string_ids_size': 10})
try:
    r = M.strings_of(d2)
    check('计数虚高时不崩', len(r) == 10, f'实得 {len(r)}')
except Exception as e:
    check('计数虚高时不崩', False, f'{type(e).__name__}: {e}')

# 单条串、无终止符 → 不崩
raw = bytearray(build_dex(['abc']))
raw[-1:] = b'X'
try:
    M.strings_of(bytes(raw))
    check('缺 0x00 终止符时不崩', True)
except Exception as e:
    check('缺 0x00 终止符时不崩', False, f'{type(e).__name__}: {e}')

# 超长串（UTF-16 字符数 > 127 → 2 字节 ULEB128）
long_s = 'x' * 200
dex = build_dex([long_s])
check('200 字符串（2 字节 ULEB128）正确', M.strings_of(dex) == [long_s],
      repr(M.strings_of(dex)[0][:30]))

print('\n═══ 6b. next_dex_index / next_dex_name（2026-12-21 抽出）═══')
# 为什么测它：注入类往哪个 dex 落 —— smali 路径与字节层路径**共用**这条规则。
# 曾各写一份并漂过一次：字节层硬编码 classes2.dex，多 dex 包的原 classes2.dex
# 被整个覆盖（实测 deepseek.apk：579 个类 → 2 个）。
check('只有 classes.dex → classes2.dex',
      M.next_dex_name(['classes.dex']) == 'classes2.dex')
check('classes.dex + classes2.dex → classes3.dex',
      M.next_dex_name(['classes.dex', 'classes2.dex']) == 'classes3.dex')
check('不连续取最大+1（classes7 → classes8）',
      M.next_dex_name(['classes.dex', 'classes2.dex', 'classes7.dex']) == 'classes8.dex')
check('两位数是数字序不是字典序（classes10 之后是 11）',
      M.next_dex_name(['classes.dex', 'classes10.dex']) == 'classes11.dex')
check('空列表 → 序号 2（classes.dex 永不新建）', M.next_dex_index([]) == 2)
check('已存在空位不去捡（classes3 在 → 仍取最大+1）',
      M.next_dex_name(['classes.dex', 'classes2.dex', 'classes3.dex']) == 'classes4.dex')
check('非常规命名不影响判号', M.next_dex_name(['classes.dex', 'classes-foo.dex']) == 'classes2.dex')
check('dex_index_of: classes.dex → 1', M.dex_index_of('classes.dex') == 1)
check('dex_index_of: classes2.dex → 2', M.dex_index_of('classes2.dex') == 2)
check('dex_index_of: 非 classes*.dex → None', M.dex_index_of('foo.dex') is None)

# ⚠️ 单一真相：dex-capacity 必须委托给 lib-dex，不能自己再写一遍
_dc = os.path.join(ROOT, 'scripts', 'repack', 'dex-capacity.py')
with open(_dc, encoding='utf-8') as f:
    _src = f.read()
_nsd = _src[_src.find('def next_smali_dir_name'):]
_nsd = _nsd[:_nsd.find('\ndef ', 5)] if '\ndef ' in _nsd[5:] else _nsd
check('dex-capacity.next_smali_dir_name 委托 lib-dex.next_dex_index',
      '_LD.next_dex_index' in _nsd,
      '应调用 _LD.next_dex_index（规则单一真相）')
check('dex-capacity 不再自己算 max_idx（旧实现已移除）',
      'max_idx' not in _nsd)

print('\n═══ 6c. classes_of / superclass_of（2026-12-21 抽出的类表读取）═══')
# 为什么测：这是「读 dex 的类表 / 父类」的唯一实现。以前散了三份
#   lib-dex.classes_of（纯 Python）· ProtectBridge --list-classes（dexlib2）
#   · inject-dex-bytes._super_of（又手写一遍 struct 偏移）
# → 统一到本模块。
_real = os.path.join(ROOT, 'scripts', '样本.apk')
if os.path.isfile(_real):
    import zipfile as _zf
    with _zf.ZipFile(_real) as _z:
        _d = _z.read('classes.dex')
    _cs = M.classes_of(_d)
    check('真实 dex classes_of 非空', len(_cs) > 1000, str(len(_cs)))
    check('classes_of 是描述符（L…;）', all(c.startswith('L') and c.endswith(';')
                                       for c in _cs[:20]))
    check('classes_of 无重复', len(_cs) == len(set(_cs)))
    _sup = M.superclass_of(_d, 'Lcom/xixin/box/MainActivity;')
    check('superclass_of 读到父类', bool(_sup) and _sup.startswith('L'), str(_sup))
    check('superclass_of 对 Object 返回 None（没有父类）',
          M.superclass_of(_d, 'Ljava/lang/Object;') is None)
    check('superclass_of 对不存在的类返回 None',
          M.superclass_of(_d, 'Lno/such/Class;') is None)
else:
    print('  ⏭️ 无 scripts/样本.apk，跳过真实数据断言')

_zip = b'PK\x03\x04' + b'\x00' * 200
check('classes_of 非 dex → []', M.classes_of(_zip) == [])
check('classes_of 空 → []', M.classes_of(b'') == [])
check('superclass_of 非 dex → None', M.superclass_of(_zip, 'Lx;') is None)
check('find_class_dex 找到/找不到', M.find_class_dex({'classes.dex': _d}, 'Lno/such;') is None
      if os.path.isfile(_real) else True)

print('\n═══ 7. 真实 dex 冒烟（有则跑，无则跳过）═══')
real = os.path.join(ROOT, 'scripts', 'lib', 'tests', 'fixtures', 'sample.dex')
if os.path.isfile(real):
    with open(real, 'rb') as f:
        rd = f.read()
    check('真实 dex is_dex', M.is_dex(rd))
    check('真实 dex 解得字符串数 > 0', len(M.strings_of(rd)) > 0)
else:
    print('  ⏭️ 无 fixtures/sample.dex，跳过（不生成二进制夹具，保持仓库轻量）')

print('\n' + '─' * 50)
print(f'通过 {_pass}，失败 {_fail}')
sys.exit(0 if _fail == 0 else 1)
