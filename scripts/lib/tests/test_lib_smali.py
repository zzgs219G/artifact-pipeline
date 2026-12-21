#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_lib_smali.py — lib-smali.py 的回归测试（纯 stdlib）

为什么要有：这是"底层原语"，被 5+ 个模块依赖。原语错了，
上层所有插桩一起错，而且**表现各不相同**（有的编不过、有的编过但语义错）。

覆盖：
  · REGS_RE 整行锚定（`.locals 3` vs `.locals 30` 不能互相匹配）
  · parse_method_header 各种方法名（<init> / <clinit> / R8 混淆名 / 中文）
  · find_regs_line 跳过注释、遇到第一条真指令就放弃
  · method_body_range / iter_methods 正确切分
  · class_desc_to_rel 拒绝无分号（报错七同型）
  · normalize_class_desc 三种输入形态

用法：python3 scripts/lib/tests/test_lib_smali.py
退出码 0 = 全过
"""
import importlib.util
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))  # 仓库根
TARGET = os.path.join(ROOT, 'scripts', 'lib', 'lib-smali.py')

_spec = importlib.util.spec_from_file_location('lib_smali', TARGET)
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
        print(f'  ❌ {desc}' + (f'  ({detail})' if detail else ''))


print('═══ 1. REGS_RE 必须整行锚定 ═══')
for line, expect in [
    ('    .locals 3', ('locals', 3)),
    ('    .registers 12', ('registers', 12)),
    ('\t.locals 0', ('locals', 0)),
    ('    .locals 30', ('locals', 30)),
]:
    m = M.REGS_RE.match(line)
    check(f'{line.strip()!r} → {expect}',
          m is not None and (m.group('kind'), int(m.group('n'))) == expect,
          m.group(0) if m else 'no match')

# 关键：`.locals 3` 不能匹配 `.locals 30`（行尾锚定）
check('.locals 30 的 n 是 30 不是 3',
      int(M.REGS_RE.match('    .locals 30').group('n')) == 30)
# 非整行不匹配
for bad in ('    .locals 3 # 注释', '    .locals', '  .local v0, "x":I'):
    check(f'不匹配 {bad!r}', M.REGS_RE.match(bad) is None)

print('\n═══ 2. parse_method_header 各种方法名 ═══')
cases = [
    ('.method public static constructor <clinit>()V',
     dict(name='<clinit>', proto='()V', is_static=True, is_clinit=True)),
    ('.method public constructor <init>()V',
     dict(name='<init>', proto='()V', is_constructor=True)),
    ('.method public onCreate(Landroid/os/Bundle;)V',
     dict(name='onCreate', proto='(Landroid/os/Bundle;)V')),
    ('.method public static native dn(Ljava/lang/String;I)Ljava/lang/String;',
     dict(name='dn', is_native=True, is_static=True)),
    # R8 混淆后的中文/符号名（本仓库真实样本里有）
    ('.method public final l۟(Landroid/os/Bundle;)V',
     dict(name='l۟', proto='(Landroid/os/Bundle;)V')),
    ('.method public static a$b(I)V', dict(name='a$b', proto='(I)V')),
    # ⚠️ 报错十的形态：R8 合成方法名里带括号（参数里嵌套方法引用）
    #    必须用【第一个 '('】切，用 rfind 或非贪婪正则都会切错
    ('.method public static access$000(Lcom/A;->onCreate(Landroid/os/Bundle;)V)V',
     dict(name='access$000', proto='(Lcom/A;->onCreate(Landroid/os/Bundle;)V)V')),
]
for line, want in cases:
    h = M.parse_method_header(line)
    ok = h is not None
    if ok:
        for k, v in want.items():
            if h.get(k) != v:
                ok = False
                break
    check(f'{line[:52]}…', ok, str(h) if h else 'None')

print('\n═══ 3. parse_method_header 拒绝非 .method 行 ═══')
for bad in ('    invoke-static {}', '.end method', '.field a:I', '.method', ''):
    check(f'拒绝 {bad!r}', M.parse_method_header(bad) is None)

print('\n═══ 4. find_regs_line ═══')
body = ['', '# 注释', '    .locals 3', '    const/4 v0, 0x0', '']
r = M.find_regs_line(body)
check('跳过空行与注释，找到 .locals 3', r == (2, 'locals', 3), str(r))

body2 = ['', '    .line 1', '    .param v0', '    .registers 9', '    return-void']
r2 = M.find_regs_line(body2)
check('跳 .line/.param 找到 .registers 9', r2 == (3, 'registers', 9), str(r2))

body3 = ['', '    const/4 v0, 0x0', '    .locals 3']
r3 = M.find_regs_line(body3)
check('先遇到真指令 → None（畸形方法）', r3 is None, str(r3))

print('\n═══ 4b. set_regs_n / bump_locals（2026-12-21 新增的「改」API）═══')
# 为什么要有：`改 .locals 数字` 曾在 anti-diff / encrypt-strings 各写一份
# （.locals 3 vs .locals 30 的整行锚定坑只该有一处）。
check('set_regs_n 改 .locals 的数字', M.set_regs_n('    .locals 2', 4) == '    .locals 4')
check('set_regs_n 保留缩进', M.set_regs_n('  .locals 2', 4).startswith('  '))
check('set_regs_n 也改 .registers', M.set_regs_n('    .registers 9', 4) == '    .registers 4')
check('set_regs_n 非 regs 行原样返回', M.set_regs_n('    const/4 v0, 0', 4) == '    const/4 v0, 0')
check('set_regs_n 不改指令里的数字（只改那一刻的 N）',
      M.set_regs_n('    .locals 3', 10) == '    .locals 10')

check('bump_locals：不足就抬（.locals 2 → 4）',
      M.bump_locals('    .locals 2', 4) == ('    .locals 4', True))
check('bump_locals：已够不动', M.bump_locals('    .locals 5', 4) == ('    .locals 5', False))
check('bump_locals：.registers 形态不动（参数在低端，不可平移）',
      M.bump_locals('    .registers 2', 4) == ('    .registers 2', False))
check('bump_locals：非 regs 行不动', M.bump_locals('    return-void', 4)
      == ('    return-void', False))
check('bump_locals：.locals 12 与 .locals 1 不混（整行锚定）',
      M.bump_locals('    .locals 12', 4) == ('    .locals 12', False))

print('\n═══ 5. method_body_range / iter_methods ═══')
text = '''.class public Lcom/t/A;
.super Ljava/lang/Object;

.method public a()V
    .locals 1
    return-void
.end method

.method public b(I)V
    .locals 2
    return-void
.end method
'''
ms = list(M.iter_methods(text))
check('iter_methods 找到 2 个方法', len(ms) == 2, str(len(ms)))
if len(ms) == 2:
    m0, s0, e0 = ms[0]
    check('第 1 个是 a()V', M.parse_method_header(text[m0.start():m0.end()])['name'] == 'a')
    check('第 2 个是 b', M.parse_method_header(text[ms[1][0].start():ms[1][0].end()])['name'] == 'b')
    # 方法体内容正确
    body0 = text[s0:e0]
    check('a 的方法体含 .locals 1', '.locals 1' in body0, repr(body0[:40]))
    check('a 的方法体不含 b 的内容', 'b(I)V' not in body0)

print('\n═══ 6. class_desc_to_rel 拒绝无分号（报错七同型）═══')
check("'Lcom/a/B;' → 'com/a/B.smali'",
      M.class_desc_to_rel('Lcom/a/B;') == 'com/a/B.smali')
try:
    M.class_desc_to_rel('Lcom/a/B')
    check('无分号必须抛 ValueError', False, '没抛')
except ValueError:
    check('无分号必须抛 ValueError', True)

print('\n═══ 7. normalize_class_desc ═══')
for src, want in [('com.a.B', 'Lcom/a/B;'),
                  ('Lcom/a/B', 'Lcom/a/B;'),
                  ('Lcom/a/B;', 'Lcom/a/B;')]:
    got = M.normalize_class_desc(src)
    check(f'{src!r} → {want!r}', got == want, got)

print('\n═══ 8. 真实 smali 文件冒烟（若解包目录在）═══')
REAL = os.environ.get('REAL_SMALI')
if REAL and os.path.isfile(REAL):
    with open(REAL, encoding='utf-8') as fp:
        txt = fp.read()
    ms = list(M.iter_methods(txt))
    check(f'真实文件切出 {len(ms)} 个方法（应 > 0）', len(ms) > 0, str(len(ms)))
    # 每个方法的头都能被 parse_method_header 解析
    bad = 0
    for m, _, _ in ms:
        hdr_line = txt[m.start():m.end()].split('\n')[0]
        if M.parse_method_header(hdr_line) is None:
            bad += 1
    check(f'所有方法头都能解析（{bad} 个失败）', bad == 0, f'{bad} 个')
    # 方法体范围不重叠、不越界
    prev_end = -1
    overlap = 0
    for m, s, e in ms:
        if s < prev_end or e > len(txt) or s > e:
            overlap += 1
        prev_end = e
    check('方法体范围无重叠/越界', overlap == 0, f'{overlap} 个异常')
else:
    print('  ℹ️ 跳过（设 REAL_SMALI=/path/to/X.smali 启用）')

print(f'\n{"─" * 50}\n通过 {_pass}，失败 {_fail}')
sys.exit(0 if _fail == 0 else 1)
