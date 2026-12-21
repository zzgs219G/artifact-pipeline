#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_lib_package.py — scripts/lib 作为统一入口的契约测试（纯 stdlib）

为什么要有：`scripts/lib/__init__.py` 的价值是**让复用变成一行**：

    from scripts.lib import dex, apk

如果它坏了（别名表过期、某个模块文件改名、fail-fast 变成静默 None），
后果不是报错，而是「每个人又开始抄 6 行 bootstrap」，然后重复文件重新长出来。
这正是 SMALI_DIR_RE 长出 6 份、find_smali_file 长出 4 份的根源。

覆盖：
  · _ALIASES 表里的每个别名都能拿到真模块（不是 None）
  · 每个模块的**关键 API 存在**（防止"导入了但里面是空的"）
  · 不存在的模块 → FileNotFoundError（fail-fast，不静默）
  · `import scripts.lib` 不会触发副作用（scripts/__init__.py 是空的）

用法：python3 scripts/lib/tests/test_lib_package.py
退出码 0 = 全过
"""
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
sys.path.insert(0, ROOT)

_pass = _fail = 0


def check(desc, cond, detail=''):
    global _pass, _fail
    if cond:
        _pass += 1
        print(f'  ✅ {desc}')
    else:
        _fail += 1
        print(f'  ❌ {desc}' + (f'  ← {detail}' if detail else ''))


print('═══ 1. 统一入口可用：from scripts.lib import … ═══')
try:
    from scripts.lib import dex, smali, smali_params, loader, apk
    check('五个模块全部导入成功', True)
except Exception as e:
    check('五个模块全部导入成功', False, f'{type(e).__name__}: {e}')
    print('\n（导入失败，后续测试跳过）')
    sys.exit(1)

print('\n═══ 2. 每个模块的关键 API 必须存在（防"导入了但是空的"）═══')
expect = {
    'dex': ['is_dex', 'header_counts', 'strings_of', 'has_string'],
    # ⚠️ smali 里**没有** SMALI_DIR_RE —— 那条纪律写得很清楚：
    #    lib-smali 只放「smali 文本结构」，不放「目录/文件定位」（那是 apk 的职责）
    'smali': ['parse_method_header', 'find_regs_line', 'iter_methods',
              'method_body_range', 'class_desc_to_rel',
              # 2026-12-21 新增的「改」API（此前「读」有库、「改」没有）
              'set_regs_n', 'bump_locals'],
    'apk': ['SMALI_DIR_RE', 'iter_smali_dirs', 'find_smali_file',
            'smali_dir_to_dex_name', 'read_manifest_text', 'ensure_dcc_dir'],
    'loader': ['import_by_path', 'import_by_relpath', 'repo_root_from'],
}
mods = {'dex': dex, 'smali': smali, 'apk': apk, 'loader': loader}
for name, attrs in expect.items():
    for a in attrs:
        check(f'{name}.{a} 存在', hasattr(mods[name], a))

print('\n═══ 3. 职责边界：SMALI_DIR_RE 只在 apk，不在 smali ═══')
check('apk 有 SMALI_DIR_RE', hasattr(apk, 'SMALI_DIR_RE'))
check('smali **没有** SMALI_DIR_RE（职责分离：smali 只管文本结构）',
      not hasattr(smali, 'SMALI_DIR_RE'),
      'smali 里出现了目录定位正则 —— 违反 lib-smali 的纪律')
check('apk.SMALI_DIR_RE 认 smali_classes10（两位数编号）',
      apk.SMALI_DIR_RE.match('smali_classes10') is not None)

print('\n═══ 4. fail-fast：别名表指向不存在的文件必须抛 ═══')
import scripts.lib as _pkg
_orig = dict(_pkg._ALIASES)
try:
    _pkg._ALIASES['ghost'] = 'lib-does-not-exist.py'
    try:
        _pkg._load_as('ghost', 'lib-does-not-exist.py')
        check('加载不存在的模块 → FileNotFoundError', False, '没抛')
    except FileNotFoundError:
        check('加载不存在的模块 → FileNotFoundError', True)
finally:
    _pkg._ALIASES.clear()
    _pkg._ALIASES.update(_orig)

print('\n═══ 5. scripts/__init__.py 不得有副作用 ═══')
init_py = os.path.join(ROOT, 'scripts', '__init__.py')
check('scripts/__init__.py 存在', os.path.isfile(init_py))
src = open(init_py, encoding='utf-8').read() if os.path.isfile(init_py) else ''
# 用 ast 判：模块体里只允许 docstring（Expr(Constant(str)))。
# ⚠️ 不能用「逐行看是否以 # 或 """ 开头」—— 多行 docstring 的中间行
#    会被误判成"有多余内容"（本测试第一版就是这么错的）。
import ast as _ast
try:
    _tree = _ast.parse(src)
    _extra = []
    for node in _tree.body:
        # docstring 是 Expr(Constant(str))
        if isinstance(node, _ast.Expr) and isinstance(node.value, _ast.Constant) \
                and isinstance(node.value.value, str):
            continue
        _extra.append(type(node).__name__)
    check('scripts/__init__.py 只有 docstring（无 import/赋值/调用）',
          not _extra, f'多出: {_extra}')
except SyntaxError as e:
    check('scripts/__init__.py 语法合法', False, str(e))

print('\n═══ 6. 按脚本路径执行时也能用（真实场景）═══')
# 造一个临时脚本，模拟 scripts/inject/xxx.py 的处境
import tempfile
with tempfile.TemporaryDirectory() as td:
    probe = os.path.join(td, 'probe.py')
    with open(probe, 'w', encoding='utf-8') as f:
        f.write(
            'import os, sys\n'
            f'sys.path.insert(0, {ROOT!r})\n'
            'from scripts.lib import apk, dex\n'
            'print("OK", hasattr(apk, "find_smali_file"), hasattr(dex, "strings_of"))\n')
    r = subprocess.run([sys.executable, probe], capture_output=True, text=True)
    check('子进程里 from scripts.lib 可导入',
          r.returncode == 0 and 'OK True True' in r.stdout,
          (r.stderr or r.stdout)[-200:])

print('\n' + '─' * 50)
print(f'通过 {_pass}，失败 {_fail}')
sys.exit(0 if _fail == 0 else 1)
