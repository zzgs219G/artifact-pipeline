#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_inject_dex_bytes_target.py — 注入类落点 dex 的回归测试（纯 stdlib）

## 为什么要有（2026-12-21 实测的 bug）

`inject-dex-bytes.py` 曾把注入类**硬编码**写进 `classes2.dex`。
单 dex 包（`样本.apk`）刚好没问题（classes2.dex 本来不存在）；
**多 dex 包会把原 classes2.dex 整个覆盖**：

    deepseek.apk 的原 classes2.dex    549952 B / 579 个类
    跑完 inject-dex-bytes 之后         2876 B / 2 个类   ← 业务类全丢

→ 产物装了必崩（少了 579 个类），而且**日志全绿**（没人检查覆盖）。
根因：smali 路径有 `dex-capacity.pick_target_dir` 的 n+1 规则，
字节层这条路是**新写的编排脚本，压根没接它**。

## 本测试钉住什么

  1. 落点 = `lib-dex.next_dex_name(现有 dex)`（n+1，与 smali 路径同一条规则）
  2. `inject-dex-bytes.py` 里**没有**硬编码 `classes2.dex` 当落点
  3. `--inject-dex` / `--inject-dex-out` 两个参数在（前置轮↔主轮共用一个 dex）
  4. 多 dex 场景：classes.dex + classes2.dex → 落点是 classes3.dex

⚠️ **不**跑真实注入（要 JVM + apktool，CI 里慢）——
   落点规则的算术由 test_lib_dex.py 的 6b 组覆盖，这里只钉「编排器有没有用它」。

用法：python3 scripts/inject/tests/test_inject_dex_bytes_target.py
退出码 0 = 全过
"""
import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
TARGET = os.path.join(ROOT, 'scripts', 'inject', 'inject-dex-bytes.py')
LIBDEX = os.path.join(ROOT, 'scripts', 'lib', 'lib-dex.py')

_pass = _fail = 0


def check(desc, cond, detail=''):
    global _pass, _fail
    if cond:
        _pass += 1
        print(f'  ✅ {desc}')
    else:
        _fail += 1
        print(f'  ❌ {desc}' + (f'  → {detail}' if detail else ''))


with open(TARGET, encoding='utf-8') as f:
    SRC = f.read()

_spec = importlib.util.spec_from_file_location('lib_dex', LIBDEX)
LD = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(LD)

print('① 落点规则用的是 lib-dex 的公共实现（不是自己算一遍）')
check('inject-dex-bytes 引了 lib-dex 的 dex 模块',
      'from scripts.lib import dex as _DEXLIB' in SRC)
check('落点调 _DEXLIB.next_dex_name', '_DEXLIB.next_dex_name(' in SRC)

print('\n② 不再硬编码 classes2.dex 当落点')
# 允许注释/文档里提到 classes2.dex（历史说明），但**代码**里不能有它当落点
code_lines = [l for l in SRC.splitlines()
              if not l.lstrip().startswith('#') and "'classes2.dex'" in l]
check('代码里没有 \'classes2.dex\' 字面量', not code_lines,
      f'仍出现在: {code_lines[:2]}')

print('\n③ 前置轮↔主轮共用同一个 dex 的通道在')
check('--inject-dex 参数（主轮指定落点）', "'--inject-dex'" in SRC)
check('--inject-dex-out 参数（前置轮写名字出去）', "'--inject-dex-out'" in SRC)

print('\n④ 多 dex 场景的落点算术（走 lib-dex 真实现）')
check('classes.dex + classes2.dex → classes3.dex',
      LD.next_dex_name(['classes.dex', 'classes2.dex']) == 'classes3.dex')
check('3 dex → classes4.dex',
      LD.next_dex_name(['classes.dex', 'classes2.dex', 'classes3.dex']) == 'classes4.dex')
check('只有 classes.dex → classes2.dex（单 dex 行为不变）',
      LD.next_dex_name(['classes.dex']) == 'classes2.dex')
check('空目录 → classes2.dex（绝不新建 classes.dex）',
      LD.next_dex_name([]) == 'classes2.dex')

print('\n' + '─' * 50)
print(f'通过 {_pass}，失败 {_fail}')
sys.exit(0 if _fail == 0 else 1)
