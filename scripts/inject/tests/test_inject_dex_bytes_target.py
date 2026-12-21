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
# ⚠️ 2026-12-22：落点从「永远 n+1」改成「先看本轮自建的可复用」
#    （`_DEXLIB.inject_dex_with_room`，同一份 lib-dex）—— 同一条流水线里
#    有两处注入（inject-dex-bytes + stringenc --dex-mode），各算一次 n+1
#    会得到 classes2.dex + classes3.dex 两份（实测 run 50829180833）。
#    判据：落点必须走 lib-dex 的公共实现（不是自己算）。
check('落点调 _DEXLIB 的公共实现（inject_dex_with_room / next_dex_name）',
      ('_DEXLIB.inject_dex_with_room(' in SRC) or ('_DEXLIB.next_dex_name(' in SRC))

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

print('\n⑤ 跨 dex 定位（2026-12-21 修）：注入点类 → 所在 dex')
# 曾经：inject-dex-bytes.py 只把 classes.dex 喂给 ProtectBridge，而注入点
# 不一定在 classes.dex（Epic_1.9.1 MainActivity/App 都在 classes2.dex、
# 云镜_3.2.6 MainActivity 在 classes2.dex）→ 两处全被"跳过"但日志 ✅。
check('有 _dex_of_class（按 class_defs 找类所在 dex）', 'def _dex_of_class(' in SRC)
check('_dex_of_class 用 _DEXLIB.classes_of（不是字符串池）',
      '_DEXLIB.classes_of(' in SRC)
check('主轮按 dex 分组后逐个调 ProtectBridge（不再只喂 classes.dex）',
      'for dn, jobs in sorted(per_dex.items()):' in SRC
      and "'--dex', dp, '--out', dp" in SRC)
check('_group_sites 找不到类就返回 None（调用方据此报错退出，不是 ⚠️ 装绿）',
      'def _group_sites(' in SRC
      and 'return None' in SRC.split('def _group_sites')[1][:1200]
      and '❌' in SRC.split('def _group_sites')[1][:1200])
check('调用方在 groups is None 时 return 2',
      'if groups is None:' in SRC and 'return 2' in SRC)
check('_dex_of_class 找不到 → None（不静默当成 classes.dex）',
      'return None' in SRC.split('def _dex_of_class')[1][:1500])

print('\n⑥ 缺 onCreate 时新建覆写（--ensure-entry，2026-12-21 修）')
# smali 路径的 inject-javacheck._create_oncreate_override 同语义。
# 实测 云镜_3.2.6：MainActivity 没有 onCreate（继承自 Lcom/yj/obf/c20;）
check('有 --ensure-entry 参数', "'--ensure-entry'" in SRC)
check('有 _super_of（读 class_defs 的 superclass_idx）', 'def _super_of(' in SRC)
_pb = os.path.join(ROOT, 'scripts', 'repack', 'dexbytes', 'ProtectBridge.java')
_JC = open(os.path.join(ROOT, 'scripts', 'guard', 'javalink', 'inject-javacheck.py'), encoding='utf-8').read()
with open(_pb, encoding='utf-8') as f:
    _pbsrc = f.read()
check('ProtectBridge 有 ensureEntryMethods', 'ensureEntryMethods' in _pbsrc)
check('新建的方法体含 invoke-super + return-void',
      'invoke-super " + regList' in _pbsrc and '0x0e' in _pbsrc)
check('--ensure-entry 在 --entry/--inject-call 之前跑',
      _pbsrc.find('if (!ensureEntries.isEmpty())') < _pbsrc.find('if (!entries.isEmpty())'),
      'ensure 必须早于第③层/调用点，否则新建的 onCreate 用不上')

print('\n⑦ 「读 dex 类表」只能有一份实现（2026-12-21 统一）')
# 原来散了三份：
#   lib-dex.classes_of（纯 Python）
#   ProtectBridge --list-classes（dexlib2，经 inject-javacheck._scan_class_names_from_dex）
#   inject-dex-bytes._super_of（又手写一遍 struct 偏移读 class_defs）
check('inject-dex-bytes 的 _super_of 委托 lib-dex（不是手写 struct）',
      '_DEXLIB.superclass_of(' in SRC and 'struct as _st' not in SRC)
check('inject-javacheck._scan_class_names_from_dex 走 lib-dex.classes_of',
      'dex_lib.classes_of(' in _JC)
_jc_scan = _JC.split('def _scan_class_names_from_dex')[1].split('def pick_wrapper_name')[0]
# 剥掉 docstring 后再看（docstring 会提「原实现是 …--list-classes」，那是说明）
_q = _jc_scan.split('\"\"\"')
_jc_code = ''.join(_q[i] for i in range(0, len(_q), 2))
check('inject-javacheck 不再调 ProtectBridge --list-classes（不留 subprocess）',
      'subprocess' not in _jc_code and 'ProtectBridge' not in _jc_code)
check('ProtectBridge 的 --list-classes 模式已删（只留注释说明）',
      'case "--list-classes"' not in _pbsrc and 'listClasses(byte[]' not in _pbsrc)

print('\n' + '─' * 50)
print(f'通过 {_pass}，失败 {_fail}')
sys.exit(0 if _fail == 0 else 1)
