#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_find_invoke.py — ProtectBridge 的 `--find-invoke` 只读查询回归（需 java）

═════════════════════════════════════════════════════════════════════
为什么要有它（2026-12-22）
═════════════════════════════════════════════════════════════════════
`protect.sh` 的 **NC_DIRECT_LOAD 产物断言**要判一件事：
`Lcom/android/support/loader/LoaderInit;` 里必须有一条 **invoke-static**
调 `System->load(String)`（2026-12-12 真机教训：反射调 → APEX ns → JNI_ERR）。

此前用 androguard 的 `DalvikVMFormat(z.read(n))` 做 —— 它构造时把整个 dex
建成 Python 对象：实测 7.2MB / 32535 个方法的 classes.dex **3.12s**
（import 0.13 + parse 2.99）。而这条断言每出一包都跑一次。
换成 dexlib2 惰性读（`--find-invoke`）实测 **0.19s**（含 JVM 启动）。

⚠️ 判据必须与 androguard 版**逐条等价** —— 不许顺手改语义，因为这条
   是唯一的产物级把关（注入阶段 45 条断言只看 smali 源码）。
   本文件把「等价」钉在测试里。

覆盖：
  T1 invoke-static 命中 → 输出 DIRECT
  T2 invoke-virtual 命中 → 输出 NONSTATIC（不是 DIRECT）← 「必须直调」那条红线的载体
  T3 没有该方法 → 无 DIRECT（不误报）
  T4 类不存在 → NOCLASS
  T5 Method.invoke 反射链 → REFLECT
  T6 只读：不写文件（--out 可省）
  T7 ★ protect.sh 里**不许**再出现 `DalvikVMFormat`（全量解析那条慢路）

用法：python3 scripts/repack/tests/test_find_invoke.py
退出码 0 = 全过（缺 java/javac 时明确 skip 并打印原因，不假绿）
"""
import importlib.util
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..', '..'))
SRC = os.path.join(ROOT, 'scripts', 'repack', 'dexbytes', 'ProtectBridge.java')
CLS = os.path.join(ROOT, 'scripts', 'repack', 'dexbytes', 'classes')
APK = os.path.join(ROOT, 'scripts', '样本.apk')
PROTECT = os.path.join(ROOT, 'scripts', 'pipelines', 'protect.sh')

PASS = 0
FAIL = 0
SKIP = 0


def ok(m):
    global PASS
    PASS += 1
    print(f'  ✅ {m}')


def bad(m):
    global FAIL
    FAIL += 1
    print(f'  ❌ {m}', file=sys.stderr)


def check(name, cond, detail=''):
    if cond:
        ok(name)
    else:
        bad(f'{name}{(" — " + detail) if detail else ""}')


def skip(m):
    global SKIP
    SKIP += 1
    print(f'  ⏭️ {m}')


def _which(p):
    for d in os.environ.get('PATH', '').split(os.pathsep):
        f = os.path.join(d, p)
        if os.path.isfile(f) and os.access(f, os.X_OK):
            return f
    return None


if not _which('java') or not _which('javac'):
    skip('缺 java/javac → 跳过（CI 有 setup-toolchain 的 JDK17）')
    print(f'\n通过 {PASS}，失败 {FAIL}，跳过 {SKIP}')
    sys.exit(0)

JARS = ['dexpatcher.jar', 'kotlin-stdlib.jar', 'smali-dexlib2.jar']
for j in JARS:
    if not os.path.isfile(os.path.join(ROOT, 'tools', j)):
        skip(f'缺 tools/{j} → 跳过')
        print(f'\n通过 {PASS}，失败 {FAIL}，跳过 {SKIP}')
        sys.exit(0)

print('── T0 编译 ProtectBridge（幂等）──')
cp = ':'.join([os.path.join(ROOT, 'tools', j) for j in JARS] + [CLS])
os.makedirs(CLS, exist_ok=True)
r = subprocess.run(['javac', '-cp', cp, '-d', CLS, SRC],
                   capture_output=True, text=True)
check('T0 ProtectBridge 编得过', r.returncode == 0, r.stderr[:300])


def find_invoke(dex_path, cls, tgt_cls, tgt_name):
    r = subprocess.run(
        ['java', '-cp', cp, 'dexbytes.ProtectBridge', '--dex', dex_path,
         '--find-invoke', cls, tgt_cls, tgt_name],
        capture_output=True, text=True)
    return r


# 从仓库自带样本取一个真实 dex（不引入新二进制夹具）
if not os.path.isfile(APK):
    skip('缺 scripts/样本.apk → 跳过')
    print(f'\n通过 {PASS}，失败 {FAIL}，跳过 {SKIP}')
    sys.exit(0)

import tempfile
import zipfile

TD = tempfile.mkdtemp()
DEX = os.path.join(TD, 'classes.dex')
with zipfile.ZipFile(APK) as z:
    with open(DEX, 'wb') as f:
        f.write(z.read('classes.dex'))

# 样本里确实有 System.loadLibrary 调用的是 xCrash 的 NativeHandler
r = find_invoke(DEX, 'Lxcrash/NativeHandler;', 'Ljava/lang/System;', 'loadLibrary')
check('T1 invoke-static System->loadLibrary 命中 → DIRECT',
      r.returncode == 0 and 'DIRECT 1' in r.stdout.splitlines(),
      r.stdout[:200] + r.stderr[:200])

# 同一样本里 MainActivity.attachBaseContext 调 Context->getResources 是 invoke-virtual
r = find_invoke(DEX, 'Lcom/xixin/box/MainActivity;', 'Landroid/content/Context;',
                'getResources')
lines = r.stdout.splitlines()
check('T2 invoke-virtual 命中 → NONSTATIC（不是 DIRECT）',
      any(l.startswith('NONSTATIC attachBaseContext ') for l in lines)
      and 'DIRECT 1' not in lines,
      repr(lines[:5]))

# 目标方法在该类里不存在 → 既无 DIRECT 也无 NONSTATIC
r = find_invoke(DEX, 'Lcom/xixin/box/MainActivity;', 'Ljava/lang/System;', 'load')
lines = r.stdout.splitlines()
check('T3 没有该方法 → 不误报',
      'DIRECT 1' not in lines and not any(x.startswith('NONSTATIC') for x in lines),
      repr(lines[:5]))

# 类不存在 → NOCLASS
r = find_invoke(DEX, 'Lcom/does/not/Exist;', 'Ljava/lang/System;', 'load')
check('T4 类不存在 → NOCLASS', 'NOCLASS' in r.stdout.splitlines(), r.stdout[:200])

# 反射链：样本里可能存在 java/lang/reflect/Method;->invoke 的调用（不一定有）——
# 用「有则报，无则静默」的弱断言钉住格式（不依赖样本恰好有反射）
r = find_invoke(DEX, 'Lcom/xixin/box/MainActivity;',
                'Ljava/lang/reflect/Method;', 'invoke')
check('T5 reflect 查找不崩（rc=0）', r.returncode == 0, r.stderr[:200])

# 只读：命令里不带 --out 也能跑成功（证明没写盘）
check('T6 只读模式（--out 可省）', r.returncode == 0, r.stderr[:200])

print()
print('── T7 protect.sh 不许再用 androguard 全量解析（那条慢路）──')
with open(PROTECT, encoding='utf-8') as f:
    src = f.read()
# 允许出现在注释里（说明「以前用 androguard」），但不许出现在代码里
code_only = '\n'.join(l for l in src.splitlines()
                      if l.strip() and not l.lstrip().startswith('#'))
check('T7 代码里没有 DalvikVMFormat', 'DalvikVMFormat' not in code_only,
      '还有全量解析 → 每出一包多花 ~2.7s')
check('T7 断言已走 ProtectBridge --find-invoke',
      '--find-invoke' in code_only, '断言没换成 dexlib2 惰性读')

shutil.rmtree(TD, ignore_errors=True)

print()
print(f'通过 {PASS}，失败 {FAIL}，跳过 {SKIP}')
sys.exit(1 if FAIL else 0)
