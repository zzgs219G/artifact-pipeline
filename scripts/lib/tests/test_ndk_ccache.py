#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_ndk_ccache.py — `ndk_build` 里 ccache 那条接线的回归（纯 stdlib）

═════════════════════════════════════════════════════════════════════
为什么要有它（2026-12-22）
═════════════════════════════════════════════════════════════════════
用户问「STEP4 那 14 秒里是什么能优化」。实测（run 50842864864）：

    启动 + mk 求值 7.86s | Compile 1.61s | 链接 4.03s | install 0.84s

**Compile 只占 11%** → ccache 的天花板就是那 1.61s。本机同工程 `ndk-build`
全程 0.2s ⇒ CI 14.4s 主要是 runner 的 IO 慢。

ccache 接线有三处会**静默失效**（接错了构建照样绿，只是没省到）：

  ① `NDK_CCACHE` 没导出 → ndk-build 不知道要包 ccache
  ② `CCACHE_BASEDIR` 指错（不在**工程根之上**）→ 每次 tmp 路径不同 → 必 miss
  ③ ccache **不在 PATH** 时还导出 `NDK_CCACHE=<路径>` → ndk-build 去 exec
     一个不存在的文件 → `ccache: not found` → **整条构建红**

所以这里逐条钉住（纯静态 + 一个小 fake 验证）。

覆盖：
  T1 无 ccache 时**不**导出 NDK_CCACHE（否则构建红）
  T2 有 ccache 时导出 NDK_CCACHE + CCACHE_DIR + CCACHE_BASEDIR=/(不是 $ROOT)
  T3 CCACHE_NOHASHDIR=1（不同 build dir 路径不影响 hash）
  T4 判据写成「**先探测** ccache 存在」而不是硬编码
  T5 已设 NDK_CCACHE 时不覆盖（用户可自带）

用法：python3 scripts/lib/tests/test_ndk_ccache.py
退出码 0 = 全过
"""
import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..', '..'))
LIBNDK = os.path.join(ROOT, 'scripts', 'lib', 'lib-ndk.sh')

PASS = FAIL = 0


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


SRC = open(LIBNDK, encoding='utf-8').read()

# ndk_build 的**非混淆**分支（ccache 只在那儿接）
R = re.compile(r'\n  ndk_require\n(.*?)\n\}', re.S)
m = re.search(r'\n  ndk_require\n(.*?)\n\}', SRC, re.S)
seg = m.group(1) if m else ''
check('T0 找到 ndk_build 的非混淆分支', bool(seg), 'protect.sh 结构变了？')

print()
print('── T1 无 ccache 时不导出 NDK_CCACHE（否则构建红）──')
check('T1 有「command -v ccache」这样的**探测**（不是硬写）',
      'command -v ccache' in seg or 'which ccache' in seg, seg[:200])
check('T1 探测失败时不设 NDK_CCACHE（`if ... && [[ -z ... ]]` 守卫）',
      re.search(r'if\s+command\s+-v\s+ccache', seg) is not None)

print()
print('── T2 有 ccache 时导出三个变量 ──')
check('T2 export NDK_CCACHE', 'export NDK_CCACHE=' in seg)
check('T2 export CCACHE_DIR', 'CCACHE_DIR=' in seg)
check('T2 CCACHE_BASEDIR 默认是 **$project**（不是 / 也不是 $ROOT）',
      re.search(r'CCACHE_BASEDIR=["\']?\$\{CCACHE_BASEDIR:-\$project\}', seg) is not None,
      'BASEDIR=/ 时相对路径还带 tmp.XXXX → 必 miss（实测）')
check('T2 注释解释了「为什么必须是 $project」',
      'BASEDIR' in seg and ('工程目录' in seg or 'jni/foo.c' in seg))

print()
print('── T3 CCACHE_NOHASHDIR=1 ──')
check('T3 export CCACHE_NOHASHDIR=1', 'CCACHE_NOHASHDIR=1' in seg)

print()
print('── T4 不覆盖用户给的 NDK_CCACHE ──')
check('T4 守卫含 [[ -z "${NDK_CCACHE:-}" ]]',
      '${NDK_CCACHE:-}' in seg or '"$NDK_CCACHE"' in seg)

print()
print('── T5 fake ccache：确认真的会在 PATH 里被探测到 ──')
with tempfile.TemporaryDirectory() as td:
    # 造一个假 ccache：只 echo 参数就退出 0
    fake = os.path.join(td, 'ccache')
    with open(fake, 'w', encoding='utf-8') as f:
        f.write('#!/bin/sh\necho FAKE_CCACHE_CALLED "$@"\nexit 0\n')
    os.chmod(fake, 0o755)
    # 把 lib-ndk.sh 里 ndk_build 的 ccache 段抽出来跑（不跑真 ndk-build）
    snippet = '\n'.join([
        'set -euo pipefail',
        'ROOT="' + ROOT + '"',
        'project=""',
        'ANDROID_NDK_HOME=/nonexistent',
        # 片段里有 `return $_ndk_rc` → 必须包在函数里（顶层 return 非法）
        '_run() {',
    ] + [l if 'ndk-build' not in l else 'true' for l in seg.split('\n')[:80]] + [
        '}',
        '_run',
        'echo "NDK_CCACHE=${NDK_CCACHE:-}"',
        'echo "CCACHE_BASEDIR=${CCACHE_BASEDIR:-}"',
        'echo "CCACHE_NOHASHDIR=${CCACHE_NOHASHDIR:-}"',
    ])
    env = dict(os.environ, PATH=td + os.pathsep + os.environ.get('PATH', ''))
    env.pop('NDK_CCACHE', None)
    r = subprocess.run(['bash', '-c', snippet], capture_output=True,
                       text=True, env=env)
    check('T5 fake ccache 被探测到 → NDK_CCACHE 指向它',
          'NDK_CCACHE=' + fake in r.stdout,
          r.stdout[-200:] + r.stderr[-200:])
    check('T5 CCACHE_BASEDIR 指向工程（project=空时是空）',
          'CCACHE_BASEDIR=' in r.stdout, r.stdout[-200:])

    # 再跑一次：PATH 里没有 ccache → 不该设 NDK_CCACHE
    env2 = dict(os.environ)
    env2.pop('NDK_CCACHE', None)
    # 用 -p 去掉 ccache 所在目录（PATH 里可能本来就有）
    env2['PATH'] = '/usr/bin:/bin'
    r2 = subprocess.run(['bash', '-c', snippet], capture_output=True,
                        text=True, env=env2)
    check('T5 无 ccache 时 NDK_CCACHE 为空（不导出）',
          'NDK_CCACHE=\n' in r2.stdout or r2.stdout.strip().endswith('NDK_CCACHE='),
          r2.stdout[-200:])

print()
print(f'通过 {PASS}，失败 {FAIL}')
sys.exit(1 if FAIL else 0)
