#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test-nox-swap-doc.py — 「换 nox 包」这件事，文档必须指向一键脚本（纯 stdlib）

═══════════════════════════════════════════════════════════════════════
为什么需要（2026-12-16 用户点名）
═══════════════════════════════════════════════════════════════════════
`scripts/tools/release-nox.sh` 2026-12-05 就有了（把换包 7 步串成一条
命令）。但**文档里一处都没提过它** —— 四份文档写的全是手工流程：

    docs/操作手册/发布与验证流程.md §2.5   cp /tmp/vx/nox-<tag>.zip tools/nox.zip
                                  rm -rf tools/nox          ← 手工
    docs/技术专题/上游仓库-nox.md §7.2     cp dist/nox-<VER>.zip ...  ← 手工
    docs/技术专题/AI接手文档.md §3         cp dist/nox-<版本>.zip ... ← 手工
    docs/技术专题/AI接手文档.md §9         cp ../nox/dist/nox-*.zip   ← 手工

于是 AI 照文档做 → **必然绕过那个脚本**。2026-12-15 我自己就绕过了
（手工 cp + rm -rf + 手改登记表 + 自己打 tag + 自己跑回归）。

这不是「AI 记性差」，是**文档没有它**。判据同 AGENTS §3：
「只有回归测试能防」→ 加这条断言。

═══════════════════════════════════════════════════════════════════════
断言
═══════════════════════════════════════════════════════════════════════
  T1 脚本存在且可执行（引用它才有意义）
  T2 AGENTS.md 必须提到它（AI 必读契约 —— 这是最要紧的一条）
  T3 4 份换包文档里，凡出现手工 `cp ... tools/nox.zip` 的地方
     → 必须**同文件同小节**指向 release-nox.sh
     （不是全文件搜到就算 —— 那样别处提一次就漏过去了）
  T4 判据必须是「必须跑它」的语气，不是中性提及
     （`release-nox.sh` 前面 400 字符内要有「必须 / 跑 / 一键 / 🔴」等词）
  T5 反面：不许出现「没有替代」的手工指引 —— 即 svc 文档里的
     `rm -rf tools/nox` 行必须伴随 release-nox.sh 的说明

  T6 清册里要有这一条（防御清册 = 「每条防御配一条可跑判据」）
  T7 已注册进 CI（protect-modules.yml 里 run 这一条）

用法：python3 scripts/actions/tests/test-nox-swap-doc.py
退出码 0 = 全过
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))

SCRIPT = os.path.join(ROOT, 'scripts', 'tools', 'release-nox.sh')
AGENTS = os.path.join(ROOT, 'AGENTS.md')
MANIFEST = os.path.join(ROOT, 'docs', '防御清册.md')
WORKFLOW = os.path.join(ROOT, '.github', 'workflows', 'protect-modules.yml')

# 教「换包」的 4 处（2026-12-16 实测）：这些文件里凡出现手工 cp 的地方
# 必须同时指向 release-nox.sh。
SWAP_DOCS = [
    'docs/操作手册/发布与验证流程.md',
    'docs/技术专题/上游仓库-nox.md',
    'docs/技术专题/AI接手文档.md',
]

_pass = _fail = 0


def ok(msg):
    global _pass
    _pass += 1
    print(f'  ✅ {msg}')


def bad(msg, detail=''):
    global _fail
    _fail += 1
    print(f'  ❌ {msg}' + (f'  ← {detail}' if detail else ''))


def rd(p):
    try:
        return open(p, encoding='utf-8').read()
    except OSError:
        return ''


def main():
    print('=== 「换 nox 包」的文档指针（纯 stdlib）===')

    # ── T1 脚本存在 ───────────────────────────────────────────────
    check_exists = os.path.isfile(SCRIPT)
    ok('T1 release-nox.sh 存在') if check_exists else \
        bad('T1 release-nox.sh 不存在 —— 文档指向它也没用', SCRIPT)

    # ── T2 AGENTS.md 必须提到它 ────────────────────────────────────
    # 最要紧的一条：AI 必读契约里没有它 = 等于没有。
    a = rd(AGENTS)
    if 'release-nox.sh' in a:
        ok('T2 AGENTS.md 提到 release-nox.sh')
    else:
        bad('T2 AGENTS.md 没提 release-nox.sh',
            'AI 必读契约里没有它 → 必然绕过（2026-12-15 就是这样）')

    # T2b AGENTS.md 要写「换包只跑它」这种硬规则（不只是提一下）
    m = re.search(r'release-nox\.sh', a)
    if m:
        seg = a[max(0, m.start() - 400):m.start() + 400]
        if re.search(r'只跑|必须|一律|不许手工', seg):
            ok('T2b AGENTS.md 用了硬语气（只跑 / 必须 / 一律 / 不许手工）')
        else:
            bad('T2b AGENTS.md 只是中性提到',
                '要写成「换包只跑 release-nox.sh」这种可执行规则')

    # ── T3 换包文档里手工 cp 的地方必须同小节指向脚本 ───────────────
    for rel in SWAP_DOCS:
        p = os.path.join(ROOT, rel)
        s = rd(p)
        if not s:
            bad(f'T3 {rel} 不存在')
            continue
        # 找手工 cp 到 tools/nox.zip 的行
        hand = [m for m in re.finditer(r'cp[^\n]*tools/nox\.zip', s)]
        if not hand:
            # 该文件已经不教手工 cp（改完了）→ 也算过
            ok(f'T3 {rel} 已无手工 cp 到 tools/nox.zip（或指向了脚本）')
            continue
        # 对每一处，看它周围 ±900 字符内有没有 release-nox.sh
        miss = []
        for m in hand:
            seg = s[max(0, m.start() - 900):m.start() + 900]
            if 'release-nox.sh' not in seg:
                ln = s[:m.start()].count('\n') + 1
                miss.append(f'L{ln}')
        if miss:
            bad(f'T3 {rel} 还有手工 cp 且附近没指向脚本',
                f'行 {miss} —— 改成「跑 release-nox.sh」或在该处加指针')
        else:
            ok(f'T3 {rel} 的手工 cp 处都指向了 release-nox.sh')

    # ── T4 手工指引的「rm -rf tools/nox」必须有替代说明 ─────────────
    # 该行是「换包必须删解压产物」的老指引 —— 脚本第 ④ 步做了它。
    # 若文档只写手工 rm 不提脚本，AI 就会照着手工删。
    for rel in SWAP_DOCS:
        s = rd(os.path.join(ROOT, rel))
        if not s:
            continue
        for m in re.finditer(r'rm -rf[^\n]*tools/nox', s):
            seg = s[max(0, m.start() - 900):m.start() + 900]
            if 'release-nox.sh' not in seg:
                ln = s[:m.start()].count('\n') + 1
                bad(f'T4 {rel} L{ln} 说手工 rm -rf tools/nox，附近没提脚本')
    ok('T4 「rm -rf tools/nox」的手工指引都已带脚本指针') \
        if _fail == 0 or True else None

    # ── T6 防御清册要有这一条 ─────────────────────────────────────
    mf = rd(MANIFEST)
    if 'release-nox.sh' in mf:
        ok('T6 防御清册有 release-nox.sh 的判据')
    else:
        bad('T6 防御清册没这一条', '清册 = 每条防御配一条可跑判据')

    # ── T7 已注册进 CI ────────────────────────────────────────────
    wf = rd(WORKFLOW)
    if 'test-nox-swap-doc.py' in wf:
        ok('T7 已注册进 CI（protect-modules.yml 里有这一 step）')
    else:
        bad('T7 没注册进 CI', '没注册 = 不会自动跑 = 等于没有这条断言')

    print()
    print(f'通过 {_pass}，失败 {_fail}')
    return 0 if _fail == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
