#!/usr/bin/env python3
"""test-defense-manifest.py — 防御清册的「判据必须可跑」自检

═══════════════════════════════════════════════════════════════════════
为什么需要（2026-12-15 立）
═══════════════════════════════════════════════════════════════════════
`docs/防御清册.md` 的每一行都是「一个防御 + 一条能跑的判据」。
但**文档会过期** —— 本仓库已经栽过四次，全是同一型：

    · 文档说「sig_raw_die 早已进密文段」 → nm 显示它在 .text 明文
    · 文档说「不经 libc」 → 它调 getpid() → getpid@plt
    · 文档说「__builtin_trap → SIGILL」 → 实测是 SIGTRAP(133)
    · 文档说「dpt_peer_verify_nc 空实现」 → protect.sh:3249 早就传了

所以这份 `docs/防御清册.md` 自己也需要一条断言：
**它写的每条判据，得真的存在、真的在 CI 里跑。**

═══════════════════════════════════════════════════════════════════════
查什么（4 条）
═══════════════════════════════════════════════════════════════════════
  T1  清册里每个 `bash|python3 scripts/...` 路径**文件真实存在**
  T2  每个这样的判据**在 CI（protect-modules.yml）里被 run**
      —— 写了测试但没进 CI = 没有这条防线（没注册的连 skipped 都不显示）
  T3  清册的表格行 ≥ 30（防空表 —— 「都是绿的」不能靠删表得到）
  T4  「说了但没做到」那张表还在（不许删，它是如实记录）

⚠️ 不断言「判据必须全绿」—— 那是各测试自己的事（且 CI 已经在跑）。
   这里管的是**清册没写错、没写空、没漏注册**。
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
MANIFEST = os.path.join(ROOT, 'docs', '防御清册.md')
WORKFLOW = os.path.join(ROOT, '.github', 'workflows', 'protect-modules.yml')

_pass = 0
_fail = 0


def ok(msg):
    global _pass
    _pass += 1
    print(f'  ✅ {msg}')


def bad(msg, detail=''):
    global _fail
    _fail += 1
    print(f'  ❌ {msg}' + (f'  ← {detail}' if detail else ''))


def check(name, cond, detail=''):
    if cond:
        ok(name)
    else:
        bad(name, detail)


def main():
    if not os.path.isfile(MANIFEST):
        bad('防御清册不存在', MANIFEST)
        print(f'\n通过 {_pass}，失败 {_fail}')
        return 1
    if not os.path.isfile(WORKFLOW):
        bad('workflow 不存在', WORKFLOW)
        print(f'\n通过 {_pass}，失败 {_fail}')
        return 1

    s = open(MANIFEST, encoding='utf-8').read()
    ci = open(WORKFLOW, encoding='utf-8').read()

    # ── T1：清册里引用的每个测试文件必须存在 ────────────────────────
    print('═══ T1：清册里的判据路径必须真实存在 ═══')
    cmds = sorted(set(re.findall(r'(?:bash|python3)\s+(scripts/[A-Za-z0-9_/.\-]+)',
                                  s)))
    check('清册里引用了判据命令', len(cmds) > 0, f'{len(cmds)} 条')
    missing = [c for c in cmds if not os.path.isfile(os.path.join(ROOT, c))]
    check(f'T1 全部 {len(cmds)} 个判据文件存在', not missing,
          f'不存在: {missing[:5]}')

    # ── T2：每个判据必须在 CI 里被 run ──────────────────────────────
    print()
    print('═══ T2：每个判据必须在 CI 里被 run（没注册=没有这条防线）═══')
    not_in_ci = [c for c in cmds if c not in ci]
    check(f'T2 全部 {len(cmds)} 个判据都在 CI 里', not not_in_ci,
          f'不在 CI: {not_in_ci[:5]}')
    if not_in_ci:
        print('      → 要么加进 protect-modules.yml，要么从清册里删掉这一条')

    # ── T3：清册不能是空表 ──────────────────────────────────────────
    print()
    print('═══ T3：清册的表格行数（防空表）═══')
    # 只数「带判据」的数据行：| N | ... | ... | ... |
    data_rows = re.findall(r'^\|\s*\d+\s*\|', s, re.M)
    check('T3 清册数据行 ≥ 30（防空表）', len(data_rows) >= 30,
          f'实有 {len(data_rows)} 行')
    check('T3 每条数据行含「✅」或「⚠️」状态标记',
          all(('✅' in ln or '⚠️' in ln)
              for ln in s.split('\n') if re.match(r'^\|\s*\d+\s*\|', ln)),
          '有行不带状态标记')

    # ── T4：「说了但没做到」那张表必须在 ─────────────────────────────
    print()
    print('═══ T4：「说了但没做到」如实记录，不许删 ═══')
    check('T4 有「已知说了但没做到」段',
          '说了但没做到' in s,
          '删了就是自欺 —— 如实记录必须留在清册里')
    check('T4 该段仍列出至少 3 条未完成项',
          len(re.findall(r'^\|\s*\*\*', s, re.M)) >= 3,
          '该段条目被删空')

    print()
    print(f'通过 {_pass}，失败 {_fail}')
    return 0 if _fail == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
