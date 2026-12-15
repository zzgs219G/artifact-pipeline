#!/usr/bin/env python3
"""test-doc-assert-counts.py — 文档里抄的「**N 断言**」必须与实测一致

═══════════════════════════════════════════════════════════════════════
为什么需要（2026-12-15 立）
═══════════════════════════════════════════════════════════════════════
`docs/AI接手文档.md` §「千万别做」里明写：

    抄具体 tag 名/版本号/断言数进文档 | 这些一直在涨，没有任何机制保证
    文档跟着变。一律给取数命令

**但 AGENTS.md 里已经抄了 10 处** `（**N 断言**）`。
而且确实漂了 —— 2026-12-15 审查时抓到两处：

    test_inject_needed.py   文档 26  实际 64
    test_inject_loadlib.py  文档 73  实际 74

加上更早修的 3 处（`test_zip_format` 34→48 / `test_lib_smali` 32→33 /
`test_manifest` 30→26），**一共漂过 5 次**。

所以：与其删掉那 10 个数字（读者会失去"这个测试有多大"的感知），
不如**加一条机器核对** —— 让「漂移」这件事自己变红。

═══════════════════════════════════════════════════════════════════════
怎么查
═══════════════════════════════════════════════════════════════════════
从 AGENTS.md 抓 `\\`<测试路径>\\`（**N 断言**` 的每一对，
跑那个测试、从输出里取「通过 N」/「N 通过」，与文档写的 N 比。

⚠️ **带条件说明的跳过**（如 `**26 断言**；装 androguard 时 30 条`）——
   那种数会随环境变，断言它必然误报。判据：**断言数后面紧跟「；」或
   「，」且含「时」「条」字样 → 跳过**（提示但不判红）。

⚠️ 跑测试有副作用吗：这些是纯 stdlib 单测（跑 <0.5s/个），无网络无写盘。
   timeout 设 120s（实测单个 <1s）。

用法: python3 scripts/actions/tests/test-doc-assert-counts.py
"""
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
AGENTS = os.path.join(ROOT, 'AGENTS.md')

# `scripts/.../tests/xxx.py`（**N 断言**
PAT = re.compile(r'`(scripts/[a-z0-9_/.\-]+tests/[a-z0-9_.\-]+\.py)`（\*\*(\d+) 断言\*\*')
# 「条件性数字」的记号（出现在 N 断言 之后的一小段里）
# 「条件性数字」：文档可以写「主值 + 条件值」（如「15 断言；CI 上 7 条」）。
# 断言判据：实际值 == 主值 **或** == 任一条件值，都算过。
# ⚠️ 第一版是「见到条件就跳过不查」—— 那等于给这些数开了后门
#    （改了测试数也不会红）。改成双值比对：两条路都堵上。
COND_NUM = re.compile(r'(?:时|CI\s*上|环境)\s*(\d+)\s*条')
COND_ANY = re.compile(r'^[^）]{0,90}?(时\s*\d+\s*条|CI\s*上\s*\d+\s*条|缺它|取决于|因环境)')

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


def run_count(path):
    """跑测试，从输出里取「通过 N」/「N 通过」。取不到返回 None。"""
    try:
        r = subprocess.run(['python3', path], capture_output=True, text=True,
                           timeout=120, cwd=ROOT)
    except Exception:
        return None
    out = (r.stdout or '') + (r.stderr or '')
    for pat in (r'通过 (\d+)', r'(\d+) 通过'):
        m = re.findall(pat, out)
        if m:
            return int(m[-1])
    return None


def main():
    if not os.path.isfile(AGENTS):
        bad('AGENTS.md 不存在', AGENTS)
        print(f'\n通过 {_pass}，失败 {_fail}')
        return 1
    s = open(AGENTS, encoding='utf-8').read()

    hits = list(PAT.finditer(s))
    print(f'═══ 文档里抄了 {len(hits)} 处「**N 断言**」═══')

    skipped = 0
    for m in hits:
        path, doc = m.group(1), int(m.group(2))
        tail = s[m.end():m.end() + 90]
        # 条件性数字：抽出条件值（如「CI 上 7 条」→ 7），实际值等于主值
        # 或任一条件值都算过。见 COND_NUM 注释。
        alt = [int(x) for x in COND_NUM.findall(tail)] if COND_ANY.search(tail) else []
        if alt:
            skipped += 1
        if not os.path.isfile(os.path.join(ROOT, path)):
            bad(f'{path} 不存在（文档里抄了它）')
            continue
        act = run_count(path)
        if act is None:
            bad(f'{os.path.basename(path)} 取不到断言数（输出格式变了？）')
            continue
        if act == doc or act in alt:
            tag = f'（条件值 {alt} 之一）' if act != doc else ''
            ok(f'{os.path.basename(path):<30} 文档 {doc:<4} 实际 {act}{tag}')
        else:
            bad(f'{os.path.basename(path):<30} 文档 {doc:<4} 实际 {act}',
                f'文档的候选值 {doc}/{alt} 都对不上')
        continue
        # 以下不可达（保留原 skip 逻辑的注释作参考）
        if not os.path.isfile(os.path.join(ROOT, path)):
            bad(f'{path} 不存在（文档里抄了它）')
            continue
        act = run_count(path)
        if act is None:
            bad(f'{os.path.basename(path)} 取不到断言数（输出格式变了？）')
            continue
        if act == doc:
            ok(f'{os.path.basename(path):<30} 文档 {doc:<4} 实际 {act}')
        else:
            bad(f'{os.path.basename(path):<30} 文档 {doc:<4} 实际 {act}',
                '改文档里的数，或说明为什么它不该被断言')

    print()
    print(f'  合计 {len(hits)} 处，条件性跳过 {skipped} 处')
    print(f'通过 {_pass}，失败 {_fail}')
    return 0 if _fail == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
