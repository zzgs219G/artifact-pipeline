#!/usr/bin/env python3
"""test-doc-assert-counts.py — 文档里抄的「**N 断言**」必须与实测一致

═══════════════════════════════════════════════════════════════════════
为什么需要（2026-12-15 立）
═══════════════════════════════════════════════════════════════════════
`docs/技术专题/AI接手文档.md` §「千万别做」里明写：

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

⚠️ 2026-12-16 扩展：除 AGENTS.md 的「**N 断言**」外，也查
   docs/流程文档.md 的套件表（`| <path> | ... **N 项** / **N 断言** ... |`）。
   起因：test_nclink_dynreg.py 被写成 42 项，实测只有 40 ——
   而它正是刚修完 SyntaxError 的那个测试。数字漂移的老问题。

用法: python3 scripts/actions/tests/test-doc-assert-counts.py
"""
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
AGENTS = os.path.join(ROOT, 'AGENTS.md')
DOC_FLOW = os.path.join(ROOT, 'docs', '流程文档.md')

# `scripts/.../tests/xxx.py`（**N 断言**
PAT = re.compile(r'`(scripts/[a-z0-9_/.\-]+tests/[a-z0-9_.\-]+\.py)`（\*\*(\d+) 断言\*\*')

# docs/流程文档.md 套件表的一行：| `<path>` | ... **N 项** / **N 断言** ... |
# ⚠️ 2026-12-16 第一版只认「**N 项**」这种数字紧跟星号的写法 ——
# 而表里多数是「**APK 定位拆分契约 36 项**」（数字前有文字）→ 漏了 10 处。
# 现在按行抓【行内全部】「N 项 / N 断言 / N 断言组」，逐个比对。
FLOW_LINE = re.compile(r'^\| `(scripts/[a-z0-9_/.\-]+)` \| ([^\n]*)', re.M)
FLOW_NUM = re.compile(r'\*\*[^*\n]{0,30}?(\d+)\s*(?:项|断言|断言组)\*\*'
                      r'|（(\d+)\s*项）')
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
    """跑测试，从输出里取「通过 N」/「N 通过」/「N assertions」。

    返回 `(数量, 有没有 skip)`；取不到返回 None。

    ⚠️ 2026-12-19 加「有没有 skip」这一维：docs-only 的 CI run 里，
       `if: scope.code` 让 Rust 编译步骤整段跳过 → 测试走到「缺 .so 就
       skip 那几条」的分支 → 实测数**合理变少**（29→24 / 54→48）。
       此时文档写的「有 .so 时的数」与实测的「无 .so 时的数」都对不上
       → 会判红（`514aecc` 实测：`❌ test_axml_read.py 29 实际 24`）。
       判据：**实测 < 文档 且 输出里有「跳过」** → 给「条件值」过，
       而不是判红。判回红只需要看「没有 skip 却对不上」。

    ⚠️ 2026-12-16：`.sh` 的测试要用 bash 跑（原先一律 python3 →
    SyntaxError → 取不到 → 那些行被判红，只能靠人工「看输出末行」）。
    """
    full = os.path.join(ROOT, path)
    cmd = ['bash', full] if path.endswith('.sh') else ['python3', full]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True,
                           timeout=120, cwd=ROOT)
    except Exception:
        return None
    out = (r.stdout or '') + (r.stderr or '')
    # ⚠️ 判「有没有 skip」不能只看 '跳过' 两个字 —— 正常输出里就有
    #    「从 8 开始（跳过外层容器）」这种文本（2026-12-19 实测：导致
    #    hasskip 恒真 → 文档写 31、实测 29 也被放过）。判据取**标记行**：
    #    行首空白 + `⏭️ 跳过` 或 `⏭ 跳过`（测试的 skip 约定写法）。
    hasskip = bool(re.search(r'^\s*⏭️?\s*跳过', out, re.M))
    for pat in (r'通过 (\d+)', r'(\d+) 通过', r'(\d+) assertions'):
        m = re.findall(pat, out)
        if m:
            n = int(m[-1])
            # ⚠️ 2026-12-19 修：**整场测试因为缺依赖全被 skip** 时，
            # 输出是「结果: 0 通过, 0 失败, 2 跳过」→ m[-1] 取到 0，
            # 于是与文档写 27 对不上 → 判红。本机没 NDK 时
            # test-guard-strict-compile.sh 正是这样（27 项全跳），
            # 于是这条断言**长期假红**（"本地红、CI 绿" → 久了没人看红）。
            # 判据：数为 0 **且** 输出里有「跳过」→ 当成「测不出来」（返回
            # None → 上层打印 ⏭ 跳过并念原因），不是判红。
            if n == 0 and '跳过' in out:
                return None
            return n, hasskip
    return None


def check_one(path, doc, alt, where):
    """对一处「文档写了 N」做实测比对。"""
    if not os.path.isfile(os.path.join(ROOT, path)):
        bad(f'{path} 不存在（{where} 抄了它）')
        return
    got = run_count(path)
    if got is None:
        # ⚠️ 取不到不等于写错了。两类原因：
        #   ① 测试输出格式变了（真的该改）；
        #   ② 本机缺依赖（如 `../nox` 源码），测试跑不起来 → 取不到。
        # ②只能「明说跳过」，不能判红（会变成"本地红 CI 绿"的噪音，
        # 久了大家就不看红了）。但要喊出来 —— "跳过"必须看得见。
        print(f'  ⏭  跳过 {os.path.basename(path)}：本机跑不出断言数'
              f'（缺依赖/输出格式变了）')
        return
    act, hasskip = got
    if act == doc or act in alt:
        tag = f'（条件值 {alt} 之一）' if act != doc else ''
        ok(f'{os.path.basename(path):<30} {where} {doc:<4} 实际 {act}{tag}')
    elif hasskip:
        # ⚠️ 2026-12-19：实测对不上 **且输出里有 skip** → 不能下结论：
        #    可能是文档真漂了，也可能只是缺 .so / 缺夹具导致的少跑。
        #    实测场景（`514aecc` docs-only push）：`if: scope.code` 让
        #    Rust 编译 step 整段跳过 → 测试走「缺 .so 就 skip 几条」
        #    → 29→24 / 54→48，而文档写的是「有 .so 时的数」→ 判红。
        #    ⚠️ 不能简单「有 skip 就放过」—— 实测文档写 31/有 skip/实际 24
        #       也放过了（假绿）。**必须既不判过也不判红 → skip + 念原因**
        #       （AGENTS §3：skip 的测试 = 没有这个测试，所以要把原因说出来）。
        #    ⚠️ skip 的判据不能用裸 `'跳过' in out` —— 正常输出里就有
        #       「从 8 开始（跳过外层容器）」→ 恒真（实测踩过）。
        print(f'  ⏭  跳过 {os.path.basename(path)}：{where} 写 {doc}，'
              f'实测 {act}，但输出里有 skip（缺 .so / 缺夹具）→ 判不了谁对；'
              f'本机装齐后需复核')
    else:
        bad(f'{os.path.basename(path):<30} {where} {doc:<4} 实际 {act}',
            f'文档的候选值 {doc}/{alt} 都对不上')


def main():
    if not os.path.isfile(AGENTS):
        bad('AGENTS.md 不存在', AGENTS)
        print(f'\n通过 {_pass}，失败 {_fail}')
        return 1
    s = open(AGENTS, encoding='utf-8').read()

    hits = list(PAT.finditer(s))
    print(f'═══ AGENTS.md 里抄了 {len(hits)} 处「**N 断言**」═══')

    skipped = 0
    for m in hits:
        path, doc = m.group(1), int(m.group(2))
        tail = s[m.end():m.end() + 90]
        # 条件性数字：抽出条件值（如「CI 上 7 条」→ 7），实际值等于主值
        # 或任一条件值都算过。见 COND_NUM 注释。
        alt = [int(x) for x in COND_NUM.findall(tail)] if COND_ANY.search(tail) else []
        if alt:
            skipped += 1
        check_one(path, doc, alt, f'AGENTS {doc}')

    nflow = 0
    # ── docs/流程文档.md 套件表（2026-12-16 扩）─────────────────────
    # 起因：`test_nclink_dynreg.py` 在表里写着 **42 项**，实测 40。
    # 那张表里的数字同样是「抄了就会漂」的东西。
    if os.path.isfile(DOC_FLOW):
        fs = open(DOC_FLOW, encoding='utf-8').read()
        for m in FLOW_LINE.finditer(fs):
            path, line = m.group(1), m.group(2)
            # 条件数字（2026-12-19 补）：流程文档里也有「环境不同数不同」的，
            # 如 test-sig-verify.sh：本地 4 项（有真 APK）、CI 上 0 条（无 APK
            # → 自跳过）。判据与 AGENTS 那段一致：主值 **或** 条件值都算过。
            # ⚠️ 之前只对 AGENTS 做条件枚举、流程文档传 [] → 这类行必红。
            for mm in FLOW_NUM.finditer(line):
                n = int(mm.group(1) or mm.group(2))
                tail = line[mm.end():mm.end() + 90]
                alt = ([int(x) for x in COND_NUM.findall(tail)]
                       if COND_ANY.search(tail) else [])
                if nflow == 0:
                    print('═══ docs/流程文档.md 套件表里抄的「N 项/断言」═══')
                nflow += 1
                check_one(path, n, alt, '流程文档')
        if nflow == 0:
            print('═══ docs/流程文档.md 套件表：0 处数字（可能改了写法）═══')

    print()
    print(f'  AGENTS.md {len(hits)} 处（条件性跳过 {skipped} 处）'
          f' + 流程文档 {nflow} 处 = {len(hits) + nflow} 处')
    print(f'通过 {_pass}，失败 {_fail}')
    return 0 if _fail == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
