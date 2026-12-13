#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""find-duplicates.py — 跨文件重复代码块扫描（行级相似度）

═══════════════════════════════════════════════════════════════════════
为什么需要（2026-12-13）
═══════════════════════════════════════════════════════════════════════
查「同名函数」只能找到 36 处，**漏掉大量名字不同但代码相同**的块。
本轮靠这个方法找出了真正的重复源：

    SMALI_DIR_RE       6 份副本（注释里自己写着「改动须 grep 三处」）
    find_smali_file    4 份
    AXML 解析          3 份（行级 33 块重复）
    ZIP 底层序列化      2 份（10 块）
    APK 签名块解析      3 份

**这是审查「有没有重复」的第一工具** —— 比肉眼读代码快一个数量级。

═══════════════════════════════════════════════════════════════════════
怎么算重复
═══════════════════════════════════════════════════════════════════════
把每个文件的有效代码行（排除 import / 注释 / 固定样板）切成 **6 行窗口**，
算 MD5，跨文件比对哈希。同一个哈希出现在 ≥2 个文件 → 重复块。

6 行是经验值：太短（3 行）噪声大（`if x: return` 到处都是）；
太长（10 行）会漏掉「整体相同但夹了一行差异」的组合。

═══════════════════════════════════════════════════════════════════════
⚠️ 噪声过滤是必需的（第一版没做，结果一半以上是假阳性）
═══════════════════════════════════════════════════════════════════════
这些**不算重复**（每文件都有、形态固定）：
    import xxx / from xxx import
    sys.path.insert(...) / _HERE / _ROOT / os.path.dirname
    if __name__ == '__main__'
    （以及空行、纯注释行）

不做过滤的话，`import os` + `_HERE` + `_ROOT` 这种 6 行样板会让
几乎每一对文件都"重复"，把真问题淹没。

═══════════════════════════════════════════════════════════════════════
用法
═══════════════════════════════════════════════════════════════════════
    python3 scripts/dev/find-duplicates.py                      # 汇总
    python3 scripts/dev/find-duplicates.py --pair A.py B.py     # 看具体块
    python3 scripts/dev/find-duplicates.py --min-blocks 3       # 只看 ≥3 块的

退出码恒 0（这是审查工具，不是断言 —— 是否"该合并"由人按
AGENTS.md §2.9 的判据判断，不能自动化）。
"""
import argparse
import collections
import glob
import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))

WINDOW = 6

# 噪声过滤：这些形态每文件都有，不构成"重复"
NOISE_PREFIX = (
    'import ', 'from ', 'sys.path', '_HERE', '_ROOT', 'if __name__',
    'os.path.dirname', 'os.path.abspath', '#', '"""', "'''",
)

# 一行窗口的最小总长度：短于这个值的块不可能是"实质代码"
MIN_WINDOW_CHARS = 120


def is_meaningful(line):
    """该行是否算「实质代码」（用于构成重复块）。"""
    s = line.strip()
    if not s:
        return False
    return not any(s.startswith(p) or p in s[:20] for p in NOISE_PREFIX)


def collect_files(root, exts=('.py',), skip_tests=True):
    out = []
    for ext in exts:
        for f in glob.glob(os.path.join(root, 'scripts', '**', '*' + ext),
                           recursive=True):
            if skip_tests and os.sep + 'tests' + os.sep in f:
                continue
            out.append(f)
    return sorted(out)


def block_hashes(path, window=WINDOW):
    """返回 {md5: (起始行号, 窗口内各行)}。"""
    with open(path, encoding='utf-8') as fp:
        lines = [l.rstrip() for l in fp]

    code = [(i, l) for i, l in enumerate(lines) if is_meaningful(l)]
    out = {}
    for j in range(len(code) - window + 1):
        win = tuple(l.strip() for _, l in code[j:j + window])
        if sum(len(x) for x in win) < MIN_WINDOW_CHARS:
            continue
        h = hashlib.md5('\n'.join(win).encode()).hexdigest()[:12]
        out.setdefault(h, (code[j][0] + 1, win))
    return out


def scan(root, window=WINDOW, skip_tests=True, exts=('.py',)):
    """返回 (pairs, all_blocks)。

    pairs: Counter{(相对路径A, 相对路径B): 重复块数}
    all_blocks: {md5: [(相对路径, 行号, 窗口)]}
    """
    files = collect_files(root, exts=exts, skip_tests=skip_tests)
    all_blocks = collections.defaultdict(list)
    for f in files:
        for h, (ln, win) in block_hashes(f, window).items():
            all_blocks[h].append((os.path.relpath(f, root), ln, win))

    pairs = collections.Counter()
    for h, hits in all_blocks.items():
        paths = {p for p, _, _ in hits}
        if len(paths) < 2:
            continue
        for a in paths:
            for b in paths:
                if a < b:
                    pairs[(a, b)] += 1
    return pairs, all_blocks


def main(argv):
    ap = argparse.ArgumentParser(description='跨文件重复代码块扫描')
    ap.add_argument('--root', default=ROOT, help='仓库根（默认本仓库）')
    ap.add_argument('--pair', nargs=2, metavar=('A', 'B'),
                    help='只看这两个文件之间的重复块，并打印内容')
    ap.add_argument('--min-blocks', type=int, default=1,
                    help='只列出重复块数 ≥ N 的文件对')
    ap.add_argument('--window', type=int, default=WINDOW,
                    help=f'窗口行数（默认 {WINDOW}）')
    a = ap.parse_args(argv)

    pairs, all_blocks = scan(a.root, window=a.window)

    if a.pair:
        ra = os.path.relpath(os.path.abspath(a.pair[0]), a.root)
        rb = os.path.relpath(os.path.abspath(a.pair[1]), a.root)
        shown = 0
        for h, hits in all_blocks.items():
            pa = [x for x in hits if x[0] == ra]
            pb = [x for x in hits if x[0] == rb]
            if pa and pb:
                shown += 1
                print(f'\n═══ 块 {shown}: {ra}:{pa[0][1]} ⟷ {rb}:{pb[0][1]} ═══')
                for line in pa[0][2]:
                    print('   ', line[:92])
        print(f'\n共 {shown} 块')
        return 0

    print('═══ 跨文件重复代码块（已排除 import/注释/样板）═══')
    rows = [(k, v) for k, v in pairs.items() if v >= a.min_blocks]
    if not rows:
        print('  ✅ 没有达到阈值的重复')
        return 0
    for (x, y), n in sorted(rows, key=lambda t: -t[1]):
        print(f'  {n:3d} 块  {x}  ⟷  {y}')

    print()
    print(f'  合计 {len(rows)} 对文件有重复')
    print('  ⚠️ 「有重复」不等于「该合并」—— 按 AGENTS.md §2.9 的判据判断：')
    print('     核心算法换个调用方是否一样？一样才合并；')
    print('     差异能否参数化？风险等级是否相同？')
    print(f'  看具体内容：python3 {sys.argv[0]} --pair <A> <B>')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
