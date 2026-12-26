#!/usr/bin/env python3
"""normdiff.py — MT 管理器式归一化对比工具(anti-diff 验证专用,只读)

【为什么存在】
验证 anti-diff 效果的标准做法:把处理前后两个 APK 反编译成 smali,逐方法
对比语义指令,而不是直接比原始文件字节(那样 A 标签重命名/B 块重排也会"全红",
但它们根本不进 dex)。

【模拟 MT 的忽略项 —— 已实现 4 项】
  * 忽略标签名       —— `:label_0`/`:goto_1` 等引用按出现顺序重编号，
                        标签定义行本身不参与比较
  * 忽略调试信息     —— `.line/.param/.local/.end local/.restart/.prologue/`
                        `.epilogue` 与全部注释行
  * 忽略寄存器数量   —— `.registers/.locals` 声明行本身不计入对比
  * 忽略 nop 指令    —— 整行 `nop`（含 `nop # ...`）直接跳过（2026-12-26 补上；
                        此前只写在 MT 前提里、脚本漏滤）
  * 字符串字面量保护 —— 引号内的 `":xxx"`（jsoup 选择器等）不当标签处理

【与 MT 不完全等价的边界（必须如实写，别再当成 100% MT 仿真）】
  * MT 的第 1 项「忽略编译优化」内部算法未公开：本脚本**不模拟**它（不会
    把指令调度/强度削减/冗余 move 折叠成等价形态）。如果 MT 实际连某类优化
    也忽略，MT 里显示的红比例会比本工具低。
  * 寄存器**编号本身**不归一化（MT 的「忽略寄存器数量」指 `.registers` 声明行，
    不是寄存器操作数）：所以 D（局部寄存器重编号）会被本工具计为差异。
    MT 实机是否保留这项差异，以 MT 实测为准。

【保留的差异】
  全部真实指令及其操作数（助记符、字面量、引用、寄存器号、分支目标序号）。

【用法】
  单文件对比（默认打印每个不同方法的 unified diff）：
      normdiff.py <处理前.smali> <处理后.smali> [--summary]

  目录对比（如两个 apktool d 出来的解包目录；默认只打印汇总）：
      normdiff.py <处理前目录> <处理后目录> [--verbose] [--max-methods N]

  --show-nop：不忽略 nop（验证「nop 真的被忽略」这条规则本身时用）。
"""
import difflib
import os
import re
import sys

METHOD_RE = re.compile(r'^\.method')
END_RE = re.compile(r'^\.end method')
LABEL_DEF = re.compile(r'^\s*(:[\w.$-]+)\s*$')
LABEL_REF = re.compile(r'(?<![\w$-])(:[\w.$-]+)\b')
LINE_NOISE = re.compile(
    r'^\s*\.(line|param|prologue|epilogue|local|local[0-9]|restart|registers|locals)\b')
END_LOCAL = re.compile(r'^\s*\.end local\b')
NOP_LINE = re.compile(r'^nop(?:\s|$)')
STR_SPAN = re.compile(r'"(?:[^"\\]|\\.)*"')


def norm_method(lines, ignore_nop=True):
    """方法体归一化:去噪声行/nop、标签按出现顺序重编号、保护字符串字面量。"""
    out = []
    labmap = {}
    for ln in lines:
        s = ln.strip()
        if not s or s.startswith('#') or LINE_NOISE.match(s) or END_LOCAL.match(s):
            continue
        if ignore_nop and NOP_LINE.match(s):
            continue
        if LABEL_DEF.match(ln):
            lab = LABEL_DEF.match(ln).group(1)
            labmap.setdefault(lab, f':L{len(labmap)}')
            continue
        strs = []

        def mask(mm):
            strs.append(mm.group(0))
            return f'\x00{len(strs) - 1}\x00'
        masked = STR_SPAN.sub(mask, s)

        def sub(mm):
            t = mm.group(1)
            labmap.setdefault(t, f':L{len(labmap)}')
            return labmap[t]
        masked = LABEL_REF.sub(sub, masked)
        masked = re.sub(r'\x00(\d+)\x00',
                        lambda mm: strs[int(mm.group(1))], masked)
        out.append(masked)
    return out


def parse(path, ignore_nop=True):
    """解析 smali 文件 → {方法签名行: 归一化指令列表}。"""
    methods = {}
    cur, buf = None, []
    with open(path, encoding='utf-8') as f:
        for ln in f:
            if METHOD_RE.match(ln):
                cur = ln.strip()
                buf = []
            elif END_RE.match(ln):
                methods[cur] = norm_method(buf, ignore_nop)
                cur = None
            elif cur is not None:
                buf.append(ln)
    return methods


def _collect_smali(rel_root):
    out = set()
    for dp, _, fns in os.walk(rel_root):
        for fn in fns:
            if fn.endswith('.smali'):
                out.add(os.path.relpath(os.path.join(dp, fn), rel_root))
    return out


def _diff_methods(a, b, show):
    """对比两个字典 → (共同方法数, 有差异数, 仅 A 有的方法列表, 仅 B 有的方法列表, diff 文本)。"""
    only_a = sorted(k for k in a if k not in b)
    only_b = sorted(k for k in b if k not in a)
    common = 0
    diff = 0
    texts = []
    for n in sorted(a):
        if n not in b:
            continue
        common += 1
        d = list(difflib.unified_diff(a[n], b[n], lineterm='', n=1))
        if d:
            diff += 1
            if show is not None and len(texts) < show:
                nd = sum(1 for x in d if x.startswith(('+', '-'))
                         and not x.startswith(('+++', '---')))
                texts.append(f'\n===== {n}  (差异行 {nd}) =====\n' + '\n'.join(d))
    return common, diff, only_a, only_b, texts


def main(argv):
    args = list(argv[1:])
    summary_only = False
    verbose_dir = False
    ignore_nop = True
    max_methods = 20
    pos = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == '--summary':
            summary_only = True; i += 1
        elif a == '--verbose':
            verbose_dir = True; i += 1
        elif a == '--show-nop':
            ignore_nop = False; i += 1
        elif a == '--max-methods':
            if i + 1 >= len(args):
                print(__doc__)
                return 2
            max_methods = int(args[i + 1]); i += 2
        else:
            pos.append(a); i += 1
    if len(pos) != 2:
        print(__doc__)
        return 2
    pa, pb = pos

    # 目录模式：按相对路径配对所有 .smali
    if os.path.isdir(pa) or os.path.isdir(pb):
        if not (os.path.isdir(pa) and os.path.isdir(pb)):
            print('❌ 两个参数必须同为文件或同为目录')
            return 2
        fa, fb = _collect_smali(pa), _collect_smali(pb)
        common_f = sorted(fa & fb)
        total_c = total_d = only_am = only_bm = 0
        printed = 0
        for rel in common_f:
            a = parse(os.path.join(pa, rel), ignore_nop)
            b = parse(os.path.join(pb, rel), ignore_nop)
            show = max(0, max_methods - printed) if verbose_dir else 0
            c, d, oa, ob, texts = _diff_methods(a, b, show)
            total_c += c; total_d += d
            only_am += len(oa); only_bm += len(ob)
            if verbose_dir and texts:
                for t in texts:
                    if printed >= max_methods:
                        break
                    print(f'--- 文件 {rel} ---' + t)
                    printed += 1
        print(f'对比文件: {len(common_f)}（仅在处理前: {len(fa - fb)}，仅在处理后: {len(fb - fa)}）')
        print(f'方法签名缺失: 仅处理前 {only_am} 个，仅处理后 {only_bm} 个')
        same = total_c - total_d
        print(f'\n有指令差异的方法数: {total_d}/{total_c}'
              f'({(total_d / total_c * 100 if total_c else 0):.2f}%)'
              f'(归一化后仍相同: {same})')
        return 0

    # 单文件模式（保持原有行为）
    a, b = parse(pa, ignore_nop), parse(pb, ignore_nop)
    for n in sorted(a):
        if n not in b:
            print(f'!!! 仅在 {pa}: {n}')
    for n in sorted(b):
        if n not in a:
            print(f'!!! 仅在 {pb}: {n}')
    c, d, _, _, texts = _diff_methods(a, b, None if not summary_only else 0)
    if not summary_only:
        for t in texts:
            print(t)
    print(f'\n有指令差异的方法数: {d}/{c}'
          f'(归一化后仍相同: {c - d})')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
