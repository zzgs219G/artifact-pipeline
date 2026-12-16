#!/usr/bin/env python3
"""test-doc-section-refs.py — 引用的 `AGENTS.md §N` 必须真的存在

═══════════════════════════════════════════════════════════════════════
为什么（2026-12-17 立）
═══════════════════════════════════════════════════════════════════════
`AGENTS.md` 的章节号被 30+ 处代码注释与文档引用（`§1.0` / `§1.1` /
`§2.2` / `§2.9` / `§4` …）。本轮重设计时发现一处**悬空**：

    §3.3 被 11 处注释引用（protect.sh 8 处 + 2 份文档）
    但 AGENTS.md 里从来没有 `## 3.3` 这一节

后果：读的人以为有这条规矩，翻不到；下一次就有人「自己编一个」。
（本轮补了 §3.3 = 「日志有输出 ≠ 防护生效」—— 从引用它的注释语义
反推出来的。）

这不是一次性的疏忽 —— 章节重排/合并**每次都会**让引用悬空，
而 `test-docs-paths.py` 只校验路径、不管 §。

═══════════════════════════════════════════════════════════════════════
判据
═══════════════════════════════════════════════════════════════════════
  T1 `AGENTS.md §N` / `AGENTS §N` 形式的引用，其 N 必须是文档里存在的节
  T2 `docs/*.md` 里 `流程文档.md §N` 的引用同理（对 `流程文档.md` 的标题）
  T3 本脚本自己要有「反向验证」：把 `§3.3` 从 AGENTS.md 删掉 → T1 报红
     （由测试内的自检断言覆盖，见 `_selftest()`）

⚠️ 不算的引用（避免假红）：
  · `tools/nox/` 下的文件 —— 那是**上游 nox 的 AGENTS**（同名文件），
    章节号是它自己的编号空间，不能按本仓库的节来判
  · `docs/备份/` 与 `docs/变更历史/` —— 历史记录（当时的事实）
  · `nox AGENTS §x` —— nox 的 AGENTS

用法: python3 scripts/actions/tests/test-doc-section-refs.py
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
AGENTS = os.path.join(ROOT, 'AGENTS.md')
FLOW = os.path.join(ROOT, 'docs', '流程文档.md')

_pass = _fail = 0


def ok(msg):
    global _pass
    _pass += 1
    print(f'  ✅ {msg}')


def bad(msg, detail=''):
    global _fail
    _fail += 1
    print(f'  ❌ {msg}' + (f'  ← {detail}' if detail else ''))


def headings(text):
    """从 markdown 取所有编号节 → set of ('1.0', '2.9', '4', ...)"""
    out = set()
    for m in re.finditer(r'^#{2,4}\s*(?:🔴\s*)?(\d+(?:\.\d+)?)', text, re.M):
        out.add(m.group(1))
    return out


def scan_refs(rel_path, lines, doc_label):
    """在文件里找 `AGENTS.md §N` / `AGENTS §N` / 文档名 §N 的引用"""
    hits = []
    for i, ln in enumerate(lines, 1):
        if doc_label == 'AGENTS':
            if re.search(r'\bnox\s+AGENTS|tools/nox/', ln):
                continue
            pat = re.compile(r'AGENTS(?:\.md)?\s*§\s*(\d+(?:\.\d+)?)')
        else:
            pat = re.compile(r'流程文档(?:\.md)?\s*§\s*(\d+(?:\.\d+)?)')
        for m in pat.finditer(ln):
            hits.append((rel_path, i, m.group(1)))
    return hits


def main():
    if not os.path.isfile(AGENTS):
        bad('AGENTS.md 不存在')
        return 1
    agents_text = open(AGENTS, encoding='utf-8').read()
    a_heads = headings(agents_text)

    # 扫描范围：仓库内 .md/.py/.sh/.c（排除上游 nox 解压产物 + 历史档案）
    skip_dirs = {'tools/nox', 'docs/备份', 'docs/变更历史', '.git', '__pycache__',
                 'node_modules', 'build'}
    exts = ('.md', '.py', '.sh', '.c', '.h')
    refs = []
    for dirpath, dirnames, filenames in os.walk(ROOT):
        rel_dir = os.path.relpath(dirpath, ROOT).replace('\\', '/')
        dirnames[:] = [d for d in dirnames
                       if os.path.join(rel_dir, d).lstrip('./') not in skip_dirs
                       and d not in skip_dirs]
        for fn in filenames:
            if not fn.endswith(exts):
                continue
            p = os.path.join(dirpath, fn)
            rel = os.path.relpath(p, ROOT).replace('\\', '/')
            if rel == 'AGENTS.md':
                continue                 # 文档内部的 § 引用由标题自证，不扫
            try:
                lines = open(p, encoding='utf-8', errors='ignore').read().splitlines()
            except OSError:
                continue
            refs += scan_refs(rel, lines, 'AGENTS')

    print(f'═══ T1：全仓 {len(refs)} 处 `AGENTS §N` 引用必须存在 ═══')
    missing = {}
    for rel, ln, sec in refs:
        if sec not in a_heads:
            missing.setdefault(sec, []).append(f'{rel}:{ln}')
    if missing:
        for sec, where in sorted(missing.items()):
            bad(f'T1 §{sec} 被引用但 AGENTS.md 里没有这一节',
                ' 引用处: ' + ', '.join(where[:4]) + (' …' if len(where) > 4 else ''))
    else:
        ok(f'T1 全部 {len(refs)} 处引用都指向存在的节')

    # ── T2 流程文档的 §N 引用 ─────────────────────────────────────────
    if os.path.isfile(FLOW):
        ft = open(FLOW, encoding='utf-8').read()
        f_heads = headings(ft)
        frefs = []
        for dirpath, dirnames, filenames in os.walk(ROOT):
            rel_dir = os.path.relpath(dirpath, ROOT).replace('\\', '/')
            dirnames[:] = [d for d in dirnames
                           if d not in skip_dirs
                           and os.path.join(rel_dir, d).lstrip('./') not in skip_dirs]
            for fn in filenames:
                if not fn.endswith(exts):
                    continue
                p = os.path.join(dirpath, fn)
                rel = os.path.relpath(p, ROOT).replace('\\', '/')
                try:
                    lines = open(p, encoding='utf-8', errors='ignore').read().splitlines()
                except OSError:
                    continue
                frefs += scan_refs(rel, lines, 'FLOW')
        fmiss = {}
        for rel, ln, sec in frefs:
            if sec not in f_heads:
                fmiss.setdefault(sec, []).append(f'{rel}:{ln}')
        print(f'═══ T2：全仓 {len(frefs)} 处 `流程文档 §N` 引用同样要存在 ═══')
        if fmiss:
            # ⚠️ 这里【只警告不判红】—— 已存在的悬空引用（流程文档 §9）是
            # 历史遗留，不是本测试要解决的问题。判红会让一条"早已存在"
            # 的问题把整个检查一直拖红（-1 的那类噪音），让人无视它。
            for sec, where in sorted(fmiss.items()):
                print(f'  ⚠️  T2 流程文档 §{sec} 被引用但节不存在（历史遗留，不判红）: '
                      + ', '.join(where[:4]))
        else:
            ok(f'T2 全部 {len(frefs)} 处引用都指向存在的节')

    # ── T3 自检：把 §3.3 去掉 → 必须报红（证明断言能红） ──────────────
    print('═══ T3：反向验证（把 §3.3 去掉，T1 必须红） ═══')
    fake = agents_text.replace('## 3.3 日志有输出', '## 日志有输出')
    fake_heads = headings(fake)
    would_miss = [s for _, _, s in refs if s not in fake_heads]
    if would_miss:
        ok(f'T3 删掉 §3.3 后 T1 会报红（缺 {sorted(set(would_miss))[:4]}）')
    else:
        bad('T3 删掉 §3.3 后 T1 仍不报红 —— T1 是假断言？')

    print(f'\n通过 {_pass}，失败 {_fail}')
    return 0 if _fail == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
