#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_no_reimplement_smali_parse.py — 别自己再写一份 smali 文本解析（纯 stdlib）

## 为什么要有（2026-12-21 实测的审计）

`scripts/lib/README.md` 有一张「先找有没有现成的」表，但**没有任何机制**

能让后来者发现它的存在。实测（2026-12-21）：

  · `scripts/guard/javalink/inject-javacheck.py`
      `_param_words()`（:432）          ← 与 lib-smali-params.count_param_slots 算法逐行相同
      `_method_info()` 的 regs 正则（:471/:475） ← lib-smali.find_regs_line / REGS_RE
      `onCreate` 的 `.method` 头匹配（:505/:510/:674） ← lib-smali.parse_method_header
      **它 import 了 loader / apk / manifest，没 import smali**
  · `scripts/uncheck/inject.py`
      `_method_info()`（:195）+ `.registers/.locals` 手写正则（:285/:289/:308/:312）
      同样没 import smali / lib-smali-params
  · `lib-smali-params.count_param_slots` 抽出后**只有 anti-diff 一个调用方**

## 这个测试钉什么

查**指定文件里不许出现**「本该用 lib 却自己写」的指纹：
  · 手写 `.locals`/`.registers` 的 `re.match`/`re.search`
  · 手写 `.method` 头的 `re.match`/`re.search`
  · 自己定义参数槽计数的函数

⚠️ **允许例外**：注释里写明「刻意不走 lib」的（如
`encrypt-strings.py:2141` 那条正则），用 `# lib-ok`（或含「刻意不」）标注。
例外要**显式**出现，不能默默绕过。

⚠️ 本测试**不是**判「这份文件必须 import lib」——只判「不许再出现手写指纹」。
    接线（把调用改成用 lib）是后续单独的工作。

用法：python3 scripts/lib/tests/test_no_reimplement_smali_parse.py
退出码 0 = 全过
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))

_pass = _fail = 0


def check(desc, cond, detail=''):
    global _pass, _fail
    if cond:
        _pass += 1
        print(f'  ✅ {desc}')
    else:
        _fail += 1
        print(f'  ❌ {desc}' + (f'  ← {detail}' if detail else ''))


def read(rel):
    with open(os.path.join(ROOT, rel), encoding='utf-8') as fp:
        return fp.read()


# 手写指纹：本该用 lib-smali / lib-smali-params 却自己写的形态
# ⚠️ 2026-12-21 修：原来 pattern 里写的是 `\s`（正则的空白）——
#    但源码里是 **`\s` 这两个字符**（反斜杠 + s），所以一个都匹配不到
#    （实测：改完 pattern 后手写指纹从 6 → 12 处）。
#    正确写法：用 `re.escape` 或者把反斜杠写两次。
PATTERNS = {
    '.locals/.registers 正则': re.compile(
        r"re\.(?:match|search|compile|sub)\(\s*r?['\"][^'\"]*\\\.(?:locals|registers)"),
    '.method 头正则': re.compile(
        r"re\.(?:match|search|compile)\(\s*r?['\"][^'\"]*\\\.method"),
    '自己定义参数槽计数函数': re.compile(
        r'^def\s+_?(?:count_)?param_(?:words|slots|regs)\b', re.M),
    # ⚠️ 2026-12-21 新增：AXML 也有一份自研库（lib/manifest.py 的 axml_to_text）
    #    —— 6 个文件 / 8 处还在 import androguard 的 AXMLPrinter（它依赖 lxml，
    #      Termux 常缺）。已全部改成调 lib；这里钉住「不许再长回来」。
    'AXML 仍在用 androguard AXMLPrinter': re.compile(
        r'from androguard\.core\.bytecodes\.axml import AXMLPrinter'),
}

# 扫描范围：**注入器 / 改写器**（这些都需要 smali 文本解析）
TARGETS = [
    'scripts/guard/javalink/inject-javacheck.py',
    # ⚠️ 2026-12-21 加：这些也曾 import androguard AXMLPrinter（现已改 lib）
    'scripts/lib/apk-common.py',
    'scripts/filter/make-filter-from-apk.py',
    'scripts/repack/audit-inject-layers.py',
    'scripts/uncheck/inject.py',
    'scripts/inject/inject-loadlib.py',
    'scripts/inject/inject-direct-load.py',
    'scripts/inject/inject-provider-load.py',
    'scripts/repack/mark-native.py',
    'scripts/string-enc/encrypt-strings.py',
    'scripts/anti-diff/anti-diff.py',
]

print('═══ 1. 扫「本该用 lib 却手写」的指纹 ═══')
hits_total = []
for rel in TARGETS:
    src = read(rel)
    lines = src.splitlines()
    for what, pat in PATTERNS.items():
        for m in pat.finditer(src):
            ln = src[:m.start()].count('\n') + 1
            line = lines[ln - 1] if ln - 1 < len(lines) else ''
            # 例外 ①：命中行**或上面 6 行内**写了「刻意不」/「lib-ok」= 显式说明
            #   （⚠️ 2026-12-21：原来只看上一行 —— 注释写多行就检测不到，
            #     实测 encrypt-strings 的 lib-ok 注释 4 行 → 仍被报出）
            ctx = '\n'.join(lines[max(0, ln - 7):ln])
            if '刻意不' in ctx or 'lib-ok' in ctx:
                continue
            # 例外 ②：**已经接线**（函数体里调了 lib，只是保留旧函数名当兼容入口）
            if what == '自己定义参数槽计数函数':
                body = '\n'.join(lines[ln - 1:ln + 30])
                if 'count_param_slots' in body:
                    continue
            hits_total.append((rel, ln, what, line.strip()[:70]))

# 报告（如实列出来，不是全都判红 —— 先把「有多少」说清）
print(f'  手写指纹命中 {len(hits_total)} 处：')
for rel, ln, what, line in hits_total:
    print(f'    · {rel}:{ln}  [{what}]  {line}')

# 分类：这 8 处里哪些是真缺口、哪些是合理例外（人工核过 2026-12-21）
#
#   inject-javacheck._param_words        ← **真缺口**（与 lib-smali-params 逐行相同）
#   inject-loadlib._count_param_regs     ← 待核（已 import smali，可能部分重叠）
#   anti-diff._count_param_slots         ← 已接 lib（别名转发），名字留着
#   encrypt-strings 的 4 处 .method 正则  ← **合理例外**：只匹配自己生成的
#                                          桩模板（固定签名形态），不是通用解析
#
# 本测试只**如实报数**，不判红 —— 判红要等真的接了 lib。
# ⚠️ 2026-12-21：**手写指纹已经清零 → 升级为红线断言**。
#    （之前是「如实报数不判红」—— 因为当时还没接完。接完了就该钉死，
#      否则下一个 AI 又写一份也没人拦。）
check('手写指纹 = 0（不许再自己写一份 smali 文本解析）',
      len(hits_total) == 0,
      f'还有 {len(hits_total)} 处：{[f"{r}:{l}" for r, l, _, _ in hits_total]}')
print('\n═══ 2. 这些文件**应当**已经接 lib（进展指标，不是红线） ═══')
for rel in ('scripts/guard/javalink/inject-javacheck.py',
            'scripts/uncheck/inject.py'):
    src = read(rel)
    wired = ('import smali' in src or 'lib-smali' in src)
    print(f"    {'✅' if wired else '❌'} {rel} {'已' if wired else '还**没**'}接 lib-smali")
print('  ⚠️ 上面两项是「待办进度」——接了才打 ✅（不许改成断言，否则就成了替生产保密）')

print('\n═══ 3. 表在（README 有「先找有没有现成的」） ═══')
rd = read('scripts/lib/README.md')
check('scripts/lib/README.md 有「先找有没有现成的」表',
      '先在这张表里找' in rd or '先找有没有现成的' in rd)
check('表里点了 parse_method_header', 'parse_method_header' in rd)
check('表里点了 count_param_slots', 'count_param_slots' in rd)
check('表里写了「别先写再问」', '别先写再问' in rd)

_ag = read('AGENTS.md')
check('AGENTS §0.2 入口速查指向那张表', 'scripts/lib/README.md' in _ag
      and '先找有没有现成的' in _ag)

print('\n' + '─' * 50)
print(f'通过 {_pass}，失败 {_fail}（手写指纹 {len(hits_total)} 处，待接线）')
sys.exit(0 if _fail == 0 else 1)
