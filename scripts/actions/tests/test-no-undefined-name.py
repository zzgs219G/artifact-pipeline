#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test-no-undefined-name.py — 扫「模块级用了但从未被绑定」的全局名（纯 stdlib）

═══════════════════════════════════════════════════════════════════════
为什么需要（2026-12-15 立）
═══════════════════════════════════════════════════════════════════════
「删重复」这个动作有一个固定的失败模式：**删了函数，别名没跟着改**。

两次实例（中间只隔 2 天）：

    64c2ff7  scripts/uncheck/run.py
             `_LL` 从未定义 → NameError → **整个 run.py 跑不起来**
             （2026-12-13 删 bootstrap 时漏改；CI 上 test-e2e 是 skip → 绿）

    今日     scripts/filter/make-filter-from-apk.py
             残留 `_LL = _load_by_path_bootstrap(...)`，该函数已在 cf7dc2a 删除
             → NameError → 整脚本跑不起来（protect.sh 里被调 3 次，含
               「--dex2c 未提供规则 → 自动抽主类」那条路）

**两个缺陷都只在 `python3 <脚本>` 时才暴露**，而它们从没被任何测试 import 过。
`py_compile` 查不出（语法是对的）、`grep` 也查不出（`_LL` 别的文件里都有定义）。

所以这里用 AST 做一件纯静态的事：
  **凡是模块级被读取（Load）的名字，必须在模块级被绑定过** ——
  绑定来源：赋值 / def / class / import / for / with-as / except-as /
  函数参数 / 推导式变量 / global 声明 / builtins。

═══════════════════════════════════════════════════════════════════════
边界（明确不查什么）
═══════════════════════════════════════════════════════════════════════
· **函数体内的名字**也查，但允许用它自身的局部绑定 + 模块级绑定 + builtins。
  （`_LL` 那个 bug 就在函数体内，光看模块级会漏掉。）
· 不查 `tools/`（第三方复制来的 androguard / dex2c，会报出别人的前任遗留）。
· 不查 `if TYPE_CHECKING:` 里的名字 —— 那是类型注解专用，运行时不在。
· 不查 `__file__` / `__name__` 等模块级 dunder（运行时注入，AST 里看不见绑定）。
· 不查属性（`a.b`）与字符串注解。

用法：python3 scripts/actions/tests/test-no-undefined-name.py [目录...]
退出码 0 = 全过
"""
import ast
import builtins
import glob
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))

# 运行时由 Python 注入，AST 里看不到赋值
DUNDER = {
    '__file__', '__name__', '__doc__', '__package__', '__spec__',
    '__loader__', '__cached__', '__builtins__', '__debug__',
}

BUILTINS = set(dir(builtins)) | DUNDER

_pass = _fail = 0


def ok(msg):
    global _pass
    _pass += 1
    print(f'  ✅ {msg}')


def bad(msg, detail=''):
    global _fail
    _fail += 1
    print(f'  ❌ {msg}' + (f'  ← {detail}' if detail else ''))


# ── 绑定/读取收集 ────────────────────────────────────────────────────────
def _bind(nodes, bound):
    """收集 node 内【被绑定】的名字（赋值目标 / def / import / 参数 / …）。"""
    for n in nodes:
        for x in ast.walk(n):
            if isinstance(x, (ast.FunctionDef, ast.AsyncFunctionDef,
                              ast.ClassDef)):
                bound.add(x.name)
            elif isinstance(x, ast.Name) and isinstance(x.ctx,
                                                       (ast.Store, ast.Del)):
                bound.add(x.id)
            elif isinstance(x, ast.alias):
                bound.add((x.asname or x.name).split('.')[0])
            elif isinstance(x, ast.arg):
                bound.add(x.arg)
            elif isinstance(x, ast.ExceptHandler) and x.name:
                bound.add(x.name)
            elif isinstance(x, (ast.Global, ast.Nonlocal)):
                bound.update(x.names)
    return bound


def _skip_guarded(nodes):
    """去掉 `if TYPE_CHECKING:` 分支（运行时不存在，别算绑定也别算读取）。"""
    out = []
    for n in nodes:
        if isinstance(n, ast.If):
            t = n.test
            tn = t.id if isinstance(t, ast.Name) else None
            if tn in ('TYPE_CHECKING',):
                continue
        out.append(n)
    return out


def _loads(nodes):
    """node 内所有被读取的 Name（Load 上下文）。"""
    res = []
    for n in nodes:
        for x in ast.walk(n):
            if isinstance(x, ast.Name) and isinstance(x.ctx, ast.Load):
                res.append(x)
    return res


def scan_source(src, label='<src>'):
    """返回 [(kind, name, lineno)] —— 用了但没定义的名字。"""
    try:
        tree = ast.parse(src)
    except SyntaxError as e:
        return [('syntax', str(e), e.lineno or 0)]

    body = _skip_guarded(tree.body)
    mod_bound = _bind(body, set())
    hits = []

    # ① 模块级代码里被读、但模块级从未绑定 → 运行时 NameError
    for x in _loads(body):
        if x.id in mod_bound or x.id in BUILTINS:
            continue
        hits.append(('module', x.id, x.lineno))

    # ② 函数体内的读取：局部绑定 ∪ 模块级绑定 ∪ builtins 之外的
    for f in ast.walk(tree):
        if not isinstance(f, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        local = set()
        for a in (list(f.args.posonlyargs) + list(f.args.args)
                  + list(f.args.kwonlyargs)):
            local.add(a.arg)
        if f.args.vararg:
            local.add(f.args.vararg.arg)
        if f.args.kwarg:
            local.add(f.args.kwarg.arg)
        fbody = _skip_guarded(f.body)
        _bind(fbody, local)
        for x in _loads(fbody):
            if x.id in local or x.id in mod_bound or x.id in BUILTINS:
                continue
            hits.append((f'func:{f.name}', x.id, x.lineno))
    # 去重（同名同行）
    seen = set()
    uniq = []
    for k, n, ln in hits:
        key = (k, n, ln)
        if key not in seen:
            seen.add(key)
            uniq.append((k, n, ln))
    return uniq


# ── 断言 ─────────────────────────────────────────────────────────────────
def main(argv):
    dirs = argv[1:] or ['scripts']

    print('=== 未定义全局名扫描（纯 stdlib）===')

    # T0 自检：扫描器本身必须还能抓出那两次的真实形状
    bug_src = (
        'from scripts.lib import loader\n'
        '_APK = _LL.import_by_path("apk_common", "x")\n'
        'def f():\n'
        '    return _LL.import_by_relpath("a", ["b"], "r")\n'
    )
    h = scan_source(bug_src)
    names = {n for _, n, _ in h}
    if names == {'_LL'}:
        ok('T0 扫描器自检：能抓出「别名没定义」的形状（_LL）')
    else:
        bad('T0 扫描器自检失败 —— 它抓不出真正的 bug', f'命中 {sorted(names)}')

    # T0b 自检：绑定过的名字不能误报
    good_src = (
        'import os\n'
        'X = 1\n'
        'def f(a):\n'
        '    return os.path.join(a, str(X))\n'
    )
    if not scan_source(good_src):
        ok('T0b 扫描器自检：正常代码不误报')
    else:
        bad('T0b 扫描器自检：正常代码误报了', str(scan_source(good_src)))

    # T0c 自检：`if TYPE_CHECKING:` 里的 import 不算
    tc_src = (
        'from typing import TYPE_CHECKING\n'
        'if TYPE_CHECKING:\n'
        '    import foo\n'
        'def f(x: "foo.Bar") -> None:\n'
        '    return None\n'
    )
    if not scan_source(tc_src):
        ok('T0c 扫描器自检：TYPE_CHECKING 分支不误报')
    else:
        bad('T0c 扫描器自检：TYPE_CHECKING 分支误报', str(scan_source(tc_src)))

    # 正式：扫仓库里的脚本
    files = []
    for d in dirs:
        p = d if os.path.isabs(d) else os.path.join(ROOT, d)
        files += glob.glob(os.path.join(p, '**', '*.py'), recursive=True)
    files = sorted(set(files))

    nbad = 0
    for f in files:
        rel = os.path.relpath(f, ROOT)
        if os.sep + 'tools' + os.sep in os.sep + rel:
            continue
        try:
            src = open(f, encoding='utf-8').read()
        except UnicodeDecodeError:
            continue
        hits = scan_source(src, rel)
        if not hits:
            continue
        nbad += 1
        bad(f'{rel} 有未定义名（{len(hits)} 处）')
        for kind, name, ln in hits[:8]:
            print(f'       L{ln} [{kind}] {name}')
        if len(hits) > 8:
            print(f'       …共 {len(hits)} 处')

    if nbad == 0:
        ok(f'全部 {len(files)} 个脚本：没有「用了但从未绑定」的名字')
    else:
        bad(f'{nbad} 个文件有未定义名 —— 运行时 NameError（脚本整个跑不起来）')

    # ── T1：语法可解析（2026-12-16 立）─────────────────────────────
    #
    # 为什么单独一条：`test_nclink_dynreg.py` 从 2026-11-05（17340e1）起
    # 就是一个 **SyntaxError**（f-string 表达式里带反斜杠）——
    # Python 3.11 直接 `ast.parse` 失败 → 它对应的 CI step 每次都红，
    # 而那次 CI **在 11-05 之后再没有任何一次是绿的**（没有人在看）。
    #
    # 上面 scan_source 其实也会把它打成 `('syntax', ...)` 命中（所以
    # 本扫描器当时要是跑过就能发现），但那条命中长得和 NameError 一样，
    # 报错文本里看不出「这是语法错误、文件根本 import 不了」。
    # 单独一条把它说清楚，并统计"有多少文件语法就不对"。
    n_syntax = 0
    for f in files:
        rel = os.path.relpath(f, ROOT)
        if os.sep + 'tools' + os.sep in os.sep + rel:
            continue
        try:
            src = open(f, encoding='utf-8').read()
            ast.parse(src)
        except SyntaxError as e:
            n_syntax += 1
            bad(f'{rel} 语法错误 → 整个文件不可 import: L{e.lineno} {e.msg}')
        except UnicodeDecodeError:
            continue
    if n_syntax == 0:
        ok(f'全部 {len(files)} 个脚本：语法可解析（无 SyntaxError）')
    else:
        bad(f'{n_syntax} 个文件有语法错误 —— 该脚本一跑就崩，CI 那一步永远红')

    print()
    print(f'通过 {_pass}，失败 {_fail}')
    return 0 if _fail == 0 else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv))
