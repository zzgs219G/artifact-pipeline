#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""lib-loader.py — 按文件路径导入模块的单一真相

═══════════════════════════════════════════════════════════════════════
为什么需要这个模块
═══════════════════════════════════════════════════════════════════════
本仓库的脚本文件名带连字符（`inject-loadlib.py`、`dex-capacity.py`、
`anti-diff.py`…），而 Python 的 `import` 语法要求模块名是合法标识符 ——
连字符会被解析成减号，直接语法错误：

    import inject-loadlib      # SyntaxError
    import inject_loadlib      # ModuleNotFoundError（文件不叫这个）

所以只能按**文件路径**加载。三行 `importlib` 是官方给的标准写法。

═══════════════════════════════════════════════════════════════════════
为什么抽成单一真相（2026-12-10）
═══════════════════════════════════════════════════════════════════════
此前有 **5 份各自为政的实现**：

    scripts/string-enc/encrypt-strings.py    _ROOT + relpath
    scripts/anti-diff/anti-diff.py           _ROOT + relpath（import 写在函数里）
    scripts/uncheck/inject.py                _ROOT + *relpath（元组，有 fail-fast）
    scripts/uncheck/run.py                   _ROOT + *relpath（自己算 root）
    scripts/inject/inject-direct-load.py    传绝对路径（无 fail-fast）

同一个概念四种写法。更糟的是**失败是静默的**：调用方常写

    except Exception:
        return None

本轮就踩过一次 —— `inject-direct-load.py` 调了不存在的 `parse_manifest`，
`AttributeError` 被 `except` 吞掉，导致 Application 注入点永远找不到，
而日志上零信息。所以本模块的核心价值不只是"少写几行"，
更是**统一的 fail-fast 行为**。

═══════════════════════════════════════════════════════════════════════
用法
═══════════════════════════════════════════════════════════════════════
先按路径把它自己加载进来（独立加载器无法自举，这是唯一的一处重复，
刻意保留 —— 见文末"自举说明"）：

    _LIB = os.path.join(_HERE, '..', 'lib', 'lib-loader.py')
    _spec = importlib.util.spec_from_file_location('lib_loader', _LIB)
    _m = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(_m)

然后用：

    # 方式 A：相对仓库根（推荐，脚本移动目录不用改）
    il = _m.import_by_relpath('inject_loadlib', 'scripts/inject/inject-loadlib.py')
    # 需要先在调用方算好仓库根并传入：
    il = _m.import_by_relpath('inject_loadlib',
                              'scripts/inject/inject-loadlib.py', repo_root=_ROOT)

    # 方式 B：绝对路径（调用方已有 _HERE 时最直接）
    il = _m.import_by_path('inject_loadlib', os.path.join(_HERE, 'inject-loadlib.py'))

两者都：文件不存在 → 抛 FileNotFoundError（**不返回 None**）。

═══════════════════════════════════════════════════════════════════════
自举说明（为什么每个文件还要写 3 行 importlib）
═══════════════════════════════════════════════════════════════════════
加载器无法通过"加载自己"来加载自己 —— 那是鸡生蛋。所以 `scripts/lib/`
里**没有** `__init__.py`（不构成 package），每个调用方必须先写 3 行
把这个 lib 加载进来。这 3 行是**唯一允许的重复**，不是技术债。

替代方案（把 `scripts/lib` 做成真 package + `sys.path` 注入）需要每个
入口脚本在 `sys.path` 上动手，比 3 行 importlib 更容易出错（尤其
`uncheck/run.py` 那种会被 `python3 -m` 调用的场景）。
"""
import importlib.util
import os
import sys


def import_by_path(module_name: str, file_path: str):
    """按绝对/相对路径加载模块。文件不存在 → FileNotFoundError。

    Args:
        module_name: 给模块起的内部名字（同名不会冲突，各自独立命名空间）
        file_path:  .py 文件路径

    Returns:
        已执行的模块对象

    Raises:
        FileNotFoundError: 文件不存在（**不静默返回 None**）
        ImportError: 文件存在但执行失败（语法错、缺依赖等）
    """
    path = os.path.abspath(file_path)
    if not os.path.isfile(path):
        raise FileNotFoundError(f'依赖模块不存在: {path}')
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f'无法为 {path} 构造 spec（不是 .py？）')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def import_by_relpath(module_name: str, rel_parts, repo_root: str = None):
    """按「相对仓库根」的路径加载模块。

    Args:
        module_name: 内部名字
        rel_parts:   相对仓库根的路径。**字符串或元组都接受**：
                       'scripts/inject/inject-loadlib.py'
                       ('scripts', 'inject', 'inject-loadlib.py')
        repo_root:  仓库根。为 None 时自动推：从本文件位置往上两级
                    （scripts/lib/lib-loader.py → scripts/lib → scripts → 根）

    Returns:
        已执行的模块对象

    Raises:
        FileNotFoundError / ImportError（同 import_by_path）
    """
    if repo_root is None:
        here = os.path.dirname(os.path.abspath(__file__))     # scripts/lib
        repo_root = os.path.dirname(os.path.dirname(here))   # → 仓库根
    if isinstance(rel_parts, (tuple, list)):
        rel = os.path.join(*rel_parts)
    else:
        rel = rel_parts
    return import_by_path(module_name, os.path.join(repo_root, rel))


def repo_root_from(script_file: str, up_levels: int) -> str:
    """从脚本自身位置往上推仓库根。

    Args:
        script_file: 传 `__file__`
        up_levels:   脚本所在目录到仓库根要退几级
                    （scripts/inject/x.py → 2；scripts/string-enc/x.py → 2；
                       scripts/guard/javalink/x.py → 3）

    为什么单独提供：各脚本的 `_ROOT` 计算方式此前五花八门（有的硬编码
    层级、有的先算 `_HERE` 再退），统一走这个函数可以让"退几级"成为
    唯一需要人判断的东西 —— 而且写了注释就一目了然。
    """
    d = os.path.dirname(os.path.abspath(script_file))
    for _ in range(up_levels):
        d = os.path.dirname(d)
    return d

# ══════════════════════════════════════════════════════════════════════
# bootstrap() —— 不需要知道"退几级"的一行式入口（2026-12-13）
# ══════════════════════════════════════════════════════════════════════

def find_repo_root(start_path):
    """从 start_path 开始**往上找**含 `scripts/lib/` 的目录，返回仓库根。

    为什么不用「退 N 级」：脚本分布在 scripts/inject(2级)、
    scripts/guard/javalink(3级)、scripts/uncheck(2级)…… 每处都要人算
    层级，算错就是静默失败（历史上这类 bug 反复出现）。

    往上找只依赖一个不变事实：**仓库根是唯一含 scripts/lib/ 的祖先**。

    ⚠️ 边界（如实）：如果本仓库被嵌套在另一个也有 scripts/lib/ 的仓库里，
       可能找到外层的。实测本仓库不存在这种嵌套；真出现时可在调用点
       显式传 repo_root 覆盖。
    """
    d = os.path.abspath(start_path)
    while True:
        if os.path.isdir(os.path.join(d, 'scripts', 'lib')):
            return d
        parent = os.path.dirname(d)
        if parent == d:                 # 到根了
            raise FileNotFoundError(
                f'从 {start_path} 往上找不到含 scripts/lib 的仓库根')
        d = parent


def bootstrap(script_file, with_path=True):
    """给消费者用的一行式入口：推导仓库根 + 注入 sys.path + 返回 lib 包。

    用法（放在脚本顶部，替换原来 6 行的 _load_by_path_bootstrap）：

        import os, sys
        _HERE = os.path.dirname(os.path.abspath(__file__))
        sys.path.insert(0, os.path.dirname(_HERE))          # ← 仍需 2 行，
        from scripts.lib import apk, dex                     #    但含义统一

    ⚠️ 为什么还需要那 2 行：本函数本身要靠 `import` 才能被调用，
       鸡生蛋。所以「把仓库根放进 sys.path」这一步必须在 import 我之前完成。

       替代方案是让每个脚本都 copy 一份 find_repo_root —— 那又是重复。

    所以本函数的实际用途是给**已经能 import 到 lib 包**的场景用，
    例如 `python3 -c` 或已被 sys.path 覆盖的调用方。
    真正的 6→2 行收益来自「用 `from scripts.lib import X` 替代
    `_load_by_path_bootstrap` + `import_by_path`」，见 AGENTS.md §2.9。
    """
    root = find_repo_root(os.path.dirname(os.path.abspath(script_file)))
    if with_path and root not in sys.path:
        sys.path.insert(0, root)
    return root
