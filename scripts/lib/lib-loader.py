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
    scripts/inject/inject-reflect-load.py    传绝对路径（无 fail-fast）

同一个概念四种写法。更糟的是**失败是静默的**：调用方常写

    except Exception:
        return None

本轮就踩过一次 —— `inject-reflect-load.py` 调了不存在的 `parse_manifest`，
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
