"""scripts —— 仓库脚本的 Python 包根（2026-12-13）

存在的唯一目的：让 `from scripts.lib import dex` 这种写法成立（见
scripts/lib/__init__.py 的说明）。**本文件刻意不 import 任何东西** ——
一旦它在导入时执行副作用，所有 `python3 scripts/xxx.py` 的直接执行都会
多一次无谓的加载（甚至循环导入）。
"""
