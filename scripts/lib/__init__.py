#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""scripts/lib —— 公共模块的唯一入口（2026-12-13）

═══════════════════════════════════════════════════════════════════════
这个文件解决什么问题
═══════════════════════════════════════════════════════════════════════
本仓库的公共模块文件名叫 `lib-dex.py` / `apk-common.py` —— **带连字符**，
而 Python 的 `import` 语法不认（`import lib-dex` 是语法错误）。

于是此前每个消费者都要写 6 行：

    _HERE = os.path.dirname(os.path.abspath(__file__))
    _ROOT = os.path.dirname(os.path.dirname(_HERE))
    def _load_by_path_bootstrap(path):
        spec = importlib.util.spec_from_file_location('lib_loader', path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod
    _LL = _load_by_path_bootstrap(os.path.join(_ROOT, 'scripts/lib/lib-loader.py'))
    _APK = _LL.import_by_path('apk_common', ...)

全仓库有 **11 份**这样的拷贝。更糟的是它的**副作用**：想复用某个模块时，
先要弄清"该抄哪几行、路径怎么算"，成本高到让人倾向于**自己重写一份** ——
这正是 SMALI_DIR_RE 长出 6 份副本的心理根源。

本文件把这件事收敛成：

    from scripts.lib import dex, smali, apk        # ← 这样就行

═══════════════════════════════════════════════════════════════════════
用法（两种，按脚本位置选）
═══════════════════════════════════════════════════════════════════════
① 脚本在 scripts/ 下任意层级，按路径执行（python3 scripts/x/y.py）：

    import os, sys
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from scripts.lib import dex, apk

   ⚠️ 必须自己把**仓库根**放进 sys.path：按脚本路径执行时
      sys.path[0] 是脚本所在目录（如 scripts/inject/），仓库根不在里面。
      这 2 行仍要写，但比原来的 6 行少，且**含义统一**（都是"把仓库根加进
      搜索路径"），不再有"路径算法 4 种、失败行为 3 种"的分歧。

② 脚本就在 scripts/ 下一层，且已 add 仓库根：直接 `from scripts.lib import dex`

═══════════════════════════════════════════════════════════════════════
⚠️ 为什么不把文件改名成下划线（lib_dex.py）
═══════════════════════════════════════════════════════════════════════
改名要动 38 处按路径的引用（`lib-dex.py` 被 6 个文件引用、`lib-loader.py`
被 13 个……），而收益只是"能标准 import"——本文件已经提供了统一入口，
改名属净增风险。**保留连字符文件名 + 别名桥接**是更小的代价。

若将来真要改名，本文件的 `_ALIASES` 表就是唯一的改动点。

═══════════════════════════════════════════════════════════════════════
模块清单（新增模块只需在 _ALIASES 加一行）
═══════════════════════════════════════════════════════════════════════
    dex        lib-dex.py          DEX 二进制读取（header / 字符串池）
    smali      lib-smali.py        smali 文本原语（方法头/方法体/寄存器行）
    smali_params  lib-smali-params.py  参数寄存器计算
    loader     lib-loader.py       按路径导入（bootstrap 用）
    apk        apk-common.py       APK 目录操作（smali 目录/类查找/AXML/androguard）
    axml_read  axml-read.py        二进制 AXML **读取**（chunk/字符串池/元素）
"""
import importlib.util as _importlib_util
import os as _os

_HERE = _os.path.dirname(_os.path.abspath(__file__))

# 别名 → 文件名。新增公共模块在这里加一行即可（不需要改消费者）。
_ALIASES = {
    'dex': 'lib-dex.py',
    'smali': 'lib-smali.py',
    'smali_params': 'lib-smali-params.py',
    'loader': 'lib-loader.py',
    'apk': 'apk-common.py',
    'axml_read': 'axml-read.py',
    'zip_format': 'zip-format.py',
    'manifest': 'manifest.py',
    'apk_signing': 'apk-signing.py',
}


def _load_as(alias, filename):
    """按路径加载并把模块挂到本包的 globals()，供 `from scripts.lib import X`。"""
    path = _os.path.join(_HERE, filename)
    if not _os.path.isfile(path):
        # fail-fast：与 lib-loader.py 的纪律一致，绝不静默跳过。
        # 静默会让 `from scripts.lib import dex` 拿到 None，错误推迟到调用点。
        raise FileNotFoundError(
            f'scripts/lib/{filename} 不存在（_ALIASES 表过期？）')
    spec = _importlib_util.spec_from_file_location(
        'scripts.lib.' + alias, path)
    mod = _importlib_util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    globals()[alias] = mod
    return mod


for _a, _f in _ALIASES.items():
    _load_as(_a, _f)

del _a, _f
