#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""rust-status.py — 一条命令看「Rust 核心到底生效了没」

═══════════════════════════════════════════════════════════════════════
为什么有这个（2026-12-19，用户问「所以现在我怎么知道有没有效果」）
═══════════════════════════════════════════════════════════════════════
Rust 核心都遵守「**有 Rust 产物就用 Rust；没有就回落 Python/Java**」（结果是
逐字节一致的，所以「结果对不对」看不出差别）。

于是「有没有效果」= **哪条路径在跑**，而这件事**只能看 `BACKEND`**：

    BACKEND == 'rust'  → 走 Rust（有界解析 + 类型保护）
    BACKEND == 'python' → 回落纯 Python（结果一样，只是没那层保护）

以前这个状态只能靠 `python3 -c` 拼 import 去查（要算 sys.path、
要按文件路径 exec、要认 3 个不同的模块名）。本脚本把它固化。

═══════════════════════════════════════════════════════════════════════
用法
═══════════════════════════════════════════════════════════════════════
    python3 scripts/dev/rust-status.py            # 看状态
    python3 scripts/dev/rust-status.py --json     # 机器可读
    python3 scripts/dev/rust-status.py --quiet    # 只看结论行 + 退出码

退出码：0 = 全部 rust；1 = 有回落（或 .so 缺失）

⚠️ **注意**：本仓库的校验在 CI（test job 有 `T16`/`T11` 断言钉 Rust↔Python
   逐字节一致）。本脚本**只报「哪条在跑」**，不重复跑测试。
"""
import importlib.util
import json
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(os.path.dirname(_HERE))

# 三个 Rust 核心：(名字, 模块文件, 取 BACKEND 的变量名)
# 三个都是「`<mod>.<VAR>.BACKEND`」的同形结构。
CORES = [
    # nox 上游那个不在本仓库 —— 它要 clone ../nox 才有，别硬编码进来
    ("injectneeded", "scripts/repack/inject-needed.py", "_IN", "脚本/repack/inject-needed.py"),
    ("axmlcore",     "scripts/uncheck/axml_edit.py",    "_AC", "脚本/uncheck/axml_edit.py"),
    ("zipformat",    "scripts/lib/zip-format.py",       "_ZF", "scripts/lib/zip-format.py"),
    ("antidiff",     "scripts/anti-diff/anti-diff-dex.py", None, "scripts/anti-diff/anti-diff-dex.py"),
]


def _load(path):
    """按文件路径 exec（脚本名带连字符，不能 `import`）。"""
    spec = importlib.util.spec_from_file_location(
        "rs_status_" + os.path.basename(path).replace("-", "_").replace(".", "_"),
        path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _backend_of(mod, var):
    """取 `mod.<var>.BACKEND`（var=None 时直接取模块顶层 BACKEND）。"""
    if var is None:
        return getattr(mod, 'BACKEND', None)
    m = getattr(mod, var, None)
    if m is None:
        return None
    return getattr(m, 'BACKEND', None)


def main(argv):
    as_json = '--json' in argv
    quiet = '--quiet' in argv

    rows = []
    for name, rel, var, _desc in CORES:
        p = os.path.join(_ROOT, rel)
        if not os.path.isfile(p):
            rows.append(dict(name=name, path=rel, backend=None, why='文件不存在'))
            continue
        try:
            mod = _load(p)
        except Exception as exc:      # noqa: BLE001
            rows.append(dict(name=name, path=rel, backend=None,
                             why=f'加载失败: {type(exc).__name__}: {exc}'))
            continue
        b = _backend_of(mod, var)
        rows.append(dict(name=name, path=rel, backend=b, why=None))

    n_rust = sum(1 for r in rows if r['backend'] == 'rust')
    if as_json:
        print(json.dumps(rows, ensure_ascii=False, indent=2))
        return 0 if n_rust == len(rows) else 1
    if quiet:
        # 只要结论行 + 退出码（给 CI / 脚本用）
        print('rust' if n_rust == len(rows) else 'fallback')
        return 0 if n_rust == len(rows) else 1
    print('Rust 核心状态（BACKEND = 谁在跑）')
    print('─' * 62)
    for r in rows:
        b = r['backend']
        mark = '✅ rust' if b == 'rust' else (f'⚠️  {b}' if b in ('python', 'java') else '❌ ?')
        print(f"  {mark:<11}  {r['name']:<13} {r['path']}")
        if r['why']:
            print(f"                └─ {r['why']}")
    print('─' * 62)
    print(f"  {n_rust}/{len(rows)} 走 Rust" + ('' if n_rust == len(rows)
          else '  → 缺 Rust 产物的跑 build-*.sh 编（没有 cargo 也不影响结果）'))
    return 0 if n_rust == len(rows) else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
