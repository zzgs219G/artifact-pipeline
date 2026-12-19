#!/usr/bin/env bash
# build-axmlcore.sh — 编译 axml_edit 的 Rust 核心（二进制 AXML 结构读写）
#
# 用法：bash scripts/uncheck/build-axmlcore.sh
#
# 产物：scripts/uncheck/libaxmlcore.so  ← axml_edit.py 用 ctypes 加载
#
# 为什么需要这一步
# ================
# `axml_edit.py` 里读 AXML 的那部分（StringPool / iter_chunks / read_attrs /
# find_application_element）有 Rust 版：
#   · 越界是 `Result`（Python 侧 `data[a:b]` 是**静默短读**）
#   · 字符串池 `serialize()` 要重算每个字符串的 offset —— 算错就是
#     「格式对但语义错」（系统读不出属性 / androguard 解析崩）
#   · UTF-8 池有**两个长度前缀**（字符数 + 字节数）—— 写反了池全错
#
# 没有 .so 也不影响结果 —— `axmlcore.py` 会打一行 ⚠️ 并回落 `axml_edit.py`
# 原有的纯 Python 实现（两边逐字节一致，见 test-axml.py 的 T16）。
#
# 依赖：cargo（rustc >= 1.85）。**零第三方 crate**（纯 std）。
set -euo pipefail
cd "$(dirname "$0")/../.."
ROOT=$(pwd)
CRATE="$ROOT/scripts/uncheck/axmlcore"
OUT="$ROOT/scripts/uncheck/libaxmlcore.so"

if ! command -v cargo >/dev/null 2>&1; then
    echo "✗ 找不到 cargo（Rust 工具链）。要 Rust 核心请装 rustup/cargo。" >&2
    echo "  没有它也能跑 —— axml_edit.py 会自动回落纯 Python（结果一致）。" >&2
    exit 1
fi

cd "$CRATE"
cargo build --release --locked 2>&1 | tail -6

SO="target/release/libaxmlcore.so"
[ -f "$SO" ] || { echo "✗ 编译完找不到 $SO" >&2; exit 1; }
cp "$SO" "$OUT"
chmod 755 "$OUT"
echo "✅ $OUT  ($(stat -c%s "$OUT") 字节)"
