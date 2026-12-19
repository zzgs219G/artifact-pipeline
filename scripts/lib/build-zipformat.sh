#!/usr/bin/env bash
# build-zipformat.sh — 编译 zip-format 的 Rust 核心（EOCD 定位 / 中央目录 / LFH·CD）
#
# 用法：bash scripts/lib/build-zipformat.sh
#
# 产物：scripts/lib/libzipformat.so  ← zip-format.py 用 ctypes 加载
#
# 为什么需要这一步
# ================
# `zip-format.py` 的纯函数（find_eocd / read_eocd_summary /
# iter_central_directory / build_lfh / build_cd）有 Rust 版：
#   · Python 的 `data[pos:pos+2]` 越界是**静默短读**（只有 struct.unpack 才炸）
#   · `cd_off`（偏移）与 `total`（条目数）是两个不同类型/名字 —— 混不起来
#   · 字段宽度是类型（csize: u32），不会像 struct.pack('<I',...) 那样塞错
#
# 没有 .so 也不影响结果 —— `zipformat_core.py` 会打一行 ⚠️ 并回落
# `zip-format.py` 原有的纯 Python 实现（两边逐字节一致，见 T11）。
#
# 依赖：cargo（rustc >= 1.85）。**零第三方 crate**（纯 std）。
set -euo pipefail
cd "$(dirname "$0")/../.."
ROOT=$(pwd)
CRATE="$ROOT/scripts/lib/zipformat"
OUT="$ROOT/scripts/lib/libzipformat.so"

if ! command -v cargo >/dev/null 2>&1; then
    echo "✗ 找不到 cargo（Rust 工具链）。要 Rust 核心请装 rustup/cargo。" >&2
    echo "  没有它也能跑 —— zip-format.py 会自动回落纯 Python（结果一致）。" >&2
    exit 1
fi

cd "$CRATE"
cargo build --release --locked 2>&1 | tail -6

SO="target/release/libzipformat.so"
[ -f "$SO" ] || { echo "✗ 编译完找不到 $SO" >&2; exit 1; }
cp "$SO" "$OUT"
chmod 755 "$OUT"
echo "✅ $OUT  ($(stat -c%s "$OUT") 字节)"
