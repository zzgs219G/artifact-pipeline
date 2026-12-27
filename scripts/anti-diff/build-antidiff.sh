#!/usr/bin/env bash
# build-antidiff.sh — 编译 anti-diff 的 Rust 字节层核心（dex 直接改写，不建池）
#
# 用法：bash scripts/anti-diff/build-antidiff.sh
#
# 产物：scripts/anti-diff/rust-antidiff（Linux host 可执行文件；anti-diff-dex.py 子进程调用）
#
# 为什么是「可执行文件」不是 .so：
#   anti-diff 处理的是整目录 classes*.dex 文件，Python 用 subprocess 调最直接；
#   失败原子回退、退出码判断、日志都不需要 ctypes/JNI。它只在构建机跑，
#   不进 APK，也不需要 Android NDK。没有它 → anti-diff-dex.py 自动回落 Java 桥
#   AntiDiffBridge.java（结果语义一致，只是慢：97MB 包 ~75s vs Rust ~3s）。
#
# 依赖：cargo（rustc >= 1.85）。**零第三方 crate**（纯 std）。
set -euo pipefail
SELF="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"
cd "$(dirname "$0")/../.."
ROOT=$(pwd)
CRATE="$ROOT/scripts/anti-diff/antidiff"
OUT="$ROOT/scripts/anti-diff/rust-antidiff"

if ! command -v cargo >/dev/null 2>&1; then
    echo "✗ 找不到 cargo（Rust 工具链）。要 Rust anti-diff 请装 rustup/cargo。" >&2
    echo "  没有它也能跑 —— anti-diff-dex.py 会自动回落 Java 桥（AntiDiffBridge）。" >&2
    exit 1
fi

cd "$CRATE"

# 源码哈希 stamp：源码/工具链/脚本任一变了才重编（与 build-zipformat.sh 同一套）
STAMP="$OUT.stamp"
H=$( { find src -type f | sort | while read -r f; do cat "$f"; done; cat Cargo.toml Cargo.lock; rustc --version; cat "$SELF"; } | sha256sum | cut -d' ' -f1 )
if [ -f "$OUT" ] && [ -f "$STAMP" ] && [ "$(cat "$STAMP")" = "$H" ]; then
    echo "✅ $OUT 缓存命中（源码哈希一致，跳过编译；$(stat -c%s "$OUT") 字节）"
    exit 0
fi

cargo build --release --locked 2>&1 | tail -6

BIN="target/release/antidiff"
[ -f "$BIN" ] || { echo "✗ 编译完找不到 $BIN" >&2; exit 1; }
cp "$BIN" "$OUT"
chmod 755 "$OUT"
printf '%s\n' "$H" > "$STAMP"
echo "✅ $OUT  ($(stat -c%s "$OUT") 字节)"
