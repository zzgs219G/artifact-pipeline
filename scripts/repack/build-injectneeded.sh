#!/usr/bin/env bash
# build-injectneeded.sh — 编译 inject-needed 的 Rust 解析核心
#
# 用法：bash scripts/repack/build-injectneeded.sh
#
# 产物：scripts/repack/libinjectneeded.so  ← inject-needed.py 用 ctypes 加载
#
# 为什么需要这一步
# ================
# `inject-needed.py` 里读 ELF 的那部分（`Elf` 类）有 Rust 版：
#   · 越界是 `Result`（Python 侧 `d[a:b]` 是**静默短读**）
#   · `FileOff` / `VirtAddr` / `ByteLen` 三个 newtype 互不可赋
#     （本模块历史上踩过：`p_vaddr + p_filesz` 算出的**地址**当**偏移**用）
#   · **按字段名写**（`set_ph_field(hdr, F_P_ALIGN, 0x1000)`）→ 宽度由 Rust
#     定死，不可能把 p_align 写 16 字节盖掉下一个程序头槽
#     （2026-12-11 实测：毁掉 .eh_frame、libjnidispatch.so）
#
# 没有 .so 也不影响结果 —— `injectneeded.py` 会打一行 ⚠️ 并回落**
# inject-needed.py 原有的纯 Python `Elf`**（两边逐字节一致，见测试 T16）。
#
# 依赖：cargo（rustc >= 1.85）。**零第三方 crate**（纯 std）。
set -euo pipefail
cd "$(dirname "$0")/../.."
ROOT=$(pwd)
CRATE="$ROOT/scripts/repack/injectneeded"
OUT="$ROOT/scripts/repack/libinjectneeded.so"

if ! command -v cargo >/dev/null 2>&1; then
    echo "✗ 找不到 cargo（Rust 工具链）。要 Rust 核心请装 rustup/cargo。" >&2
    echo "  没有它也能跑 —— inject-needed.py 会自动回落纯 Python（结果一致）。" >&2
    exit 1
fi

cd "$CRATE"
cargo build --release --locked 2>&1 | tail -6

SO="target/release/libinjectneeded.so"
[ -f "$SO" ] || { echo "✗ 编译完找不到 $SO" >&2; exit 1; }
cp "$SO" "$OUT"
chmod 755 "$OUT"
echo "✅ $OUT  ($(stat -c%s "$OUT") 字节)"
