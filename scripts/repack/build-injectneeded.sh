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
SELF="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/$(basename "${BASH_SOURCE[0]}")"  # 绝对路径（下面会 cd）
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

# ── 源码哈希 stamp：源码没变就【跳过 cargo】（2026-12-19）────────────
# 为什么需要：`actions/cache` 恢复的 target/ 文件 mtime 比刚 checkout 的源码
# 【旧】→ cargo 判「源码更新了」→ 三个 crate 全部重编。CI 实测（run
# 50489436155）：缓存 restored successfully 之后 injectneeded 仍编 7.57 s、
# axmlcore 0.30 s、zipformat 0.13 s —— 缓存白做。
# ⚠️ 不能靠 `touch target` 修：那把 mtime 刷到当前会让**源码真改过时也跳过
#    重编**（实测：改 src/lib.rs + touch target → Finished 0.01s，产出旧 .so）。
#    判据必须是**内容哈希**，不是 mtime。
# 缓存命中路径：.so 与 stamp 一起进 cache（workflow 的 path 里列了它们）。
STAMP="$OUT.stamp"
# ⚠️ 哈希必须覆盖 **src/ 下全部文件**（`src/*.rs` + 子目录 + 以后新增的），
#    不能只 `cat src/lib.rs` —— 2026-12-19 实测：新增 `src/extra.rs` 哈希没变
#    → 缓存命中跳过编译 → 只会编出旧 .so。
#    `find -type f | sort` 排序保证稳定（目录遍历顺序不保证）。
# ⚠️ 哈希还要覆盖 **工具链版本 + 本脚本自身**（2026-12-19 补）：
#    · rustc 版本变了（runner 镜像升级）→ 旧 .so 是旧编译器产物；
#    · 脚本自身改（加编译 flag / 改哈希算法）→ 哈希算法都不对。
#    ⚠️ 不能只 hash `rustc --version` 的**文本**：它含日期能变但语义不变
#       （没事），但**不能用 `--version` 的输出做 key 而不存在**——这里
#       只是把它的 hash 拧进 H，宁可多编一次。
H=$( { find src -type f | sort | while read -r f; do cat "$f"; done; cat Cargo.toml Cargo.lock; rustc --version; cat "$SELF"; } | sha256sum | cut -d' ' -f1 )
if [ -f "$OUT" ] && [ -f "$STAMP" ] && [ "$(cat "$STAMP")" = "$H" ]; then
    echo "✅ $OUT 缓存命中（源码哈希一致，跳过编译；$(stat -c%s "$OUT") 字节）"
    exit 0
fi

cargo build --release --locked 2>&1 | tail -6

SO="target/release/libinjectneeded.so"
[ -f "$SO" ] || { echo "✗ 编译完找不到 $SO" >&2; exit 1; }
cp "$SO" "$OUT"
chmod 755 "$OUT"
printf '%s\n' "$H" > "$STAMP"
echo "✅ $OUT  ($(stat -c%s "$OUT") 字节)"
