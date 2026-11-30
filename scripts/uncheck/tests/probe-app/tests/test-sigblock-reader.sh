#!/usr/bin/env bash
# test-sigblock-reader.sh — SigBlockReader 与 extract-cert-fp.py 的构建期对拍
#
# ==== 为什么需要它（2026-11-28 血泪）====
# 探针的 Signing Block 解析在真机上才发现问题：用 Java readInt()（大端）
# 比 ZIP magic（小端）→ EOCD not found。这类"字节序/边界"问题完全不需要
# 真机 —— 宿主上就能抓。本测试把解析逻辑（SigBlockReader，纯 stdlib）
# 与生产 Python 工具（extract-cert-fp.py）在【同一批构造夹具】上对拍，
# 任何一侧漂移立刻红。
#
# ==== 覆盖 ====
#   P1 v2 夹具 → 两侧指纹一致
#   P2 v3 夹具 → 两侧指纹一致
#   P3 v2+v3 双块（v3 在后）→ 一致（v3 优先）
#   P4 含前置无关 pair + ZIP comment 伪 EOCD 噪声 → 一致
#   P5 反向验证：改坏生产侧 SigBlockReader（v3 优先 → 谁后遍历谁赢）→ 必须红
#
# 依赖: javac（JDK 17+）、python3。不需要 android.jar / NDK / 真机。
set -euo pipefail

_HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
_SRC="$(cd "$_HERE/../src/com/nc/probe" && pwd)"
# probe-app/tests → probe-app → tests → uncheck → scripts（4 层 ../）
_ROOT="$(cd "$_HERE/../../../.." && pwd)"
EXTRACT="$_ROOT/guard/hash/extract-cert-fp.py"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); echo "  ✅ $1"; }
bad() { FAIL=$((FAIL+1)); echo "  ❌ $1" >&2; }

JDK_MAJOR="$(javac -version 2>&1 | sed -E 's/^javac ([0-9]+).*/\1/')"
[ -n "$JDK_MAJOR" ] && [ "$JDK_MAJOR" -ge 17 ] \
    || { echo "⚠️ 跳过：需要 JDK 17+（当前 $(javac -version 2>&1)）"; exit 0; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

echo "==> 编译 SigBlockReader + Driver（纯 stdlib，无 android 依赖）"
mkdir -p "$WORK/classes"
# ⚠️ 只编 SigBlockReader.java（不编 ProbeApp.java —— 它 import android.*，
#    宿主没有 android.jar。这正是把解析器抽成独立类的原因）。
javac -nowarn -d "$WORK/classes" \
      "$_SRC/SigBlockReader.java" "$_HERE/Driver.java" \
    || { echo "❌ javac 失败" >&2; exit 1; }

fp_of() { java -cp "$WORK/classes" Driver "$1" 2>/dev/null; }
py_of()  { python3 "$EXTRACT" "$1"; }

# 夹具构造复用 P0-3 测试的构造器（同一份真相源，不重复造轮子）
CONS="$_ROOT/guard/tests/test-extract-cert-fp.py"

echo "==> 对拍（Java 解析器 vs 生产 Python 工具）"

for CASE_ID in P1 P2 P3 P4 P5; do
    APK="$WORK/$CASE_ID.apk"
    python3 "$CONS" --emit "$CASE_ID" "$APK" >/dev/null 2>&1 || {
        bad "$CASE_ID 夹具构造失败"; continue; }
    [ -s "$APK" ] || { bad "$CASE_ID 夹具不存在"; continue; }
    J="$(fp_of "$APK")"
    P="$(py_of "$APK")"
    if [ -n "$J" ] && [ "$J" = "$P" ]; then
        ok "$CASE_ID 两侧指纹一致 (${J:0:16}…)"
    else
        bad "$CASE_ID 不一致: java=${J:-空} python=${P:-空}（python stderr: $(python3 "$EXTRACT" "$APK" 2>&1 >/dev/null | tail -1)）"
    fi
done

echo "==> 反向验证（AGENTS.md §2.2：改坏生产侧必须红）"
cp "$_SRC/SigBlockReader.java" "$WORK/SigBlockReader.java.bak"
# 破坏方式：把 "v3 优先" 改成 "v2 优先"（遇到 v2 就停）。
# P3=v2块在前，P5=v3块在前，两种顺序下都应取错证书 → 指纹变 → 红。
#
# ⚠️⚠️ 2026-11-28 实测踩过的大坑（本仓库"静默失败"家族的又一成员）：
#    破坏后【必须验证 sed 真的改到了】，跑完【必须验证源码真的恢复了】。
#    第一版两条都没做：某次 sed 模式没匹配（注释空格数不符）→ 静默跳过，
#    下一轮 cp "恢复"拷的其实是坏状态 → 之后连续多轮"对拍全红"，
#    排查半天才发现被测源码本身处于被破坏态。
sed -i 's/if (bid == V3_BLOCK_ID) break;    \/\* v3 优先 \*\//if (bid == V2_BLOCK_ID) break;/' "$_SRC/SigBlockReader.java"
if ! grep -q 'if (bid == V2_BLOCK_ID) break;' "$_SRC/SigBlockReader.java"; then
    cp "$WORK/SigBlockReader.java.bak" "$_SRC/SigBlockReader.java"
    bad "反向验证中止：sed 破坏没生效（源码模式不匹配）——已恢复，未做验证"
    echo; echo "=== 结果: $PASS 通过, $FAIL 失败 ==="; exit 1
fi
mkdir -p "$WORK/rev"
javac -nowarn -d "$WORK/rev" "$_SRC/SigBlockReader.java" "$_HERE/Driver.java" 2>/dev/null
for CASE_ID in P3 P5; do
    JB="$(java -cp "$WORK/rev" Driver "$WORK/$CASE_ID.apk" 2>/dev/null || true)"
    PB="$(py_of "$WORK/$CASE_ID.apk")"
    if [ -n "$JB" ] && [ "$JB" != "$PB" ]; then
        ok "反向验证：$CASE_ID 破坏后变红（java≠python），断言咬得住生产逻辑"
    else
        bad "反向验证失败：$CASE_ID 破坏后仍绿（java=${JB:-空}）——假断言"
    fi
done

# 恢复 + 双向验证（grep 三种形态：坏的不能在、好的必须在）
cp "$WORK/SigBlockReader.java.bak" "$_SRC/SigBlockReader.java"
if grep -qE 'if \(bid == V2_BLOCK_ID\) break;|if \(false\) break;' "$_SRC/SigBlockReader.java" \
   || ! grep -q 'if (bid == V3_BLOCK_ID) break;' "$_SRC/SigBlockReader.java"; then
    # 备份也救不回来时用 git 兜底（本文件入库 git）
    (cd "$_ROOT/../.." && git checkout -- \
        scripts/uncheck/tests/probe-app/src/com/nc/probe/SigBlockReader.java 2>/dev/null) || true
    if grep -qE 'if \(bid == V2_BLOCK_ID\) break;|if \(false\) break;' "$_SRC/SigBlockReader.java"; then
        bad "⛔ 生产源码未恢复！SigBlockReader.java 仍处于破坏态，手动检查: $_SRC"
        echo; echo "=== 结果: $PASS 通过, $FAIL 失败 ==="; exit 1
    fi
fi
ok "反向验证后源码已确认恢复（v3 优先在原位）"

echo
echo "=== 结果: $PASS 通过, $FAIL 失败 ==="
[ "$FAIL" -eq 0 ]