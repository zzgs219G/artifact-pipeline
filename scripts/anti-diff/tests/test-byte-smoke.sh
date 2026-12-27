#!/usr/bin/env bash
# test-byte-smoke.sh — anti-diff 的 dex 字节层冒烟（用真实样本 classes.dex）
#
# 验证：
#   ① anti-diff-dex.py 在真实 9.38MB classes.dex 上真的改了（C0/D/F/E/C+ 计数 > 0）
#   ② 有 rust-antidiff 时必须走 Rust 核心（默认优先）
#   ③ 产物通过 DexVerify（结构合法）且类/方法数不变（没丢类）
#   ④ 幂等：--no-d（D 为随机置换本身不幂等）第二次跑无改动、产物字节一致
#   ⑤ Rust 失败时自动回落 Java 桥，且 fallback 产物也过 DexVerify
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

SAMPLE="$ROOT/scripts/样本.apk"
[ -f "$SAMPLE" ] || { echo "❌ 缺样本: $SAMPLE"; exit 1; }
unzip -o -q "$SAMPLE" classes.dex -d "$WORK/dec"
[ -f "$WORK/dec/classes.dex" ] || { echo "❌ 样本里没有 classes.dex"; exit 1; }

# 编译测试用 CheckByteDex（DexVerify 在 dexpatcher.jar）
CP="$ROOT/tools/dexpatcher.jar:$ROOT/tools/kotlin-stdlib.jar:$ROOT/tools/smali-dexlib2.jar"
mkdir -p "$WORK/cls"
javac -cp "$CP" -d "$WORK/cls" "$HERE/CheckByteDex.java"
check_dex() {
    java -cp "$WORK/cls:$CP" CheckByteDex "$1"
}

BEFORE="$(check_dex "$WORK/dec/classes.dex")"
echo "  变换前: $BEFORE"
SIZE0=$(stat -c %s "$WORK/dec/classes.dex")

echo "== 第 1 次运行 =="
OUT1="$(python3 "$HERE/../anti-diff-dex.py" "$WORK/dec")"
echo "$OUT1"
if [ -x "$ROOT/scripts/anti-diff/rust-antidiff" ]; then
    echo "$OUT1" | grep -q 'anti-diff(rust)' || { echo '❌ 有 rust-antidiff 但没走 Rust（应优先 Rust）'; exit 1; }
fi
echo "$OUT1" | grep -qE 'C0=[1-9]' || { echo '❌ 变换 C0 未生效'; exit 1; }
echo "$OUT1" | grep -qE 'D=[1-9]'  || { echo '❌ 变换 D 未生效'; exit 1; }
echo "$OUT1" | grep -qE 'F=[1-9]'  || { echo '❌ 变换 F 未生效'; exit 1; }
echo "$OUT1" | grep -qE 'E=[1-9]'  || { echo '❌ 变换 E 未生效'; exit 1; }
echo "$OUT1" | grep -qE 'C\+=[1-9]' || { echo '❌ 变换 C+ 未生效'; exit 1; }

AFTER="$(check_dex "$WORK/dec/classes.dex")"
echo "  变换后: $AFTER"
echo "$AFTER" | grep -q '^VERIFY_OK ' || { echo '❌ DexVerify 失败'; exit 1; }
# 类数 / 方法数必须原样保留
b_cls=$(echo "$BEFORE" | sed -n 's/.*classes=\([0-9]*\).*/\1/p')
a_cls=$(echo "$AFTER"  | sed -n 's/.*classes=\([0-9]*\).*/\1/p')
b_m=$(echo "$BEFORE" | sed -n 's/.*methods=\([0-9]*\).*/\1/p')
a_m=$(echo "$AFTER"  | sed -n 's/.*methods=\([0-9]*\).*/\1/p')
[ "$b_cls" = "$a_cls" ] || { echo "❌ 类数变了: $b_cls -> $a_cls"; exit 1; }
[ "$b_m" = "$a_m" ] || { echo "❌ 方法数变了: $b_m -> $a_m"; exit 1; }
SIZE1=$(stat -c %s "$WORK/dec/classes.dex")
[ "$SIZE0" != "$SIZE1" ] || { echo '❌ 产物大小没变（没改到 dex？）'; exit 1; }
# F 改写会让 MUL_INT_LIT8 数量上升
b_mul=$(echo "$BEFORE" | sed -n 's/.*mulLit8=\([0-9]*\).*/\1/p')
a_mul=$(echo "$AFTER"  | sed -n 's/.*mulLit8=\([0-9]*\).*/\1/p')
[ "$a_mul" -gt "$b_mul" ] || { echo "❌ mul-int/lit8 没增加: $b_mul -> $a_mul"; exit 1; }

echo "== 幂等验证（--no-d --no-e：字节层 D/E 均不幂等，C0/F/C+ 幂等）=="
# 用原始未处理 dex 重跑 --no-d --no-e 两次，保证第二次真的零改动
mkdir -p "$WORK/idem"
unzip -o -q "$SAMPLE" classes.dex -d "$WORK/idem"
python3 "$HERE/../anti-diff-dex.py" "$WORK/idem" --no-d --no-e >/dev/null
H1=$(sha256sum "$WORK/idem/classes.dex" | awk '{print $1}')
OUT2="$(python3 "$HERE/../anti-diff-dex.py" "$WORK/idem" --no-d --no-e)"
echo "$OUT2"
echo "$OUT2" | grep -q 'C0=0 D=0 F=0 E=0 C+=0' || { echo '❌ 第二次运行仍有改动（不幂等）'; exit 1; }
H2=$(sha256sum "$WORK/idem/classes.dex" | awk '{print $1}')
[ "$H1" = "$H2" ] || { echo "❌ 第二次运行产物字节变了: $H1 != $H2"; exit 1; }

echo "== Rust 失败时自动回落 Java 桥（兼容/兜底路径）=="
mkdir -p "$WORK/fallback"
unzip -o -q "$SAMPLE" classes.dex -d "$WORK/fallback"
FALSE_BIN="/bin/false"
OUTF="$(ANTIDIFF_RUST_BIN="$FALSE_BIN" python3 "$HERE/../anti-diff-dex.py" "$WORK/fallback" 2>&1)"
echo "$OUTF"
echo "$OUTF" | grep -q '回落 Java 桥' || { echo '❌ Rust 失败未回落 Java'; exit 1; }
echo "$OUTF" | grep -q 'anti-diff(byte)' || { echo '❌ 回落路径没跑 Java 桥'; exit 1; }
check_dex "$WORK/fallback/classes.dex" | grep -q '^VERIFY_OK ' || { echo '❌ Java fallback 产物 DexVerify 失败'; exit 1; }

echo "✅ anti-diff 字节层冒烟通过"
