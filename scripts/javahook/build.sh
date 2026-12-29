#!/usr/bin/env bash
# build.sh — 编译 javahook.paylaod 的 Java 部分（javac → d8 → payload/javahook.dex）
#
# 独立模块，与 scripts/uncheck 无关，不碰 uncheck 的四个载荷文件。
# 依赖：javac / d8（仓库自带 scripts/string-enc/tools/d8.jar）/ android.jar
set -euo pipefail

_HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
_ROOT="$(cd "$_HERE/../.." && pwd)"          # javahook → scripts → repo root
OUT_DIR="${1:-$_HERE/payload}"
D8_JAR="${JAVAHOOK_D8:-$_ROOT/scripts/string-enc/tools/d8.jar}"

ANDROID_JAR="${JAVAHOOK_ANDROID_JAR:-}"
if [ -z "$ANDROID_JAR" ]; then
  for cand in \
    "$HOME/android-sdk/platforms/android-37/android.jar" \
    "$HOME/android-sdk/platforms/android-36/android.jar" \
    "${ANDROID_HOME:-$HOME/android-sdk}/platforms/android-37/android.jar" \
    "${ANDROID_HOME:-$HOME/android-sdk}/platforms/android-36/android.jar"
  do
    [ -f "$cand" ] && { ANDROID_JAR="$cand"; break; }
  done
fi
[ -f "$D8_JAR" ] || { echo "❌ 缺 d8.jar: $D8_JAR" >&2; exit 1; }
[ -n "$ANDROID_JAR" ] && [ -f "$ANDROID_JAR" ] \
  || { echo "❌ 找不到 android.jar，设 JAVAHOOK_ANDROID_JAR=<path>" >&2; exit 1; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/classes" "$WORK/dex" "$OUT_DIR"

echo "==> javac (android.jar = $ANDROID_JAR)"
if ! javac -source 8 -target 8 -encoding UTF-8 \
  -bootclasspath "$ANDROID_JAR" -classpath "$ANDROID_JAR" \
  -d "$WORK/classes" "$_HERE"/src/com/nc/javahook/*.java > "$WORK/javac.log" 2>&1; then
  cat "$WORK/javac.log" >&2
  echo "❌ javac 失败" >&2
  exit 1
fi
grep -vE "^注|^Note|bootstrap class path|obsolete|Xlint" "$WORK/javac.log" || true

for c in HookEngine MethodHooker; do
  [ -f "$WORK/classes/com/nc/javahook/$c.class" ] \
    || { echo "❌ javac 未产出 $c.class" >&2; exit 1; }
done

echo "==> d8 (min-api 21)"
java -cp "$D8_JAR" com.android.tools.r8.D8 --release --min-api 21 \
  --output "$WORK/dex" $(find "$WORK/classes" -name '*.class' | sort)
dex=$(find "$WORK/dex" -name 'classes*.dex' | head -1)
[ -f "$dex" ] || { echo "❌ d8 未产出 dex" >&2; exit 1; }
cp "$dex" "$OUT_DIR/javahook.dex"
raw=$(head -c4 "$OUT_DIR/javahook.dex")
[ "$raw" = "$(printf 'dex\n')" ] || { echo "❌ javahook.dex magic 非法" >&2; exit 1; }
echo "✅ $OUT_DIR/javahook.dex ($(stat -c%s "$OUT_DIR/javahook.dex") B)"
