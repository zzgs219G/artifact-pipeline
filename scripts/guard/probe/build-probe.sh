#!/usr/bin/env bash
# build-probe.sh — 23 项运行时完整性/签名探针编译链
#   src/com/nc/probe/*.java → javac → d8 → out/probe.dex
#
# 源码全部是本项目自己写的 Java（ProbeEngine/ProbeUtil/ProbeResult/
# SignChecks/EnvChecks/ProcessChecks/ProbeIsolatedService）。
#
# 用法: bash scripts/guard/probe/build-probe.sh [输出目录]
# 依赖: javac / java / scripts/string-enc/tools/d8.jar / android.jar
set -euo pipefail

_HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
_ROOT="$(cd "$_HERE/../../.." && pwd)"
D8_JAR="$_ROOT/scripts/string-enc/tools/d8.jar"
OUT_DIR="${1:-$_HERE/out}"

if [[ -z "${ANDROID_JAR:-}" ]]; then
    _cands=()
    shopt -s nullglob
    _cands+=("$HOME"/.gradle/caches/*/transforms/*/transformed/android.jar)
    _cands+=("$HOME"/android-sdk/platforms/android-*/android.jar)
    [[ -n "${ANDROID_HOME:-}" ]] && _cands+=("$ANDROID_HOME"/platforms/android-*/android.jar)
    [[ -n "${ANDROID_SDK_ROOT:-}" ]] && _cands+=("$ANDROID_SDK_ROOT"/platforms/android-*/android.jar)
    shopt -u nullglob
    for _c in "${_cands[@]+"${_cands[@]}"}"; do
        [[ -f "$_c" ]] || continue
        _list="$(unzip -l "$_c" 2>/dev/null || true)"
        if [[ "$_list" == *"android/content/Context.class"* ]]; then
            ANDROID_JAR="$_c"; break
        fi
    done
fi
for f in "$D8_JAR" "${ANDROID_JAR:-}"; do
    [[ -f "$f" ]] || { echo "❌ 缺依赖: ${f:-<ANDROID_JAR 未找到>}" >&2; exit 1; }
done
echo "▶ android.jar: $ANDROID_JAR"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/stub-classes" "$WORK/classes" "$WORK/dex" "$OUT_DIR"

echo "==> stub javac (compileOnly sun.misc.Unsafe / dalvik.system.VMRuntime)"
javac -nowarn -d "$WORK/stub-classes" \
    $(find "$_HERE/stubs" -name '*.java' | sort)

echo "==> javac"
javac -nowarn -cp "$ANDROID_JAR:$WORK/stub-classes" -d "$WORK/classes" \
    $(find "$_HERE/src" -name '*.java' | sort)
echo "✔ javac 通过"

echo "==> d8"
java -cp "$D8_JAR" com.android.tools.r8.D8 --release --min-api 26 \
     --lib "$ANDROID_JAR" --output "$WORK/dex" \
     $(find "$WORK/classes" -name '*.class' | sort)
cp "$WORK/dex/classes.dex" "$OUT_DIR/probe.dex"
echo "✅ 23 项探针产物: $OUT_DIR/probe.dex ($(stat -c%s "$OUT_DIR/probe.dex") B)"
