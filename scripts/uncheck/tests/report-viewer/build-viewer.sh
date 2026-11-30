#!/usr/bin/env bash
# build-viewer.sh — 编译红绿测试报告查看器（与 build-probe.sh 同一条链）。
#
# 用法: build-viewer.sh <输出.apk>
# 依赖同 build-probe.sh：javac / d8.jar / android.jar / aarch64 原生 aapt2。
#
# 与 build-probe.sh 的唯一差别：本 App 不需要 zip/AXML 解析类，
# 纯 UI（代码构建布局，无 res 资源）。aapt2 link 仍需 res 目录存在
# （本脚本自带最小 strings.xml）。
set -euo pipefail

_HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
_ROOT="$(cd "$_HERE/../../../.." && pwd)"          # report-viewer → tests → uncheck → scripts → 仓库根
D8_JAR="${_ROOT}/scripts/string-enc/tools/d8.jar"

OUT="${1:-}"
[ -n "$OUT" ] || { echo "用法: $0 <输出.apk>" >&2; exit 1; }

SRC_DIR="$_HERE/src"
MANIFEST="$_HERE/AndroidManifest.xml"

ANDROID_JAR="${PROBE_ANDROID_JAR:-}"
if [ -z "$ANDROID_JAR" ]; then
    for cand in \
        "$HOME/android-sdk/platforms/android-37/android.jar" \
        "$HOME/android-sdk/platforms/android-36/android.jar" \
        "$HOME/tmp/toolchain/android-all.jar" \
        "${ANDROID_HOME:-$HOME/android-sdk}/platforms/android-37/android.jar"; do
        [ -f "$cand" ] && { ANDROID_JAR="$cand"; break; }
    done
fi

AAPT2="${PROBE_AAPT2:-}"
if [ -z "$AAPT2" ]; then
    for cand in \
        "$HOME/android-sdk-tools-static-aarch64/build-tools/aapt2" \
        "$HOME/android-sdk/build-tools/37.0.0/aapt2" \
        "$(command -v aapt2 2>/dev/null || true)"; do
        [ -n "$cand" ] && [ -x "$cand" ] && { AAPT2="$cand"; break; }
    done
fi

for f in "$D8_JAR" "$ANDROID_JAR" "$MANIFEST"; do
    [ -f "$f" ] || { echo "❌ 缺依赖: $f（PROBE_ANDROID_JAR / PROBE_AAPT2 可覆盖）" >&2; exit 1; }
done
[ -n "$AAPT2" ] || { echo "❌ 找不到可用的 aapt2（设 PROBE_AAPT2 指定）" >&2; exit 1; }
"$AAPT2" version >/dev/null 2>&1 \
    || { echo "❌ aapt2 不可执行: $AAPT2（架构不匹配？Termux 用 aarch64 原生版）" >&2; exit 1; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

echo "==> javac (android.jar = $ANDROID_JAR)"
mkdir -p "$WORK/classes"
javac -source 8 -target 8 -nowarn -encoding UTF-8 \
      -bootclasspath "$ANDROID_JAR" -cp "$ANDROID_JAR" \
      -d "$WORK/classes" \
      "$SRC_DIR"/com/nc/report/*.java 2>&1 \
  | grep -vE "^注|^Note|bootstrap class path|obsolete|Xlint|warning" || true
[ -f "$WORK/classes/com/nc/report/MainActivity.class" ] \
    || { echo "❌ javac 未产出 MainActivity.class" >&2; exit 1; }

echo "==> d8 (min-api 21)"
mkdir -p "$WORK/dex"
find "$WORK/classes" -name '*.class' -print0 | xargs -0 \
    java -cp "$D8_JAR" com.android.tools.r8.D8 --release --min-api 21 \
         --lib "$ANDROID_JAR" \
         --output "$WORK/dex"
[ -f "$WORK/dex/classes.dex" ] || { echo "❌ d8 未产出 classes.dex" >&2; exit 1; }

echo "==> aapt2 compile/link (aapt2 = $AAPT2)"
mkdir -p "$WORK/res/values"
cat > "$WORK/res/values/strings.xml" <<'XML'
<?xml version="1.0" encoding="utf-8"?>
<resources><string name="app_name">红绿报告</string></resources>
XML
"$AAPT2" compile --dir "$WORK/res" -o "$WORK/resources.zip"
"$AAPT2" link -o "$WORK/base.apk" -I "$ANDROID_JAR" \
      --manifest "$MANIFEST" \
      --min-sdk-version 21 --target-sdk-version 34 \
      --version-code 1 --version-name 1.0 \
      "$WORK/resources.zip"
[ -s "$WORK/base.apk" ] || { echo "❌ aapt2 link 未产出 base.apk" >&2; exit 1; }

echo "==> 组装 dex → 未签名 APK"
mkdir -p "$(dirname "$OUT")"
python3 - "$WORK/base.apk" "$WORK/dex/classes.dex" "$OUT" <<'PY'
import sys, zipfile
base, dex, out = sys.argv[1], sys.argv[2], sys.argv[3]
# ⚠️ 缩进纪律同 build-probe.sh：assert 们在 with 块内（顶格 = 引用已关闭对象）
with zipfile.ZipFile(base) as zin, \
     zipfile.ZipFile(out, 'w', allowZip64=True) as zout:
    for item in zin.infolist():
        zout.writestr(item, zin.read(item.filename))
    di = zipfile.ZipInfo('classes.dex')
    di.compress_type = zipfile.ZIP_STORED
    with open(dex, 'rb') as f:
        zout.writestr(di, f.read())
PY
[ -s "$OUT" ] || { echo "❌ 组装未产出 $OUT" >&2; exit 1; }

python3 - "$OUT" <<'PY'
import sys, zipfile
p = sys.argv[1]
with zipfile.ZipFile(p) as z:
    names = z.namelist()
    assert 'classes.dex' in names, f"产物缺 classes.dex: {names[:10]}"
    assert z.read('AndroidManifest.xml')[:4] == b'\x03\x00\x08\x00', "Manifest 非二进制 AXML"
    assert z.read('classes.dex')[:4] == b'dex\n', "classes.dex magic 非法"
    print(f"✅ 查看器 APK 产出: {p}（{len(names)} 条目）")
PY