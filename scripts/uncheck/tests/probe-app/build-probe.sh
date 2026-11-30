#!/usr/bin/env bash
# build-probe.sh — 编译 uncheck 红绿测试探针 App（javac → d8 → apktool 打包）
#
# 用法: build-probe.sh [输出.apk]
#   不传参数 → 打印用法。
# 产物: 未签名的 probe APK（调用方负责 zipalign + apksigner）。
#
# 链条（与 AGENTS.md §2.0「改 Java 不改 smali」同构）:
#   src/com/nc/probe/*.java
#     → javac → d8 → classes.dex
#     → 塞进 zip → apktool d 得 smali       （baksmali 只吃 apk/dex 容器）
#     → 组装 Manifest + smali → apktool b → 未签名 APK
#
# 依赖（缺任何一项明确报错，不静默假绿）:
#   javac / scripts/string-enc/tools/d8.jar / tools/apktool.jar / android.jar
#   android.jar 查找顺序: $PROBE_ANDROID_JAR → ~/android-sdk/platforms/android-{37,36}
set -euo pipefail

_HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
_ROOT="$(cd "$_HERE/../../../.." && pwd)"          # probe-app → tests → uncheck → scripts → 仓库根
APKTOOL="${_ROOT}/tools/apktool.jar"
D8_JAR="${_ROOT}/scripts/string-enc/tools/d8.jar"

OUT="${1:-}"
if [ -z "$OUT" ]; then
    echo "用法: $0 <输出.apk>" >&2
    exit 1
fi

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

for f in "$APKTOOL" "$D8_JAR" "$ANDROID_JAR" "$MANIFEST"; do
    [ -f "$f" ] || { echo "❌ 缺依赖: $f（设 PROBE_ANDROID_JAR 指定 android.jar）" >&2; exit 1; }
done

JDK_MAJOR="$(javac -version 2>&1 | sed -E 's/^javac ([0-9]+).*/\1/')"
if [ -z "$JDK_MAJOR" ] || [ "$JDK_MAJOR" -lt 17 ]; then
    echo "❌ 需要 JDK 17+（uncheck/payload/build.sh 同要求），当前: $(javac -version 2>&1)" >&2
    exit 1
fi

# aapt2 查找顺序。Termux 上 apktool.jar 自带的 aapt2 是 x86_64 二进制、
# arm64 跑不了（exit 2），必须用 aarch64 原生版 —— run.py 注释里
# "apktool b 在非 x86 环境经常跑不起来"说的就是这件事。
AAPT2="${PROBE_AAPT2:-}"
if [ -z "$AAPT2" ]; then
    for cand in \
        "$HOME/android-sdk-tools-static-aarch64/build-tools/aapt2" \
        "$HOME/android-sdk/build-tools/37.0.0/aapt2" \
        "$(command -v aapt2 2>/dev/null || true)"; do
        [ -n "$cand" ] && [ -x "$cand" ] && { AAPT2="$cand"; break; }
    done
fi
[ -n "$AAPT2" ] || { echo "❌ 找不到可用的 aapt2（设 PROBE_AAPT2 指定）" >&2; exit 1; }
"$AAPT2" version >/dev/null 2>&1 \
    || { echo "❌ aapt2 不可执行: $AAPT2（架构不匹配？Termux 用 aarch64 原生版）" >&2; exit 1; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

echo "==> javac (android.jar = $ANDROID_JAR)"
mkdir -p "$WORK/classes"
# -source/-target 8：探针 App 不需要新语法，dex 兼容性优先（min-api 21）
javac -source 8 -target 8 -nowarn -encoding UTF-8 \
      -bootclasspath "$ANDROID_JAR" -cp "$ANDROID_JAR" \
      -d "$WORK/classes" \
      "$SRC_DIR"/com/nc/probe/*.java 2>&1 \
  | grep -vE "^注|^Note|bootstrap class path|obsolete|Xlint|warning" || true

N_CLASS="$(find "$WORK/classes" -name '*.class' | wc -l)"
[ "$N_CLASS" -ge 2 ] || { echo "❌ javac 产出异常（期望 ≥2 个 class，实得 $N_CLASS）" >&2; exit 1; }

echo "==> d8 (min-api 21)"
mkdir -p "$WORK/dex"
# --lib 必须传 android.jar：d8 的 desugaring 要解析 android.app.Activity/
# Application 的继承关系，缺了会出 warning 且接口方法 desugar 不完整
find "$WORK/classes" -name '*.class' -print0 | xargs -0 \
    java -cp "$D8_JAR" com.android.tools.r8.D8 --release --min-api 21 \
         --lib "$ANDROID_JAR" \
         --output "$WORK/dex"
[ -f "$WORK/dex/classes.dex" ] || { echo "❌ d8 未产出 classes.dex" >&2; exit 1; }

# ── 打包：aapt2 link + zip 追加 dex ────────────────────────────────
# 为什么不用 apktool b：Termux arm64 上 apktool.jar 内置的 aapt2 是
# x86_64 二进制，跑不起来（BrutException exit 2）。这里直接用 aarch64
# 原生 aapt2 编 Manifest/资源，再手工往 zip 追加 classes.dex。
echo "==> aapt2 compile/link (aapt2 = $AAPT2)"
mkdir -p "$WORK/res/values"
cat > "$WORK/res/values/strings.xml" <<'XML'
<?xml version="1.0" encoding="utf-8"?>
<resources><string name="app_name">Probe</string></resources>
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
with zipfile.ZipFile(base) as zin, \
     zipfile.ZipFile(out, 'w', allowZip64=True) as zout:
    for item in zin.infolist():
        # 条目原样拷贝（含 resources.arsc 的压缩形态）
        zout.writestr(item, zin.read(item.filename))
    # classes.dex 用 STORED：zipalign 后再 DE<F>late 是标准顺序，
    # 先 STORE 让 zipalign 的对齐判定简单可靠（apktool 产物同形态）
    import os
    di = zipfile.ZipInfo('classes.dex')
    di.compress_type = zipfile.ZIP_STORED
    with open(dex, 'rb') as f:
        zout.writestr(di, f.read())
PY
[ -s "$OUT" ] || { echo "❌ 组装未产出 $OUT" >&2; exit 1; }

# 自检：合法 ZIP + dex + 二进制 Manifest（头 4 字节 03 00 08 00）
# ⚠️ 缩进纪律：assert 们必须在 with 块内 —— 顶格 = with 只含 namelist 一行，
# 后续 z.read 引用已关闭的 ZipFile（"Attempt to use ZIP archive that was
# already closed"，2026-11-28 本脚本实测踩过，报错行号 <stdin> line 7）。
python3 - "$OUT" <<'PY'
import sys, zipfile
p = sys.argv[1]
with zipfile.ZipFile(p) as z:
    names = z.namelist()
    assert 'classes.dex' in names, f"产物缺 classes.dex: {names[:10]}"
    assert 'AndroidManifest.xml' in names, f"产物缺 Manifest: {names[:10]}"
    head = z.read('AndroidManifest.xml')[:4]
    assert head == b'\x03\x00\x08\x00', f"Manifest 不是二进制 AXML: {head.hex()}"
    assert z.read('classes.dex')[:4] == b'dex\n', "classes.dex magic 非法"
    assert z.testzip() is None, "ZIP 结构损坏"
    print(f"✅ 探针 APK 产出: {p}（{len(names)} 条目，AXML 头 03000800）")
PY