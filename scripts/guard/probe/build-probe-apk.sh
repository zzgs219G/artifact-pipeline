#!/usr/bin/env bash
# build-probe-apk.sh — 把探针模块 + 测试壳打成可安装 APK（真机对拍用）
#
# 产物: scripts/guard/probe/out/probe-harness.apk（已签名，debug 测试 key）
# 预期指纹写入 APK assets/expected.txt（cert/key 均 SHA-256 大写 hex）
set -euo pipefail
_HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
_ROOT="$(cd "$_HERE/../../.." && pwd)"
D8_JAR="$_ROOT/scripts/string-enc/tools/d8.jar"
OUT_DIR="${1:-$_HERE/out}"
OUT_APK="$OUT_DIR/probe-harness.apk"
KEYSTORE="$OUT_DIR/probe-harness.keystore"
ANDROID_JAR="${ANDROID_JAR:-$HOME/android-sdk/platforms/android-37/android.jar}"
AAPT2="${PROBE_AAPT2:-$HOME/android-sdk-tools-static-aarch64/build-tools/aapt2}"
APKSIGNER="${APKSIGNER:-$(command -v apksigner || true)}"
ZIPALIGN="${ZIPALIGN:-$HOME/android-sdk-tools-static-aarch64/build-tools/zipalign}"
for f in "$D8_JAR" "$ANDROID_JAR" "$AAPT2" "$APKSIGNER" "$ZIPALIGN"; do
  [[ -e "$f" ]] || { echo "❌ 缺依赖: $f" >&2; exit 1; }
done
mkdir -p "$OUT_DIR"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
if [[ ! -f "$KEYSTORE" ]]; then
  keytool -genkeypair -keystore "$KEYSTORE" -storepass android -keypass android \
    -alias probe -keyalg RSA -keysize 2048 -validity 10000 \
    -dname "CN=NCProbe,O=Test,C=CN" >/dev/null 2>&1
fi
keytool -exportcert -alias probe -keystore "$KEYSTORE" -storepass android -file "$WORK/cert.der" >/dev/null 2>&1
CERT_FP="$(sha256sum "$WORK/cert.der" | awk '{print toupper($1)}')"
KEY_FP="$(openssl x509 -inform DER -in "$WORK/cert.der" -pubkey -noout \
  | openssl pkey -pubin -outform DER | sha256sum | awk '{print toupper($1)}')"
mkdir -p "$WORK/assets" "$WORK/res" "$WORK/classes" "$WORK/dex"
printf 'cert=%s\nkey=%s\n' "$CERT_FP" "$KEY_FP" > "$WORK/assets/expected.txt"
cp -r "$_HERE/tests/harness/res/." "$WORK/res/"
javac -nowarn -cp "$ANDROID_JAR" -d "$WORK/classes" \
  $(find "$_HERE/src" "$_HERE/tests/harness/src" -name '*.java' | sort)
java -cp "$D8_JAR" com.android.tools.r8.D8 --release --min-api 26 \
  --lib "$ANDROID_JAR" --output "$WORK/dex" $(find "$WORK/classes" -name '*.class' | sort)
"$AAPT2" compile --dir "$WORK/res" -o "$WORK/res.zip"
"$AAPT2" link -o "$WORK/base.apk" -I "$ANDROID_JAR" \
  --manifest "$_HERE/tests/harness/AndroidManifest.xml" \
  -A "$WORK/assets" --min-sdk-version 26 --target-sdk-version 34 \
  --version-code 2 --version-name 1.1 "$WORK/res.zip"
python3 - "$WORK/base.apk" "$WORK/dex/classes.dex" "$WORK/unsigned.apk" <<'PY'
import sys, zipfile
base, dex, out = sys.argv[1:4]
with zipfile.ZipFile(base) as zin, zipfile.ZipFile(out, 'w', allowZip64=True) as zout:
    for item in zin.infolist():
        zout.writestr(item, zin.read(item.filename))
    zi = zipfile.ZipInfo('classes.dex')
    # classes.dex 用 DEFLATED：ART 支持压缩 dex，能显著减小测试 APK 体积
    zi.compress_type = zipfile.ZIP_DEFLATED
    with open(dex, 'rb') as f:
        zout.writestr(zi, f.read())
PY
"$ZIPALIGN" -f -p 4 "$WORK/unsigned.apk" "$WORK/aligned.apk" >/dev/null
"$APKSIGNER" sign --ks "$KEYSTORE" --ks-pass pass:android --key-pass pass:android \
  --ks-key-alias probe --v1-signing-enabled true --v2-signing-enabled true \
  --v3-signing-enabled true --out "$OUT_APK" "$WORK/aligned.apk" >/dev/null
# 自检：v1/v2/v3 必须都真验过（--min-sdk-version 23 才会验 v1；
# manifest minSdk=26 时 apksigner verify 默认跳过 v1，容易误以为 v1 不存在）
VERIFY_OUT="$("$APKSIGNER" verify --verbose --min-sdk-version 23 "$OUT_APK" 2>&1 || true)"
for scheme in "v1 scheme" "v2 scheme" "v3 scheme"; do
  if ! printf '%s\n' "$VERIFY_OUT" | grep -q "Verified using $scheme.*: true"; then
    echo "❌ 探针包签名方案缺失: $scheme" >&2
    printf '%s\n' "$VERIFY_OUT" >&2
    exit 1
  fi
done
echo "✅ $OUT_APK"
echo "   cert=$CERT_FP"
echo "   key=$KEY_FP"
