#!/usr/bin/env bash
# build-probe-apk.sh — 把探针模块 + 测试壳打成可安装 APK（真机对拍用）
#
# 产物: scripts/guard/probe/out/probe-harness.apk（已签名，默认用 jian_box 的「熠小夕」keystore）
# 预期指纹写入 APK assets/expected.txt（cert/key 均 SHA-256 大写 hex）
#
# 签名默认取 ~/克隆仓库x/jian_box/release.properties（storeFile/keyAlias/密码）与
# 同目录 keystore；可用环境变量覆盖：PROBE_KEYSTORE / PROBE_KEY_ALIAS /
# PROBE_STORE_PASS / PROBE_KEY_PASS / JIAN_BOX_DIR。
set -euo pipefail
_HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
_ROOT="$(cd "$_HERE/../../.." && pwd)"
D8_JAR="$_ROOT/scripts/string-enc/tools/d8.jar"
OUT_DIR="${1:-$_HERE/out}"
OUT_APK="$OUT_DIR/probe-harness.apk"
ANDROID_JAR="${ANDROID_JAR:-}"
if [[ -z "$ANDROID_JAR" ]]; then
  shopt -s nullglob
  _cands=("${ANDROID_HOME:-}"/platforms/android-*/android.jar
          "${ANDROID_SDK_ROOT:-}"/platforms/android-*/android.jar
          "$HOME"/android-sdk/platforms/android-37/android.jar
          "$HOME"/android-sdk/platforms/android-*/android.jar)
  shopt -u nullglob
  for _c in "${_cands[@]+"${_cands[@]}"}"; do
    [[ -f "$_c" ]] || continue
    ANDROID_JAR="$_c"; break
  done
fi
AAPT2="${PROBE_AAPT2:-}"
if [[ -z "$AAPT2" ]]; then
  AAPT2="$(command -v aapt2 || true)"
  if [[ -z "$AAPT2" ]]; then
    shopt -s nullglob
    _a=("${ANDROID_HOME:-}"/build-tools/*/aapt2
        "${ANDROID_SDK_ROOT:-}"/build-tools/*/aapt2
        "$HOME/android-sdk-tools-static-aarch64/build-tools/aapt2")
    shopt -u nullglob
    for _c in "${_a[@]+"${_a[@]}"}"; do [[ -x "$_c" ]] && { AAPT2="$_c"; break; }; done
  fi
fi
ZIPALIGN="${ZIPALIGN:-}"
if [[ -z "$ZIPALIGN" ]]; then
  ZIPALIGN="$(command -v zipalign || true)"
  if [[ -z "$ZIPALIGN" ]]; then
    shopt -s nullglob
    _z=("${ANDROID_HOME:-}"/build-tools/*/zipalign
        "${ANDROID_SDK_ROOT:-}"/build-tools/*/zipalign
        "$HOME/android-sdk-tools-static-aarch64/build-tools/zipalign")
    shopt -u nullglob
    for _c in "${_z[@]+"${_z[@]}"}"; do [[ -x "$_c" ]] && { ZIPALIGN="$_c"; break; }; done
  fi
fi
APKSIGNER="${APKSIGNER:-}"
if [[ -z "$APKSIGNER" ]]; then
  APKSIGNER="$(command -v apksigner || true)"
  if [[ -z "$APKSIGNER" ]]; then
    shopt -s nullglob
    _s=("${ANDROID_HOME:-}"/build-tools/*/apksigner
        "${ANDROID_SDK_ROOT:-}"/build-tools/*/apksigner
        "$HOME"/android-sdk-tools-static-aarch64/build-tools/apksigner)
    shopt -u nullglob
    for _c in "${_s[@]+"${_s[@]}"}"; do [[ -x "$_c" ]] && { APKSIGNER="$_c"; break; }; done
  fi
fi
for f in "$D8_JAR" "${ANDROID_JAR:-}" "${AAPT2:-}" "${APKSIGNER:-}" "${ZIPALIGN:-}"; do
  [[ -n "$f" && -e "$f" ]] || { echo "❌ 缺依赖: ${f:-<未找到>}" >&2; exit 1; }
done
for t in javac java keytool openssl python3; do
  command -v "$t" >/dev/null 2>&1 || { echo "❌ 缺依赖命令: $t" >&2; exit 1; }
done
mkdir -p "$OUT_DIR"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT

# ── 签名配置：默认 jian_box 的「熠小夕」keystore ──────────────────────
JIAN_BOX_DIR="${JIAN_BOX_DIR:-$HOME/克隆仓库x/jian_box}"
if [[ -n "${PROBE_KEYSTORE:-}" ]]; then
  KEYSTORE="$PROBE_KEYSTORE"
  KEY_ALIAS="${PROBE_KEY_ALIAS:-熠小夕}"
  STORE_PASS="${PROBE_STORE_PASS:-}"
  KEY_PASS="${PROBE_KEY_PASS:-$STORE_PASS}"
else
  PROPS="$JIAN_BOX_DIR/release.properties"
  [[ -f "$PROPS" ]] || {
    echo "❌ 找不到 $PROPS（默认使用 jian_box 签名）；可用 PROBE_KEYSTORE 等环境变量指定" >&2
    exit 1
  }
  read_prop() {
    python3 - "$PROPS" "$1" <<'PY'
import sys
want, val = sys.argv[2], ''
for line in open(sys.argv[1], encoding='utf-8'):
    s = line.strip()
    if not s or s.startswith('#') or '=' not in s:
        continue
    k, v = s.split('=', 1)
    if k.strip() == want:
        val = v.strip()
sys.stdout.write(val)
PY
  }
  STORE_FILE="$(read_prop storeFile)"
  KEYSTORE="$JIAN_BOX_DIR/$STORE_FILE"
  KEY_ALIAS="${PROBE_KEY_ALIAS:-$(read_prop keyAlias)}"
  STORE_PASS="${PROBE_STORE_PASS:-$(read_prop storePassword)}"
  KEY_PASS="${PROBE_KEY_PASS:-$(read_prop keyPassword)}"
fi
[[ -f "$KEYSTORE" ]] || { echo "❌ 签名 keystore 不存在: $KEYSTORE" >&2; exit 1; }
[[ -n "$KEY_ALIAS" && -n "$STORE_PASS" ]] || {
  echo "❌ 签名配置不完整（keystore/alias/password）: $KEYSTORE" >&2
  exit 1
}
echo "🔑 签名证书: $KEYSTORE（alias=$KEY_ALIAS）"
keytool -exportcert -alias "$KEY_ALIAS" -keystore "$KEYSTORE" -storepass "$STORE_PASS" \
  -file "$WORK/cert.der" >/dev/null 2>&1 || {
  echo "❌ 导出签名证书失败（keystore/alias/密码不匹配？）: $KEYSTORE" >&2
  exit 1
}
CERT_FP="$(sha256sum "$WORK/cert.der" | awk '{print toupper($1)}')"
KEY_FP="$(openssl x509 -inform DER -in "$WORK/cert.der" -pubkey -noout \
  | openssl pkey -pubin -outform DER | sha256sum | awk '{print toupper($1)}')"
mkdir -p "$WORK/assets" "$WORK/res" "$WORK/classes" "$WORK/dex" "$WORK/stub-classes"
printf 'cert=%s\nkey=%s\n' "$CERT_FP" "$KEY_FP" > "$WORK/assets/expected.txt"
cp -r "$_HERE/tests/harness/res/." "$WORK/res/"
javac -nowarn -d "$WORK/stub-classes" \
  $(find "$_HERE/stubs" -name '*.java' | sort)
javac -nowarn -cp "$ANDROID_JAR:$WORK/stub-classes" -d "$WORK/classes" \
  $(find "$_HERE/src" "$_HERE/tests/harness/src" -name '*.java' | sort)
java -cp "$D8_JAR" com.android.tools.r8.D8 --release --min-api 26 \
  --lib "$ANDROID_JAR" --output "$WORK/dex" $(find "$WORK/classes" -name '*.class' | sort)
"$AAPT2" compile --dir "$WORK/res" -o "$WORK/res.zip"
"$AAPT2" link -o "$WORK/base.apk" -I "$ANDROID_JAR" \
  --manifest "$_HERE/tests/harness/AndroidManifest.xml" \
  -A "$WORK/assets" --min-sdk-version 26 --target-sdk-version "${PROBE_TARGET_SDK:-34}" \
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
"$APKSIGNER" sign --ks "$KEYSTORE" --ks-pass "pass:$STORE_PASS" --key-pass "pass:$KEY_PASS" \
  --ks-key-alias "$KEY_ALIAS" --v1-signing-enabled true --v2-signing-enabled true \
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
