#!/usr/bin/env bash
# build-demo.sh — 给样本 APK 注入 javahook 的最小可运行示例
#
# 默认样本：scripts/样本.apk（简盒旧版 R8 构建，启动时弹「需要存储权限」授权弹窗）
# 演示规则：hook android.os.Environment.isExternalStorageManager() 恒返回 true
#           → 样本的授权弹窗判断认为已有权限 → 主界面不再弹授权弹窗
#
# 用法：
#   bash scripts/javahook/demo/build-demo.sh [样本.apk] [输出.apk]
#
# 说明：需要 javac/java/d8（仓库自带）、unzip/zip 工具、zipalign、apksigner、keytool。
# 产物用临时测试证书签名（不是原版签名），安装前需先卸载原包。
set -euo pipefail

_HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
_MOD="$(cd "$_HERE/.." && pwd)"
_ROOT="$(cd "$_MOD/../.." && pwd)"
SAMPLE="${1:-$_ROOT/scripts/样本.apk}"
OUT="${2:-$PWD/javahook-demo.apk}"
[ -f "$SAMPLE" ] || { echo "❌ 找不到样本 APK: $SAMPLE" >&2; exit 1; }
mkdir -p "$(dirname "$OUT")"

# 工具定位
find_tool() {
  local name="$1"; shift
  if command -v "$name" >/dev/null 2>&1; then command -v "$name"; return 0; fi
  local p
  for p in "$@"; do [ -x "$p" ] && { echo "$p"; return 0; }; done
  return 1
}
ZIPALIGN="$(find_tool zipalign "$HOME/逆向工具/bin/zipalign" "$HOME"/android-sdk/build-tools/*/zipalign "$HOME"/android-sdk-tools-static-aarch64/build-tools/*/zipalign || true)"
[ -n "$ZIPALIGN" ] || { echo "❌ 找不到 zipalign" >&2; exit 1; }
D8_JAR="${JAVAHOOK_D8:-$_ROOT/scripts/string-enc/tools/d8.jar}"
[ -f "$D8_JAR" ] || { echo "❌ 缺 d8.jar: $D8_JAR" >&2; exit 1; }
ANDROID_JAR="${JAVAHOOK_ANDROID_JAR:-}"
if [ -z "$ANDROID_JAR" ]; then
  for cand in "$HOME"/android-sdk/platforms/android-*/android.jar; do
    [ -f "$cand" ] && ANDROID_JAR="$cand"
  done
fi
[ -f "$ANDROID_JAR" ] || { echo "❌ 找不到 android.jar，设 JAVAHOOK_ANDROID_JAR=<path>" >&2; exit 1; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/classes" "$WORK/dex3" "$WORK/manifest" \
         "$WORK/extra/assets/nc_javahook" "$WORK/extra/assets/licenses" \
         "$WORK/extra/lib/arm64-v8a" "$WORK/extra/lib/armeabi-v7a"

echo "==> 1/5 编译 DemoProvider + HookEngine（javac → d8）"
javac -source 8 -target 8 -encoding UTF-8 \
  -bootclasspath "$ANDROID_JAR" -classpath "$ANDROID_JAR" \
  -d "$WORK/classes" \
  "$_HERE/DemoProvider.java" \
  "$_MOD/src/com/nc/javahook/HookEngine.java" \
  "$_MOD/src/com/nc/javahook/MethodHooker.java" > "$WORK/javac.log" 2>&1 || {
    cat "$WORK/javac.log" >&2; echo "❌ javac 失败" >&2; exit 1;
  }
java -cp "$D8_JAR" com.android.tools.r8.D8 --release --min-api 21 \
  --lib "$ANDROID_JAR" --output "$WORK/dex3" \
  "$WORK/classes/com/nc/javahook/demo/DemoProvider.class"
cp "$_MOD/payload/javahook.dex" "$WORK/extra/classes2.dex"
cp "$WORK/dex3/classes.dex" "$WORK/extra/classes3.dex"

echo "==> 2/5 注入 ContentProvider 入口（AndroidManifest.xml）"
unzip -o -q "$SAMPLE" AndroidManifest.xml -d "$WORK/manifest"
python3 "$_ROOT/scripts/uncheck/axml_edit.py" add-provider \
  "$WORK/manifest/AndroidManifest.xml" \
  com.nc.javahook.demo.DemoProvider com.nc.javahook.demo.provider

echo "==> 3/5 投放载荷（lib + assets 规则 + 许可证）"
cp "$_MOD/payload/lib/arm64-v8a/"*.so "$WORK/extra/lib/arm64-v8a/"
cp "$_MOD/payload/lib/armeabi-v7a/"*.so "$WORK/extra/lib/armeabi-v7a/"
cp "$_HERE/hooks.json" "$WORK/extra/assets/nc_javahook/hooks.json"
cp "$_MOD/payload/LICENSES/"*.txt "$WORK/extra/assets/licenses/"

echo "==> 4/5 重打包 + zipalign"
python3 "$_HERE/repack.py" "$SAMPLE" "$WORK/unsigned.apk" \
  "$WORK/manifest/AndroidManifest.xml" "$WORK/extra"
"$ZIPALIGN" -f -p 4 "$WORK/unsigned.apk" "$WORK/aligned.apk"

echo "==> 5/5 签名"
if [ -n "${DEMO_KEYSTORE:-}" ]; then
  # 可选：用指定证书签名（例如与被注入样本同证书，便于覆盖安装）
  # 环境变量：DEMO_KEYSTORE / DEMO_KEYSTORE_PASS / DEMO_KEY_ALIAS / DEMO_KEY_PASS
  [ -f "$DEMO_KEYSTORE" ] || { echo "❌ DEMO_KEYSTORE 不存在: $DEMO_KEYSTORE" >&2; exit 1; }
  echo "    使用指定证书: $DEMO_KEYSTORE (alias=$DEMO_KEY_ALIAS)"
  apksigner sign --ks "$DEMO_KEYSTORE" --ks-pass "pass:${DEMO_KEYSTORE_PASS:-}" \
    --key-pass "pass:${DEMO_KEY_PASS:-${DEMO_KEYSTORE_PASS:-}}" \
    --ks-key-alias "$DEMO_KEY_ALIAS" --out "$OUT" "$WORK/aligned.apk"
else
  echo "    使用临时测试证书（与原包签名不同，需先卸载原包）"
  keytool -genkeypair -keystore "$WORK/demo.keystore" -storepass android -keypass android \
    -alias demo -keyalg RSA -keysize 2048 -validity 10000 -dname "CN=JavaHookDemo" >/dev/null 2>&1
  apksigner sign --ks "$WORK/demo.keystore" --ks-pass pass:android --key-pass pass:android \
    --ks-key-alias demo --out "$OUT" "$WORK/aligned.apk"
fi
apksigner verify "$OUT"
echo "✅ demo APK: $OUT ($(stat -c%s "$OUT") B)"
echo "   规则: $(tr -d '\n' < "$_HERE/hooks.json")"
