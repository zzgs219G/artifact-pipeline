#!/usr/bin/env bash
# show-report-on-phone.sh — 把红绿测试报告推到真机 UI（查看器 App）上显示。
#
# 用法:
#   show-report-on-phone.sh [report.json]
#     · 带参数：显示这份报告
#     · 不带参数：显示 /sdcard/Download/usign-redgreen-report.json（上一次的）
#
# 链路（不需要 root、不申请存储权限）：
#   1. build-viewer.sh 产出查看器 APK
#   2. adb install（debuggable 测试专用包）
#   3. adb push report.json → /sdcard/Download/（shell 可写、世界可读）
#   4. adb shell run-as com.nc.report cp → App 私有目录
#      （run-as 是 debuggable 专属通道；Android 11+ 共享存储模型下
#        App 直接读 Download 要权限，私有目录不用）
#   5. am start 拉起 MainActivity
#
# ⚠️ 第 4 步是"App 已安装"前提 —— 顺序必须是先 install 再 run-as。
set -euo pipefail

_HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
_VIEWER_DIR="$_HERE/report-viewer"
PKG=com.nc.report
DL_NAME="usign-redgreen-report.json"

ADB="$HOME/android-sdk-tools-static-aarch64/platform-tools/adb"
[ -n "${ADB:-}" ] || ADB="$(command -v adb || true)"
[ -n "$ADB" ] || { echo "❌ 找不到 adb（设 PATH 或装 platform-tools）" >&2; exit 1; }

REPORT="${1:-/sdcard/Download/$DL_NAME}"
[ -f "$REPORT" ] || { echo "❌ 报告不存在: $REPORT" >&2; exit 1; }

if ! "$ADB" devices | grep -qw device; then
    echo "❌ 没有 adb 设备在线" >&2; exit 1
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

ZIPALIGN="$HOME/android-sdk-tools-static-aarch64/build-tools/zipalign"
APKSIGNER="$PREFIX/bin/apksigner"
KEYSTORE="$HOME/.nc-probe-viewer.jks"     # 查看器专用调试 keystore（固定，重装稳定）

echo "==> 构建查看器 App"
bash "$_VIEWER_DIR/build-viewer.sh" "$WORK/viewer-unsigned.apk" >/dev/null

if [ ! -f "$KEYSTORE" ]; then
    echo "==> 生成查看器调试 keystore: $KEYSTORE"
    keytool -genkeypair -keystore "$KEYSTORE" -alias viewer \
            -keyalg RSA -keysize 2048 -validity 10000 \
            -storepass 123456 -keypass 123456 \
            -dname "CN=NC Report Viewer, O=Test, C=CN" >/dev/null 2>&1
fi

echo "==> 签名查看器"
"$ZIPALIGN" -f -p 4 "$WORK/viewer-unsigned.apk" "$WORK/viewer-aligned.apk"
"$APKSIGNER" sign --ks "$KEYSTORE" --ks-pass pass:123456 \
    --key-pass pass:123456 --ks-key-alias viewer \
    --out "$WORK/viewer.apk" "$WORK/viewer-aligned.apk"

echo "==> 安装/拉起"
"$ADB" install -r -g -t "$WORK/viewer.apk" >/dev/null 2>&1 \
    || { echo "❌ 查看器安装失败（设备上已有旧版？先 uninstall $PKG）" >&2; exit 1; }

# 装完给 pm 一秒就绪：数据目录/缓存未刷新时 run-as 会"成功但文件不在"
sleep 1

"$ADB" push "$REPORT" "/data/local/tmp/$DL_NAME" >/dev/null
# ⚠️ 为什么不是 /sdcard/Download：Android 11+ scoped storage 下 App UID 读
#    不了共享存储的普通文件（实测 run-as cp /sdcard/... → Permission denied，
#    文件本身 644 也没用——是 storage 框架层拦的，不是 DAC）。
#    /data/local/tmp 是 shell 可写 + DAC 世界可读，App UID 可以直接 cp，
#    且不在 scoped storage 管辖内。
#
# ⚠️ App 侧读的文件名是 files/report.json（查看器 MainActivity 的常量）——
#    中转名（$DL_NAME）与私有目录名【刻意不同】：中转名要带测试语义，
#    私有名是 App 契约。改名必须两边同步（2026-11-30 实测：两边不一致
#    导致 UI 一直显示"没有报告文件"，而 cp 验证全绿 —— 名字对不上这种事，
#    "文件在位"的断言查不出来）。
#
# ⚠️ 安装后【立刻】run-as 会失败（pm 数据目录/缓存未就绪的竞态，实测
#    MIUI Android 17 上"看着 cp 成功、文件其实不在"）：必须验证
#    文件真的在位再拉起，否则 UI 显示"没有报告文件"而脚本报成功 ——
#    又一起静默失败（2026-11-30 实测踩过）。
"$ADB" shell run-as "$PKG" mkdir -p files
IN_PLACE=0
for attempt in 1 2 3; do
    "$ADB" shell run-as "$PKG" cp "/data/local/tmp/$DL_NAME" "files/report.json" 2>/dev/null
    if "$ADB" shell run-as "$PKG" ls "files/report.json" 2>/dev/null | grep -q "report.json"; then
        IN_PLACE=1
        break
    fi
    sleep $((attempt * 2))
done
[ "$IN_PLACE" = 1 ] || {
    echo "❌ 报告未能送达 App 私有目录（run-as cp 3 次均不在位）" >&2
    echo "   可能该 ROM 限制 run-as；替代方案：手动 $ADB shell am start -n $PKG/.MainActivity 前，先确认报告送达" >&2
    exit 1
}
"$ADB" logcat -c
"$ADB" shell am start -W -n "$PKG/.MainActivity" >/dev/null 2>&1 \
    || { echo "❌ 拉起失败（am start $PKG/.MainActivity）" >&2; exit 1; }
# 上屏自检：查看器 onCreate 打 logcat（ReportViewer），无输出 = UI 空转
sleep 3
RENDERED="$("$ADB" logcat -d -s ReportViewer 2>/dev/null | grep -c "渲染报告\|\[PASS\]\|\[FAIL\]")"
if [ "$RENDERED" -ge 1 ]; then
    echo "✅ UI 渲染自检通过（logcat $RENDERED 行，报告已在屏幕上）"
else
    echo "⚠️ UI 未见渲染日志（ReportViewer logcat 为空）—— 屏幕上的可能是旧页，手动确认：" >&2
    echo "   $ADB shell am start -n $PKG/.MainActivity" >&2
fi

# /sdcard/Download 也留一份，方便用文件管理器翻（shell 可写，与 App 无关）
"$ADB" push "$REPORT" "/sdcard/Download/$DL_NAME" >/dev/null 2>&1 || true

echo "✅ 已推送到手机屏幕（App：红绿报告 / 包名 $PKG）"
echo "   重新查看: $ADB shell am start -n $PKG/.MainActivity"
echo "   报告副本: /sdcard/Download/$DL_NAME"