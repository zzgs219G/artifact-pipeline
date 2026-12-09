#!/usr/bin/env bash
# trace-startup.sh — 抓加固包在真机上的【运行期加载时序】
#
# 为什么需要它：
#   加固后 so 的加载顺序不是「壳 → nc」这么简单。ART 的 nativeloader 会按
#   namespace 决定从哪里找 so，壳的 JNI_OnLoad 里 System.loadLibrary("nc")
#   可能因 namespace 不匹配而失败（实测过，见 dpt-shell 的 load_peer_lib）。
#   这类问题只有真机日志能反映，静态分析看不出来。
#
# 用法：
#   scripts/dev/trace-startup.sh com.xixin.box             # 默认 .MainActivity
#   scripts/dev/trace-startup.sh com.xixin.box .SplashActivity
#   scripts/dev/trace-startup.sh com.xixin.box .MainActivity 192.168.1.5:42647
#
# 输出：
#   · 终端打印过滤后的时序（按时间排序）
#   · 原始完整日志存到 /sdcard/Download/startup-<pkg>-<时间>.log
#
# 已知局限（如实）：
#   · 只覆盖 ART 自己会打日志的部分（so 加载、JNI_OnLoad、异常）。
#     壳/nc 内部的细粒度步骤需要 DEBUG 构建（打开 LOGGING_DISABLE 的反面）。
#   · 不同 ROM 的 nativeloader 标签可能不同（小米/华为都实测过是 nativeloader）。
set -uo pipefail

PKG="${1:?用法: $0 <包名> [Activity简名] [设备序列号]}"
ACT="${2:-.MainActivity}"
DEV="${3:-}"

ADB=(adb)
[[ -n "$DEV" ]] && ADB=(adb -s "$DEV")

log() { printf '\033[36m[trace]\033[0m %s\n' "$*"; }
die() { printf '\033[31m[trace] ❌ %s\033[0m\n' "$*" >&2; exit 1; }

"${ADB[@]}" get-state >/dev/null 2>&1 || die "设备未连接（adb devices 看一下）"

STAMP="$(date +%Y%m%d-%H%M%S)"
TMPLOG="$(mktemp -t lc.XXXXXX)" || TMPLOG="./.lc.$$"   # Termux 的 /tmp 只读，mktemp 失败则落当前目录
RAW="/sdcard/Download/startup-${PKG}-${STAMP}.log"
LOCAL="./startup-${PKG}-${STAMP}.log"

log "包名      : $PKG"
log "Activity  : $ACT"
log "设备      : ${DEV:-（默认）}"

# ── 1. 清场 ────────────────────────────────────────────────────────
"${ADB[@]}" shell am force-stop "$PKG" >/dev/null 2>&1
sleep 1
"${ADB[@]}" logcat -c 2>/dev/null
log "已 force-stop + 清空 logcat"

# ── 2. 启动并等首屏 ────────────────────────────────────────────────
RESULT="$("${ADB[@]}" shell am start -W -n "${PKG}/${ACT}" 2>&1)"
echo "$RESULT" | grep -E "Status|Activity|TotalTime|WaitTime" | sed 's/^/  /'
case "$RESULT" in
  *"Error:"*|*"does not exist"*) die "启动失败：$RESULT" ;;
esac

# WaitTime 已含冷启动耗时；再留 3s 给异步初始化与后台线程
sleep 3

# ── 3. 落盘原始日志 ────────────────────────────────────────────────
# ⚠️ 必须按 pid 过滤：不过滤会把 flutter/PowerInsight/ScnModule 等
#    系统噪声全捞进来（实测一屏几十行无关日志），关键时序反而看不到。
APP_PID="$("${ADB[@]}" shell pidof "$PKG" 2>/dev/null | tr -d '\r' | awk '{print $1}')"
"${ADB[@]}" logcat -d > "$TMPLOG.raw" 2>/dev/null || die "拉取 logcat 失败"
if [[ -n "$APP_PID" ]]; then
  grep -a " $APP_PID " "$TMPLOG.raw" > "$TMPLOG" 2>/dev/null || : > "$TMPLOG"
  # 另外保留 nativeloader / System.err / AndroidRuntime（这几类偶尔来自别的 pid）
  grep -aE "nativeloader|System.err|AndroidRuntime" "$TMPLOG.raw" | grep -av "ScnModule" >> "$TMPLOG"
  sort -u "$TMPLOG" -o "$TMPLOG"
else
  cp "$TMPLOG.raw" "$TMPLOG"
fi
rm -f "$TMPLOG.raw"
cp "$TMPLOG" "$LOCAL" 2>/dev/null
"${ADB[@]}" push "$LOCAL" "$RAW" >/dev/null 2>&1 || true
log "原始日志: $LOCAL（设备上: $RAW）"

# ── 4. 解析关键时序 ────────────────────────────────────────────────
echo
echo "═══ ① so 加载（ART nativeloader）═══"
grep -aE "nativeloader.*(Load|dlopen)" "$TMPLOG" \
  | sed -E 's/^[0-9-]+ ([0-9:.]+) +[0-9]+ +[0-9]+ [A-Z] //' \
  | sed 's/^/  /' || echo "  （无；部分 ROM 不打这个标签）"

echo
echo "═══ ② JNI 入口 / 注册 ═══"
grep -aE "JNI_OnLoad|JNI_OnUnload|RegisterNatives" "$TMPLOG" \
  | grep -avE "HWUI|ScnModule" \
  | sed -E 's/^[0-9-]+ ([0-9:.]+) +[0-9]+ +[0-9]+ [A-Z] //' \
  | sed 's/^/  /' || echo "  （无）"

echo
echo "═══ ③ 壳/加固设施自己的日志（tag = dpt_native 等）═══"
grep -aE "dpt_native|\[lock\]|\[kl\]|nc *: 【" "$TMPLOG" \
  | grep -avE "ScnModule|GameDetection|InterceptorProxy|InputTransport|InputEventReceiver|DisplayManager|ViewRootImpl|vulkan|HWUI|WmSystemUiDebug|ResMonitorStub|Zygote" \
  | sed -E 's/^[0-9-]+ ([0-9:.]+) +[0-9]+ +[0-9]+ [A-Z] //' \
  | sed 's/^/  /' || echo "  （无）"

echo
echo "═══ ④ 失败项（必须为空）═══"
FAILS="$(grep -aE "UnsatisfiedLinkError|NoSuchMethodError|NoSuchFieldError|ClassNotFoundException|dlopen failed|verify FAILED|not loaded" "$TMPLOG" | grep -avE "ScnModule")"
if [[ -n "$FAILS" ]]; then
  echo "$FAILS" | sed -E 's/^[0-9-]+ ([0-9:.]+) +[0-9]+ +[0-9]+ [A-Z] /  /'
  echo
  printf '\033[31m[trace] ⚠️  有 %d 行失败/警告 —— 见上\033[0m\n' "$(echo "$FAILS" | wc -l)"
else
  echo "  ✅ 无"
fi

echo
echo "═══ ⑤ 是否真的起来了 ═══"
PID="$("${ADB[@]}" shell pidof "$PKG" 2>/dev/null | tr -d '\r')"
if [[ -n "$PID" ]]; then
  echo "  ✅ 进程存活 pid=$PID"
  # ⚠️ 用 topResumedActivity 而不是 mCurrentFocus：
  #    mCurrentFocus 在部分 ROM 上会受输入法/悬浮窗干扰，且 adb shell
  #    自己切前台时也会变（实测把终端当成了前台）。
  TOP="$("${ADB[@]}" shell dumpsys activity activities 2>/dev/null | grep -m1 'topResumedActivity' | tr -d '\r')"
  if [[ "$TOP" == *"$PKG"* ]]; then
    echo "  ✅ 前台是我们的 App: $TOP"
  elif [[ -z "$TOP" ]]; then
    echo "  （读不到 topResumedActivity，不代表失败）"
  else
    echo "  ⚠️  前台不是 $PKG: $TOP"
  fi
else
  printf '\033[31m[trace] ❌ 进程已死 —— 崩溃了\033[0m\n'
  echo "  最近崩溃栈："
  "${ADB[@]}" logcat -d -s AndroidRuntime:E 2>/dev/null | head -12 | sed 's/^/    /'
fi

rm -f "$TMPLOG"
echo
log "完成。完整时间线请读 $LOCAL"
