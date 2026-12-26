#!/usr/bin/env bash
# test-usign-redgreen.sh — uncheck 红绿测试（native 重定向真生效的独立判据）
#
# ==== 为什么存在（docs/操作手册/签名校验接手文档.md §6 待办 1）====
# 此前 uncheck 的"生效"判据只有：
#   ① logcat 看到 "native hook install OK" —— 只证明 hook 【装上】，
#      不证明【拦住】（2026-11-27 extractNativeLibs 那个藏了 4 天的静默
#      失效正是"装上≠拦住"）
#   ② 目标 App 业务正常 —— 黑盒，且 Java 层有效会掩盖 native 层失效
# 红绿测试 = 用一个自己读证书的探针 App，让"拦住/没拦住"变成可判定数字：
#
#   ┌──────────────┬───────────────────────────────┬──────────┐
#   │ 包            │ 构造                            │ 探针读到  │
#   ├──────────────┼───────────────────────────────┼──────────┤
#   │ probe-A      │ 探针 + keystore A 原签           │ fpA（基线）│
#   │ probe-B      │ 探针 + keystore B 重签（对照组）  │ fpB（≠A）│
#   │ probe-usign  │ uncheck(probe-A) + B 签（用户链）│ fpA ✅   │
#   └──────────────┴───────────────────────────────┴──────────┘
#
# 判据（三条全过 = 绿）：
#   G1  probe-A    读 fpA/ fpA      （基线，证明探针可用）
#   G2  probe-B    读 fpB/ fpB      （对照组：无 usign 的重签包读到 B，
#                                    证明探针【能分辨】，不是恒等）
#   G3  probe-usign读 fpA/ fpA       （usign 生效：文件路径 native 重定向
#                                    + PM 路径 Java hook 都回到原证书）
#
# 用法: test-usign-redgreen.sh [--keep-work DIR]
# 依赖（缺任何一项 → 显式 skip 并打印修复指引，绝不静默假绿）:
#   adb（设备在线） / uncheck.sh / zipalign / apksigner / keytool
#
# 真机判据纪律（沿用 uncheck §0.1.2 的教训）：
#   探针同时测两条路径（file=ZipFile 自读 / pm=PackageManager），
#   任何一条读到 B = 那一层 hook 失效 —— 分层归因，不混一个判据。
set -euo pipefail

_HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
_UNCHECK="$(cd "$_HERE/.." && pwd)"          # tests → uncheck
_ROOT="$(cd "$_HERE/../../.." && pwd)"        # tests → uncheck → scripts → 仓库根
PROBE_DIR="$_HERE/probe-app"

KEEP=""
for arg in "$@"; do
    case "$arg" in
        --keep-work) KEEP="__NEXT__" ;;
        __NEXT__) KEEP="$arg"; shift 2>/dev/null || true ;;
        *) echo "未知参数: $arg" >&2; exit 1 ;;
    esac
done

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); echo "  ✅ $1"; }
bad() { FAIL=$((FAIL+1)); echo "  ❌ $1" >&2; }

# ── 依赖检查（缺则 skip，不打肿脸充绿）─────────────────────────────────
need_tool() {
    local n="$1" p="$2"
    if [ -n "$p" ] && [ -x "$p" ]; then echo "$p"; return 0; fi
    return 1
}

ADB="$(need_tool adb "$HOME/android-sdk-tools-static-aarch64/platform-tools/adb" || true)"
ZIPALIGN="$(need_tool zipalign "$HOME/android-sdk-tools-static-aarch64/build-tools/zipalign" || true)"
APKSIGNER="$(need_tool apksigner "$PREFIX/bin/apksigner" || true)"

MISSING=()
[ -n "$ADB" ]       || MISSING+=("adb（~/android-sdk-tools-static-aarch64/platform-tools/adb）")
[ -n "$ZIPALIGN" ]  || MISSING+=("zipalign（~/android-sdk-tools-static-aarch64/build-tools/zipalign）")
[ -n "$APKSIGNER" ] || MISSING+=("apksigner（\$PREFIX/bin/apksigner）")
command -v keytool >/dev/null || MISSING+=("keytool（pkg install openjdk-17）")

if [ "${#MISSING[@]}" -gt 0 ]; then
    echo "⚠️ 跳过：缺依赖 ${MISSING[*]}"
    echo "   红绿测试需要真机 + 签名链，缺任何一环都出不了可判定结论。"
    echo "   修好依赖后重跑本脚本即可，不需要额外夹具。"
    exit 0
fi

if ! "$ADB" devices | grep -qw device; then
    echo "⚠️ 跳过：没有 adb 设备在线（adb devices）。"
    exit 0
fi

WORK="$(mktemp -d)"
[ -n "$KEEP" ] && [ "$KEEP" != "__NEXT__" ] && { cp -r "$WORK" "$KEEP" 2>/dev/null || true; }
trap 'rm -rf "$WORK"' EXIT
echo "== 工作目录: $WORK"

# ── 1. 造 keystore A/B ────────────────────────────────────────────────
echo "==> 造测试 keystore（A=原证书 / B=重签证书）"
gen_ks() {
    local ks="$1" alias="$2" cn="$3"
    [ -f "$ks.apk" ] && return 0
    keytool -genkeypair -keystore "$ks" -alias "$alias" \
            -keyalg RSA -keysize 2048 -validity 10000 \
            -storepass 123456 -keypass 123456 \
            -dname "CN=$cn, O=Probe, C=CN" >/dev/null 2>&1
}
gen_ks "$WORK/A.jks" probea "Probe A"
gen_ks "$WORK/B.jks" probeb "Probe B"
[ -s "$WORK/A.jks" ] && [ -s "$WORK/B.jks" ] || { echo "❌ keystore 生成失败" >&2; exit 1; }

# ── 2. 构建探针 + 签名三兄弟 ──────────────────────────────────────────
echo "==> build-probe.sh → 未签名探针 APK"
bash "$PROBE_DIR/build-probe.sh" "$WORK/probe-unsigned.apk" >/dev/null || {
    echo "❌ 探针 App 构建失败（详见上方输出）" >&2; exit 1; }

sign_with() {
    local in="$1" ks="$2" alias="$3" out="$4"
    "$ZIPALIGN" -f -p 4 "$in" "$WORK/_aligned.apk"
    "$APKSIGNER" sign --ks "$ks" --ks-pass pass:123456 \
        --key-pass pass:123456 --ks-key-alias "$alias" --out "$out" \
        "$WORK/_aligned.apk"
}

echo "==> 签名：probe-A（原证书）/ probe-B（对照重签）"
sign_with "$WORK/probe-unsigned.apk" "$WORK/A.jks" probea "$WORK/probe-A.apk"
sign_with "$WORK/probe-unsigned.apk" "$WORK/B.jks" probeb "$WORK/probe-B.apk"

# 指纹用【生产工具】算（不自己造 sha256 —— 从被测系统拿真相）
FP_A="$(python3 "$_ROOT/scripts/guard/hash/extract-cert-fp.py" "$WORK/probe-A.apk")"
FP_B="$(python3 "$_ROOT/scripts/guard/hash/extract-cert-fp.py" "$WORK/probe-B.apk")"
echo "   fpA=${FP_A:0:16}... fpB=${FP_B:0:16}..."
[ "$FP_A" != "$FP_B" ] || { echo "❌ 两个 keystore 指纹相同，对照失效" >&2; exit 1; }

echo "==> uncheck(probe-A) → 签名 B（用户真实链）"
bash "$_UNCHECK/uncheck.sh" "$WORK/probe-A.apk" "$WORK/usign-unsigned.apk" --uncheck \
    >"$WORK/uncheck.log" 2>&1 || {
        echo "❌ uncheck 失败:" >&2; tail -20 "$WORK/uncheck.log" >&2; exit 1; }
grep -q "extractNativeLibs" "$WORK/uncheck.log" || \
    echo "⚠️ uncheck 日志未提 extractNativeLibs（2026-11-27 事故面，留意）"

sign_with "$WORK/usign-unsigned.apk" "$WORK/B.jks" probeb "$WORK/probe-usign.apk"
[ -s "$WORK/probe-usign.apk" ] || { echo "❌ usign 产物签名失败" >&2; exit 1; }

# ── 3. 真机跑探针 ─────────────────────────────────────────────────────
PKG=com.nc.probe

# uninstall + pm clear：同包名反复装卸会污染 ART 缓存（AI接手文档 §4），
# 那是本项目最大的假阴性来源。
# ⚠️ MIUI 上 uninstall 偶发 DELETE_FAILED_INTERNAL_ERROR（实测 2026-11-30）：
#   直接 || true 吞掉 → 下一个不同签名的 install -r 覆盖失败 →
#   探针无输出 → 判定全 ERR。必须 force-stop + 双 uninstall + 存在性验证。
clean_pkg() {
    "$ADB" shell am force-stop "$PKG" >/dev/null 2>&1 || true
    "$ADB" uninstall "$PKG" >/dev/null 2>&1 || true
    "$ADB" shell pm clear "$PKG" >/dev/null 2>&1 || true
    "$ADB" shell am force-stop "$PKG" >/dev/null 2>&1 || true
    "$ADB" uninstall "$PKG" >/dev/null 2>&1 || true
    if "$ADB" shell pm list packages 2>/dev/null | grep -q "package:$PKG"; then
        echo "   ⚠️ $PKG 卸载未净（MIUI DELETE_FAILED_INTERNAL_ERROR 常见），再强杀重试" >&2
        "$ADB" shell am force-stop "$PKG" >/dev/null 2>&1 || true
        "$ADB" shell pm uninstall --user 0 "$PKG" >/dev/null 2>&1 || true
        sleep 1
        "$ADB" uninstall "$PKG" >/dev/null 2>&1 || true
    fi
}

run_probe() {
    local apk="$1" want_fp="$2" name="$3"
    # ⚠️ 本函数在命令替换里跑，【绝不能 return 非零】—— set -e 会让整个
    # 脚本在这里静默退出，且 2>/dev/null 会把失败原因一起吞掉（第一版
    # 实测：脚本停在"真机判定"之后无任何输出，根因就是这个）。
    # 失败一律输出 sentinel "ERR" 并 return 0，判定段负责报错。
    clean_pkg
    if ! "$ADB" install -r -g -t "$apk" >"$WORK/install-$name.log" 2>&1; then
        # 落地原因：签名不一致（上个包没卸净）/ ART 缓存 / 权限 —— 三种修法不同
        echo "ERR ERR" && echo "   $name: ❌ 安装失败: $(grep -vE 'adb_client|_adb_connect|Performing|Switch|All files' "$WORK/install-$name.log" | tail -1)" >&2 && return 0
    fi
    "$ADB" logcat -c
    "$ADB" shell am start -n "$PKG/.MainActivity" >/dev/null 2>&1
    # 探针在 Application.onCreate 里跑，am start 后 1 次冷启动足够；
    # 给 5s 兜住低端机 loadLibrary + ART 首次 JIT。
    sleep 5
    local out
    out="$("$ADB" logcat -d -s ProbeApp 2>/dev/null | grep -o 'RESULT file=[0-9a-f]* pm=[0-9a-f]*' | tail -1)"
    clean_pkg
    if [ -z "$out" ]; then
        echo "ERR ERR" && echo "   $name: 探针无输出（logcat 无 RESULT 行）" >&2 && return 0
    fi
    local got_file got_pm
    got_file="$(echo "$out" | sed -E 's/.*file=([0-9a-f]*).*/\1/')"
    got_pm="$(echo "$out" | sed -E 's/.*pm=([0-9a-f]*)/\1/')"
    echo "   $name: file=${got_file:0:16}... pm=${got_pm:0:16}..." >&2
    # stdout 只留判定数据（"<file> <pm>"），info 一律 stderr ——
    # 第一版 info 打到 stdout，判定字符串被 "   A: file=..." 前缀污染
    echo "$got_file $got_pm"
}

echo "==> 真机判定（$($ADB shell getprop ro.product.model | tr -d '\r')）"
clean_pkg   #  ay: 前置清一次，防上一轮残留

R_A="$(run_probe "$WORK/probe-A.apk"     "$FP_A" A 2>/dev/null)"
R_B="$(run_probe "$WORK/probe-B.apk"     "$FP_B" B 2>/dev/null)"
R_U="$(run_probe "$WORK/probe-usign.apk" "$FP_A" usign 2>/dev/null)"

echo "==> 判据"
# G1 基线：A 包读 A
if [ "${R_A%% *}" = "$FP_A" ] && [ "${R_A##* }" = "$FP_A" ]; then
    ok "G1 基线 probe-A 读到 fpA（探针可用）"
else
    bad "G1 基线 probe-A 读到 $R_A，期望 $FP_A"
fi
# G2 对照：B 包（无 usign）读 B —— 证明探针能分辨、判据不是恒等
if [ "${R_B%% *}" = "$FP_B" ] && [ "${R_B##* }" = "$FP_B" ]; then
    ok "G2 对照 probe-B 读到 fpB ≠ fpA（探针可分辨）"
else
    bad "G2 对照 probe-B 读到 $R_B，期望 $FP_B"
fi
# G3 生效：usign 处理 + B 签 → 读回 fpA
if [ "${R_U%% *}" = "$FP_A" ] && [ "${R_U##* }" = "$FP_A" ]; then
    ok "G3 生效 probe-usign 读回 fpA（native 重定向 + PM hook 都在）"
else
    bad "G3 生效 probe-usign 读到 $R_U，期望 fpA=$FP_A"
fi
# G3 分层归因：哪条路径没回来（usign 包：file 应=fpA，pm 应=fpA）
[ "${R_U%% *}" = "$FP_A" ] || bad "  └─ 归因：file 路径（ZipFile/native 重定向）读到 ${R_U%% *}，非 fpA"
[ "${R_U##* }" = "$FP_A" ] || bad "  └─ 归因：pm 路径（PackageManager/Java hook）读到 ${R_U##* }，非 fpA"

# ── 4. 生成 UI 报告（JSON）───────────────────────────────────────────
# UI 查看器按这个 schema 渲染红绿卡片；生成失败不影响终端结论。
generate_report() {
    python3 - "$1" "$FP_A" "$FP_B" "$R_A" "$R_B" "$R_U" "$PASS" "$FAIL" \
        "$($ADB shell getprop ro.product.model | tr -d '\r')" <<'PY'
import json, sys, time
out, fpa, fpb, ra, rb, ru, npass, nfail, dev = sys.argv[1:10]
def split2(s):
    p = s.split()
    return (p + ["", ""])[:2] if p else ("", "")
a_f, a_p = split2(ra)
b_f, b_p = split2(rb)
u_f, u_p = split2(ru)
def short(h):
    return (h[:16] + "…") if len(h) > 16 else (h or "（无）")

def native_line(got):
    return ("C 层 · native（libusign.so shadowhook IO 重定向）：file 路径 "
            + ("读回原证书 ✅" if got == fpa else "读到别的证书 ❌"))
def java_line(got):
    return ("Java 层（SigFix 三层 hook）：pm 路径 "
            + ("读回原证书 ✅" if got == fpa else "读到别的证书 ❌"))

cases = [
    {"name": "G1 基线：探针能不能读到自己的证书",
     "pass": a_f == fpa and a_p == fpa,
     "lines": [
        "probe-A = 探针 + 原证书 A 原签（什么都没动的原始状态）",
        f"读到自己 = {short(a_f)}（= fpA，工具本身可用）",
        "这一条不过 → 后面两条不用看，是探针/环境的问题"]},
    {"name": "G2 对照：普通重签包（没有 uncheck 保护）",
     "pass": b_f == fpb and b_p == fpb,
     "lines": [
        "probe-B = 同一个 App，只用证书 B 重签（uncheck 没插手）",
        f"指纹 = {short(b_f)}（= fpB ≠ fpA）",
        "这一条不过 → 探针是恒真的，G3 的「读回 A」就是假绿"]},
    {"name": "G3 判定：uncheck 处理 + B 重签（真实使用链）",
     "pass": u_f == fpa and u_p == fpa,
     "lines": [
        native_line(u_f) + f"  实测 {short(u_f)}",
        java_line(u_p) + f"  实测 {short(u_p)}",
        "两条都读回 A = 两层防线都把重签包「扮」回了原证书",
        ("期望：两条都 = fpA" if (u_f == fpa and u_p == fpa)
         else "期望：两条都读回 fpA（现在有没回本的）")]},
]
data = {
    "test": "uncheck 红绿测试",
    "device": dev or "(未知设备)",
    "time": time.strftime("%m-%d %H:%M:%S"),
    "explain": ("三个包是同一个 App（com.nc.probe），只换签名，装一个卸一个、从不共存：\n"
                "A=原证书原签 / B=换证书重签 / usign=uncheck(A)+B 重签。\n"
                "探针同时测两条路径：file=自己读 APK 文件（对应 C 层 native 重定向），"
                "pm=问系统签名（对应 Java 层 hook）。"),
    "pass": int(npass), "fail": int(nfail),
    "cases": cases,
}
with open(out, "w", encoding="utf-8") as f:
    json.dump(data, f, ensure_ascii=False, indent=2)
print(f"📄 报告写入 {out}")
PY
}

echo
echo "=== 结果: $PASS 通过, $FAIL 失败 ==="

# UI 查看器按这个 schema 渲染红绿卡片；生成失败不影响终端结论。
generate_report "$WORK/report.json" \
    || echo "⚠️ 报告 JSON 生成失败（终端结论不受影响）" >&2

# ── 4. 报告上屏（UI 查看器）──────────────────────────────────────────
# 判定结论写进 JSON → 装查看器 App → run-as 送进私有目录 → 拉起。
# 全程任一 adb 步骤失败只警告不阻断（set -e 下每条都带兜底）。
"$_HERE/show-report-on-phone.sh" "$WORK/report.json" || \
    echo "⚠️ 报告上屏失败（终端结论不受影响，可手动跑 show-report-on-phone.sh）" >&2

[ "$FAIL" -eq 0 ]