#!/usr/bin/env bash
# test-ensure-nox-version.sh — ensure_nox 的换版幂等回归（纯 bash，零依赖）
#
# ==== 为什么需要（2026-12-12 实测事故）====
#   ensure_nox 旧实现只判「tools/nox/so-guard/nc_guard_layout.h 在不在」：
#
#       if [[ -f "$dest/nox/so-guard/nc_guard_layout.h" ]]; then
#         echo "$dest/nox/so-guard"; return 0     # 永远不看 zip 版本
#       fi
#
#   后果：换了 tools/nox.zip 之后，只要旧解压产物还在，构建就**静默用旧包**。
#   实测代价：换 v0.9.90 后真机日志里始终没有新加的 U20 行，我查了两轮
#   「代码对不对」「二进制里有没有」才想到是包根本没换 —— 而二进制里确实
#   有（新 zip 的 .a 是对的），只是构建读的是旧目录里的旧 .a。
#
#   登记表里那句「换版必须删 tools/nox/」就是为这个，但「靠人记得」必然失效。
#   现在 ensure_nox 自己比对 zip 内 VERSION 与已解压 VERSION，不一致就重解。
#
# ==== 测什么 ====
#   N1 无解压产物           → 解压
#   N2 版本一致             → 复用（**不**重新解压）
#   N3 版本不一致（旧残留）  → 检测到，重新解压
#   N4 两边都无 VERSION     → 视为一致（老包兼容，行为不变）
#   N5 zip 缺 VERSION 但目录有 → 视为不一致 → 重新解压（以 zip 为准）
#
# 用法：bash scripts/lib/tests/test-ensure-nox-version.sh
# 退出码 0 = 全过
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
COMMON="$ROOT/scripts/lib/common.sh"

PASS=0
FAIL=0
ok()  { PASS=$((PASS+1)); echo "  ✓ $1"; }
bad() { FAIL=$((FAIL+1)); echo "  ✗ $1"; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# 造一个最小 zip：<ver> 为空则不写 VERSION
make_zip() {
  local zip="$1" ver="$2" d="$WORK/stage"
  rm -rf "$d"; mkdir -p "$d/nox/so-guard"
  printf 'layout\n' > "$d/nox/so-guard/nc_guard_layout.h"
  [[ -n "$ver" ]] && printf '%s\n' "$ver" > "$d/nox/VERSION"
  ( cd "$d" && zip -qr "$zip" nox )
}

# 跑 ensure_nox，返回它输出的路径；同时把 stderr 存起来供断言
run_ensure() {
  local dest="$1" zip="$2"
  ERRLOG="$WORK/err.log"
  ROOT="$WORK" MODULE_TAG=t \
  NOX_ZIP_OVERRIDE="$zip" \
  bash -c '
    set -uo pipefail
    log_info() { echo "ℹ️ $*" >&2; }
    log_warn() { echo "⚠️ $*" >&2; }
    log_err()  { echo "❌ $*" >&2; }
    require_file() { [[ -f "$1" ]] || { echo "❌ 缺 $1" >&2; exit 1; }; }
    ROOT="'"$WORK"'"
    NOX_ZIP="'"$zip"'"
    '"$(sed -n '/^_unzip_nox()/,/^}/p' "$COMMON")"'
    '"$(sed -n '/^ensure_nox()/,/^}/p' "$COMMON")"'
    ensure_nox "'"$dest"'"
  ' 2>"$ERRLOG"
}

echo "── N1 无解压产物 → 解压 ──"
make_zip "$WORK/z1.zip" "v1.0.0"
D1="$WORK/d1"; mkdir -p "$D1"
out="$(run_ensure "$D1" "$WORK/z1.zip")"
[[ "$(cat "$D1/nox/VERSION" 2>/dev/null | tr -d '\n')" == "v1.0.0" ]] \
  && ok "N1 解压出 v1.0.0" || bad "N1 版本不对: $(cat "$D1/nox/VERSION" 2>/dev/null)"
[[ "$out" == "$D1/nox/so-guard" ]] && ok "N1 返回 so-guard 路径" || bad "N1 返回 $out"

echo
echo "── N2 版本一致 → 复用，不重解（幂等）──"
# 放一个哨兵文件进已解压目录：若被重解就会消失
printf 'sentinel\n' > "$D1/nox/MARK_KEEP"
run_ensure "$D1" "$WORK/z1.zip" >/dev/null
[[ -f "$D1/nox/MARK_KEEP" ]] && ok "N2 未重新解压（哨兵还在）" || bad "N2 被误重解（哨兵被冲掉）"
grep -q "不一致" "$ERRLOG" && bad "N2 不该报不一致" || ok "N2 无「不一致」告警"

echo
echo "── N3 版本不一致（旧残留）→ 重新解压 ──"
printf 'v0.9.89-STALE\n' > "$D1/nox/VERSION"
make_zip "$WORK/z2.zip" "v0.9.90"
run_ensure "$D1" "$WORK/z2.zip" >/dev/null
got="$(cat "$D1/nox/VERSION" 2>/dev/null | tr -d '\n')"
[[ "$got" == "v0.9.90" ]] && ok "N3 已升到 v0.9.90（实际 $got）" || bad "N3 仍是 $got"
[[ -f "$D1/nox/MARK_KEEP" ]] && bad "N3 应重新解压但哨兵还在" || ok "N3 确实重新解压了"
grep -q "不一致" "$ERRLOG" && ok "N3 打出了「不一致」告警" || bad "N3 缺告警（用户看不到为什么重解）"

echo
echo "── N4 两边都无 VERSION → 视为一致（老包兼容）──"
make_zip "$WORK/z3.zip" ""
D4="$WORK/d4"; mkdir -p "$D4"
run_ensure "$D4" "$WORK/z3.zip" >/dev/null
printf 'sentinel\n' > "$D4/nox/MARK_KEEP"
run_ensure "$D4" "$WORK/z3.zip" >/dev/null
[[ -f "$D4/nox/MARK_KEEP" ]] && ok "N4 老包两边都空 → 不重解（行为不变）" \
                             || bad "N4 老包被误重解"

echo
echo "── N5 zip 无 VERSION 但目录有 → 以 zip 为准，重解 ──"
printf 'v9.9.9\n' > "$D4/nox/VERSION"
run_ensure "$D4" "$WORK/z3.zip" >/dev/null
[[ -f "$D4/nox/VERSION" ]] && bad "N5 应重解并去掉 VERSION（zip 内没有）" \
                            || ok "N5 以 zip 为准重解了"

echo
echo "──────────────────────────────────────────"
echo "通过 $PASS，失败 $FAIL"
[[ $FAIL -eq 0 ]] && exit 0 || exit 1
