#!/usr/bin/env bash
# test-log-timing.sh — 分段耗时（log_mark / log_timing_summary）的红线测试（纯 bash，零依赖）
#
# ==== 为什么需要（2026-12-22）====
# 用户原话：「很多个耗时的东西被弄到一个任务里……想看到耗时详情就必须去看日志」。
# 于是给 protect.sh 的 8 个 `log_step` 加了计时，并把分布表写进
# `$GITHUB_STEP_SUMMARY`（run 页面顶部，不用翻日志）。
#
# 这条链有三处会**静默失效**（失效了构建照样绿，只是表没了 / 数是错的）：
#   ① `log_step` 忘了调 `log_mark`   → 表里整段消失，没人会发现
#   ② `printf >> "$GITHUB_STEP_SUMMARY"` 在 set -e 下失败 → 变成构建红（反向：不能红）
#   ③ 忘了 `local` / 忘了重算 → 秒数与实际差一个数量级
# 所以这里逐条钉住，并用【真的 sleep】核对秒数在正确量级（不是只看字符串）。
#
# ==== 测什么 ====
#   T1 没有任何打点 → 不打表、rc=0、summary 文件不被创建
#   T2 log_step 自动打点 → 表里出现该段；且**秒数在量级内**（sleep 0.3）
#   T3 幂等：调两次只写一份（trap 与显式调用都在时不会重复）
#   T4 占比列：各行之和 ≈ 100%，合计 ≥ 各段之和
#   T5 没设 $GITHUB_STEP_SUMMARY → 只打日志不打表，rc=0（本地跑不报错）
#   T6 summary 路径不可写 → **仍然 rc=0**（展示层不能把成功构建变红）
#   T7 反向验证：手工去掉 log_step→log_mark 的接线，T2 必须红（本测试自证有效）
#
# 用法：bash scripts/lib/tests/test-log-timing.sh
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

# 在干净子 shell 里跑一段脚本：先 source common.sh，再执行 $1（脚本正文）
# $2 = GITHUB_STEP_SUMMARY 的值（空串 = 不设该变量）
# $3 = NC_TIMING_SUMMARY 的值（默认 1：本测试要验的是「表长什么样」，
#      而写 summary 现在要求这个开关显式打开；开关关掉的情形见 T8）
# 注意 `bash -c '…' _ <common> <body>`：$0 必须是 `_` —— common.sh 顶部有
# 「不能直接执行」的守卫（`BASH_SOURCE[0] == $0` → exit 1），把 common.sh 当
# $0 传会被守卫挡住（第一版就踩了这个）。
run_case() {
  local body="$1" sum="${2-__unset__}" gate="${3-1}"
  if [[ "$sum" == "__unset__" ]]; then
    env -u GITHUB_STEP_SUMMARY ROOT="$ROOT" MODULE_TAG=t \
        NC_TIMING_SUMMARY="$gate" \
      bash -c 'set -euo pipefail; source "$1"; eval "$2"' _ "$COMMON" "$body"
  else
    env GITHUB_STEP_SUMMARY="$sum" ROOT="$ROOT" MODULE_TAG=t \
        NC_TIMING_SUMMARY="$gate" \
      bash -c 'set -euo pipefail; source "$1"; eval "$2"' _ "$COMMON" "$body"
  fi
}

echo "── T1 没有任何打点：不打表、rc=0 ──"
SUM1="$WORK/s1.md"
out="$(run_case 'log_timing_summary' "$SUM1")"
rc=$?
[[ $rc -eq 0 ]] && ok "T1 rc=0" || bad "T1 rc=$rc"
[[ ! -f "$SUM1" ]] && ok "T1 summary 文件未被创建" || bad "T1 无打点却写了 summary"
[[ -z "$out" ]] && ok "T1 日志也无输出" || bad "T1 日志有输出: $out"

echo
echo "── T2 log_step 自动打点 + 秒数量级真实 ──"
SUM2="$WORK/s2.md"
out="$(run_case 'sleep 0.3; log_step 1 6 "假步骤"; sleep 0.3; log_timing_summary' "$SUM2")"
rc=$?
[[ $rc -eq 0 ]] && ok "T2 rc=0" || bad "T2 rc=$rc"
grep -q '| STEP1 假步骤 |' "$SUM2" && ok "T2 表里有 STEP1 假步骤 这一行" \
  || bad "T2 表里没这一行 → log_step 没接线到 log_mark: $(cat "$SUM2" 2>/dev/null | head -8)"
grep -q '^## ⏱️ 分段耗时' "$SUM2" && ok "T2 表头在" || bad "T2 缺表头"
grep -qE '^\| \*\*合计\*\* \| \*\*[0-9]+\.[0-9]{2}s\*\*' "$SUM2" \
  && ok "T2 合计行在" || bad "T2 缺合计行"
# 秒数量级：sleep 0.3 的一段必须是 0.2~0.9s（用 awk 比，避免浮点字符串陷阱）
sec="$(grep '| STEP1 假步骤 |' "$SUM2" | awk -F'|' '{gsub(/[ s]/,"",$3); print $3}')"
if awk -v s="${sec:-0}" 'BEGIN { exit !(s >= 0.2 && s <= 0.9) }'; then
  ok "T2 秒数量级正确（${sec}s，sleep 0.3）"
else
  bad "T2 秒数不对: ${sec:-空}"
fi
grep -q '0.30s  前置' "$SUM2" && bad "T2 不该有「前置」段（本次没打这个点）" \
  || ok "T2 未打点的段不会凭空出现"

echo
echo "── T3 幂等：调两次只写一份 ──"
SUM3="$WORK/s3.md"
run_case 'log_step 1 6 "A"; log_timing_summary; log_timing_summary; log_step 2 6 "B"' "$SUM3" >/dev/null
n="$(grep -c '^## ⏱️ 分段耗时' "$SUM3")"
[[ "$n" == "1" ]] && ok "T3 只有一份表（grep 到 1 次）" || bad "T3 表出现 $n 次（幂等失效）"

echo
echo "── T4 占比列：合计 ≈100%，各行相加 ≈100% ──"
SUM4="$WORK/s4.md"
run_case 'log_step 1 6 "A"; sleep 0.2; log_step 2 6 "B"; sleep 0.2; log_timing_summary' "$SUM4" >/dev/null
pct_sum="$(grep -E '^\| (STEP|前置)' "$SUM4" | awk -F'|' '{gsub(/[ %]/,"",$4); s+=$4} END {print s+0}')"
if [[ "$pct_sum" -ge 95 && "$pct_sum" -le 105 ]]; then
  ok "T4 各行占比之和 ${pct_sum}%（≈100%）"
else
  bad "T4 占比之和 ${pct_sum}%（应为 ≈100%）"
fi

echo
echo "── T5 没有 \$GITHUB_STEP_SUMMARY：只打日志，rc=0 ──"
out="$(run_case 'log_step 1 6 "A"; log_timing_summary' __unset__)"
rc=$?
[[ $rc -eq 0 ]] && ok "T5 rc=0（set -u 下不炸）" || bad "T5 rc=$rc"
grep -q '⏱️ 分段耗时（总计' <<<"$out" && ok "T5 日志里仍有耗时表" \
  || bad "T5 日志里没有耗时表: $out"

echo
echo "── T6 summary 不可写（路径是个目录）：仍 rc=0 ──"
D6="$WORK/notafile"; mkdir -p "$D6"
run_case 'log_step 1 6 "A"; log_timing_summary' "$D6" >/dev/null
rc=$?
[[ $rc -eq 0 ]] && ok "T6 rc=0（展示层不把构建搞红）" || bad "T6 rc=$rc —— 会让成功构建变红"

echo
echo "── T8 summary 必须显式开闸：NC_TIMING_SUMMARY 未设 → 不写（防看板重复）──"
# 2026-12-22 云端实测：test job 里一堆测试会各跑一次 protect.sh，而
# $GITHUB_STEP_SUMMARY 是整个 job 共用一份 → 看板上同一张表出现 **6 次**。
SUM8="$WORK/s8.md"
run_case 'log_step 1 6 "A"; log_timing_summary' "$SUM8" 0 >/dev/null
if [[ ! -f "$SUM8" ]]; then
  ok "T8 闸没开 → summary 没被写（看板不会重复）"
else
  bad "T8 闸没开却写了 summary（$(grep -c '分段耗时' "$SUM8") 次）"
fi
# 日志里仍要有表（本地/CI 看日志不受影响）
out="$(run_case 'log_step 1 6 "A"; log_timing_summary' "$SUM8" 0)"
grep -q '⏱️ 分段耗时（总计' <<<"$out" && ok "T8 闸没开时日志里仍有表" \
  || bad "T8 闸没开时日志也没表了"

echo
echo "── T7 反向验证：去掉 log_step→log_mark 接线，T2 的断言必须失效 ──"
# 用一份「改坏」的 common.sh 副本：log_step 只打标题、不调 log_mark
BAD="$WORK/common-bad.sh"
python3 - "$COMMON" "$BAD" <<'PY'
import sys, re
src = open(sys.argv[1], encoding='utf-8').read()
bad = src.replace(
    'log_step() { echo "━━━ [$MODULE_TAG] $1/$2 $3 ━━━"; log_mark "STEP$1 $3"; }',
    'log_step() { echo "━━━ [$MODULE_TAG] $1/$2 $3 ━━━"; }')
assert bad != src, '没找到 log_step 那一行（接线被改过形状？）'
open(sys.argv[2], 'w', encoding='utf-8').write(bad)
PY
SUM7="$WORK/s7.md"
env GITHUB_STEP_SUMMARY="$SUM7" ROOT="$ROOT" MODULE_TAG=t NC_TIMING_SUMMARY=1 \
  bash -c 'set -euo pipefail; source "$1"; log_step 1 6 "假步骤"; log_timing_summary' \
  _ "$BAD" >/dev/null 2>&1 || true
if grep -q '| STEP1 假步骤 |' "$SUM7" 2>/dev/null; then
  bad "T7 反向验证失败 —— 改坏后表里还有该行（说明断言没咬住）"
else
  ok "T7 反向验证通过：改坏后 STEP1 那一行消失（断言真的在咬）"
fi

echo
echo "═══════════════════════════════════════"
echo "通过 $PASS，失败 $FAIL"
[[ $FAIL -eq 0 ]] || exit 1
