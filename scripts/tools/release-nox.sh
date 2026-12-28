#!/usr/bin/env bash
# release-nox.sh — nox 换版一键化（2026-11-24 建，2026-12-05 补齐提交/tag/推送）
#
# 把"换 tools/nox.zip"的手工流程收敛成一条命令。之前每步都要人工记得，
# 漏任何一步都是静默事故：
#   漏删 tools/nox/  → 静默用旧解压产物（ensure_nox 幂等靠文件存在判断）
#   漏同步登记表     → CI toolkit-version 红（或更糟：以前没这个断言时静默漂移）
#   忘跑消费方回归   → T34/so-lock 的红要等下一轮才发现
#   漏 push          → 本地是新的、CI 还是旧的，而"以为发完了"
#   漏打 tag         → 事后无法回答"线上那版对应哪个 zip"
#
# 用法：
#   bash scripts/tools/release-nox.sh <nox仓库路径> [版本号] [--auto]
#   bash scripts/tools/release-nox.sh --zip <zip路径> [--auto]
#
#   版本号省略时从 ../nox/dist/ 里取最新的 zip。前置条件（本脚本会逐项检查）：
#     ① nox 仓库工作区干净
#     ② nox test.sh 全绿（0 失败）
#     ③ dist/ 里有打包产物（make-zip-lib.sh 已跑过；⚠️ 生产 zip 必须带
#        混淆——走 -obf tag 或设 AMICE_BUNDLE，见 AI接手文档 §9 的教训）
#
#   --auto：跑完 ①–⑥ 后【自动 commit + tag + push】。
#           不加时只把文件改到位并打印命令 —— push/tag 是对外不可撤销动作，
#           默认不替你做（AGENTS：安全敏感操作先确认）。
set -uo pipefail

# --auto 可以从任意位置出现，先摘出来，避免污染位置参数
AUTO=0
_args=()
for _a in "$@"; do
    case "$_a" in
        --auto) AUTO=1 ;;
        *) _args+=("$_a") ;;
    esac
done
set -- ${_args[@]+"${_args[@]}"}

NOX_REPO="${1:?用法: release-nox.sh <nox仓库路径> [版本号] | release-nox.sh --zip <zip路径>  （都可加 --auto）}"
# --zip 直传模式（2026-11-24 补）：CI 产物在 GitHub release 上，不在本地
# nox/dist/。此时跳过 ① ②（仓库状态/自测已有 CI 背书），只做
# ③(混淆检查) ④(换包) ⑤(同步) ⑥(回归)。
ZIP_DIRECT=""
if [ "$1" = "--zip" ]; then
    ZIP_DIRECT="${2:?--zip 需要 zip 路径}"
    NOX_REPO=""
fi
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"

ok()   { echo "  ✅ $*"; }
bad()  { echo "  ❌ $*" >&2; FAILED=1; }
FAILED=0

if [ -n "$ZIP_DIRECT" ]; then
    echo "── ① ② 跳过（--zip 直传：CI 已跑过 test.sh）──"
    ZIP="$ZIP_DIRECT"
else
echo "── ① nox 仓库状态 ──"
cd "$NOX_REPO" || { bad "nox 仓库不存在: $NOX_REPO"; exit 1; }
if [ -n "$(git status --porcelain)" ]; then
    bad "nox 工作区不干净（先 commit）—— tag 必须打在干净树上"
else
    ok "工作区干净 ($(git log --oneline -1 | cut -c1-40))"
fi

echo "── ② nox 自测（0 失败判据）──"
# ⚠️ 2026-12-28 修（待办 §7 A1）：原判据是
#        if bash test.sh 2>&1 | grep -qE "失败: [1-9]"; then bad ...
#    而 nox 的 test.sh 末行是 `=== 结果: P 通过, F 失败 ===`（「, F 失败」，
#    不是「失败: F」）→ grep 恒不匹配 → 测试挂了也走 else 报「全绿」。
#    现在判三件事，任一不过即拒：① 退出码非 0；② 拿不到「=== 结果: … 失败」
#    结论行；③ 结论行里 F ≠ 0。②③ 是 fail-closed：解析不出结论 ≠ 通过。
#    回归：scripts/tools/tests/test-release-nox-gate.sh
_TEST_LOG="$(mktemp)"
_TEST_RC=0
bash test.sh >"$_TEST_LOG" 2>&1 || _TEST_RC=$?
_RESULT_LINE="$(grep -E '=== *结果[:：]' "$_TEST_LOG" | tail -1 || true)"
_FAIL_N="$(printf '%s' "$_RESULT_LINE" | grep -oE '[0-9]+ *失败' | grep -oE '^[0-9]+' | tail -1 || true)"
if [ "$_TEST_RC" -ne 0 ] || [ -z "$_RESULT_LINE" ] || [ -z "$_FAIL_N" ] || [ "$_FAIL_N" -ne 0 ]; then
    bad "test.sh 未通过（退出码 $_TEST_RC，结论行: ${_RESULT_LINE:-<无>}）——先修再发版"
    tail -10 "$_TEST_LOG" | sed 's/^/     /' >&2
else
    ok "test.sh 全绿（$_RESULT_LINE）"
fi
rm -f "$_TEST_LOG"
fi   # ← ZIP_DIRECT 的 if/else 收尾

echo "── ③ 分发产物 ──"
if [ -z "$ZIP_DIRECT" ]; then
    if [ -n "${2:-}" ]; then
        ZIP="$(ls dist/nox-"$2".zip 2>/dev/null | head -1)"
    else
        # ⚠️ dist/ 里存着历史产物，按文件名排序取"版本号最大"的，不按 mtime
        #    （mtime 是本地打包时间，重打旧版会骗过排序；版本号才是真相）
        ZIP="$(ls dist/nox-*.zip 2>/dev/null | sort -V | tail -1)"
    fi
fi
if [ -z "$ZIP" ] || [ ! -f "$ZIP" ]; then
    bad "dist/ 里没有产物——先跑: bash scripts/make-zip-lib.sh <版本号-obf>"
    bad "⚠️ 版本名必须带 -obf（或设 AMICE_BUNDLE），否则 .a 无混淆（v0.9.48 事故）"
    exit 1
fi
ok "产物: $ZIP ($(stat -c%s "$ZIP") B)"
# T34 同款判据：.a 混淆在位（.ncq 字节码 ≥10KB）
T=$(mktemp -d)
unzip -o -q "$ZIP" 'nox/so-guard/lib/arm64-v8a/libnox.a' -d "$T" 2>/dev/null
SZTOOL=""
for cand in "${ANDROID_NDK_HOME:-/nonexistent}"/toolchains/llvm/prebuilt/*/bin/llvm-size \
            "$(command -v llvm-size || true)" "$(command -v size || true)"; do
    [ -n "$cand" ] && [ -x "$cand" ] && { SZTOOL="$cand"; break; }
done
if [ -n "$SZTOOL" ]; then
    NCQ=$("$SZTOOL" -A "$T/nox/so-guard/lib/arm64-v8a/libnox.a" 2>/dev/null \
          | awk '/^\.ncq /{s+=$2} END {print s+0}')
    if [ "${NCQ:-0}" -ge 10000 ]; then
        ok ".a 混淆在位（.ncq ${NCQ} B）"
    else
        bad ".a 【无混淆】（.ncq ${NCQ:-0} B）—— 不可发布，回 nox 重打 -obf 版"
    fi
else
    echo "  ⚠️ 找不到 llvm-size（设 ANDROID_NDK_HOME 可查），跳过混淆检查（T34 会兜底）"
fi
rm -rf "$T"
[ "$FAILED" -eq 0 ] || { echo "前置检查未过，停止。"; exit 1; }

echo "── ③b 构建来源可追溯性（2026-12-07 新增）──"
#
# 为什么需要：VERSION 只是打包参数，不是 commit。曾出现真实缺口 ——
# 云端用 main 实时 HEAD 编译、版本号写 v0.9.80，但当时 nox 仓库里
# 【没有】v0.9.80 这个 tag。事后补 tag 时 main 可能又变了，
# 于是「这个 zip 到底是哪份代码」无法回答。
#
# 本步做两件事，都只警告不阻断（历史包没有 BUILD_INFO，不能因此拒收）：
#   ① 有 BUILD_INFO 就打印 commit，让换版记录里能留下来源
#   ② 如果 nox 仓库在本地且能找到对应 tag，核对 tag 指向的 commit
#      与包内 commit 是否一致
_binfo=$(unzip -p "$ZIP" nox/BUILD_INFO 2>/dev/null || true)
if [ -z "$_binfo" ]; then
    echo "  ⚠️ 包内无 BUILD_INFO（旧版本打包脚本产出）—— 无法核对 commit"
    echo "     → 从下次云端构建起会有。历史包不必重打。"
else
    _bver=$(echo "$_binfo" | sed -n 's/^version: //p')
    _bsha=$(echo "$_binfo" | sed -n 's/^commit_short: //p')
    ok "构建来源: 版本 $_bver · commit $_bsha"
    # ② 若本地有 nox 仓库，核对 tag ↔ commit
    #    --zip 直传模式下 NOX_REPO 为空，按仓库并列布局推一个默认位置
    #    （../nox，与 docs/技术专题/上游仓库-nox.md 描述的开发者布局一致）。
    _nr="${NOX_REPO:-$ROOT/../nox}"
    if [ -d "$_nr/.git" ]; then
        _tagsha=$(git -C "$_nr" rev-parse --short "${_bver}^{commit}" 2>/dev/null || true)
        if [ -z "$_tagsha" ]; then
            echo "  ⚠️ nox 仓库里没有 tag「$_bver」—— 这版包没有对应的代码快照"
            echo "     → 补打: git -C $_nr tag -a $_bver -m '...' $_bsha"
        elif [ "${_tagsha%% *}" != "${_bsha%% *}" ]; then
            echo "  ⚠️ tag 与包内 commit 不一致: tag=$_tagsha 包=$_bsha"
            echo "     → 说明打包后仓库又变了，这个 zip 不是 tag 指向的代码"
        else
            ok "tag「$_bver」与该 commit 一致（可追溯 ✓）"
        fi
    fi
fi

echo "── ④ 换包（拷 zip + 删旧解压产物）──"
# ⚠️ 源与目标可能是同一文件（--zip tools/nox.zip 的幂等重跑，
#    或脚本内部第⑦步重跑）。cp 同文件会报 "are the same file" 并失败。
_zip_abs=$(cd "$(dirname "$ZIP")" && pwd)/$(basename "$ZIP")
if [ "$_zip_abs" = "$ROOT/tools/nox.zip" ]; then
    ok "源即目标（$ZIP），跳过拷贝"
else
    cp "$ZIP" "$ROOT/tools/nox.zip" || exit 1
fi
rm -rf "$ROOT/tools/nox"
ok "tools/nox.zip 已就位"

echo "── ⑤ 登记表自动同步 ──"
python3 "$ROOT/scripts/tools/sync-toolkit-version.py" "$ROOT/tools/nox.zip" || exit 1

echo "── ⑥ 消费方回归（T34 + so-lock 全套）──"
export ANDROID_NDK_HOME="${ANDROID_NDK_HOME:-$HOME/android-ndk-r29-aarch64/android-ndk-r29}"
_SL_LOG=$(bash "$ROOT/scripts/lib/tests/test-so-lock.sh" 2>&1)
_SL_RC=$?
echo "$_SL_LOG" | grep -E "T34|=== 结果" | sed 's/^/  /'
# ⚠️⚠️ 判据必须用【退出码】，不能 grep 日志文本。2026-12-05 实测踩过：
#    没设 ANDROID_NDK_HOME 时 test-so-lock.sh 在 T34 直接
#    `ANDROID_NDK_HOME: unbound variable` 崩掉 —— 既不打印 "=== 结果 ==="
#    也没有任何 "失败:" 字样。用 grep 判"有没有失败字样"会把崩溃当成功，
#    然后把坏包 commit + push 出去（AGENTS §3.3 静默降级红线）。
#    该脚本契约明确：FAIL>0 时 exit 1，所以退出码是唯一可靠信号。
if [ "$_SL_RC" -ne 0 ]; then
    bad "消费方回归未通过（退出码 $_SL_RC）—— 不提交、不打 tag、不推送"
    echo "$_SL_LOG" | tail -15 | sed 's/^/     /' >&2
    echo "   → 先修再换版。半成品不能进 main（换版会覆盖 tools/nox.zip 历史）" >&2
    exit 1
fi
# 退出码 0 但没打印结果行 = 脚本中途退出却没报错，同样不可信
if ! echo "$_SL_LOG" | grep -qE "^=== 结果: [0-9]+ 通过, 0 失败"; then
    bad "回归脚本没有给出「0 失败」的结论行 —— 拒绝当作通过"
    echo "$_SL_LOG" | tail -10 | sed 's/^/     /' >&2
    exit 1
fi
ok "消费方回归全绿"

VER=$(unzip -p "$ROOT/tools/nox.zip" nox/VERSION)
echo "  版本: $VER"

# ── ⑦ commit + tag + push（2026-12-05 从"人工收尾"收进来）────────
#
# 为什么必须自动化：漏 push 的症状是"本地看着是新的、CI 用的还是旧的"，
# 而换版恰恰是最容易"以为发完了"的操作。漏 tag 则事后无法回答
# "线上那版到底对应哪个 zip"。
#
# ⚠️ 用 --auto 显式开启。默认仍然只做到"改完文件、打印命令"，
#    因为 push 和 tag 是不可撤销的对外动作（AGENTS：安全敏感操作先确认）。
#    但一旦开启，全程 fail-fast：任何一步失败立刻停，不留半发布状态。
#    ⚠️ AUTO 已在脚本开头统一摘取（--auto 可出现于任意位置），
#       这里不要再解析一遍 $@ —— 那时 --auto 已经不在参数里了。
if [ "$AUTO" -eq 0 ]; then
    echo
    echo "✅ 四件套完成（文件已就位，未提交/未推送）。收尾命令："
    echo "   git -C \"$ROOT\" add tools/nox.zip tools/工具包版本.md"
    echo "   git -C \"$ROOT\" commit -m 'chore(tools): nox.zip → $VER'"
    echo "   git -C \"$ROOT\" tag -a \"tools-nox-$VER\" -m \"nox.zip → $VER\""
    echo "   git -C \"$ROOT\" push && git -C \"$ROOT\" push origin \"tools-nox-$VER\""
    echo
    echo "   或者直接重跑并加 --auto 让脚本全部做完："
    echo "   bash scripts/tools/release-nox.sh --zip <zip> --auto"
    exit 0
fi

echo "── ⑦ 提交 + 打 tag + 推送 ──"
cd "$ROOT" || exit 1

# 幂等：同一个 VER 重跑不该产生第二个 commit / 撞 tag
TAG="tools-nox-$VER"
if git rev-parse -q --verify "refs/tags/$TAG" >/dev/null 2>&1; then
    bad "tag $TAG 已存在 —— 同一版本重发请先提升版本号"
    echo "   （重打同版本会让'线上哪版对应哪个 zip'彻底失联）" >&2
    exit 1
fi

git add tools/nox.zip tools/工具包版本.md || { bad "git add 失败"; exit 1; }
if git diff --cached --quiet; then
    ok "工作区无变化（zip 与登记表都已是该版本），跳过 commit"
else
    git commit -q -m "chore(tools): nox.zip → $VER" || { bad "commit 失败"; exit 1; }
    ok "已提交: $(git log --oneline -1)"
fi

git tag -a "$TAG" -m "nox.zip → $VER（$(git rev-parse --short HEAD)）" \
    || { bad "打 tag 失败"; exit 1; }
ok "已打 tag: $TAG"

git push origin HEAD || { bad "push 分支失败（可能需凭据/权限）"; exit 1; }
ok "已推送 main"

git push origin "$TAG" || {
    bad "push tag 失败 —— 分支已推上去、tag 还在本地"
    echo "   → 补推: git -C \"$ROOT\" push origin $TAG" >&2
    exit 1
}
ok "已推送 tag: $TAG"

echo
echo "✅ 换版全流程完成（含提交/tag/推送）。剩下只有真机验证："
echo "   touch /storage/emulated/0/xixin_debug 后启动 App"
echo "   → 看 ncguard_log.md 的解锁 rc / 段熵 / VMP 判定"
echo "   ⚠️ 解锁链变更属 AGENTS §2.1：静态全绿不算验证，真机跑通才算"
