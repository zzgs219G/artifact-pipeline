#!/usr/bin/env bash
# test-release-nox-gate.sh — release-nox.sh 第②步「nox test.sh 失败必须判失败」（待办 §7 A1）
#
# ═══════════════════════════════════════════════════════════════════════
# 原 bug（2026-12-27 审计确认）
# ═══════════════════════════════════════════════════════════════════════
# release-nox.sh 第②步写的是：
#
#     if bash test.sh 2>&1 | grep -qE "失败: [1-9]"; then bad ...; else ok "test.sh 全绿"; fi
#
# 而 nox 的 test.sh 末行格式是 `=== 结果: P 通过, F 失败 ===` —— 是「, F 失败」，
# 不是「失败: F」→ grep **恒不匹配** → 测试挂了也走 else 报「全绿」。
# 更糟：脚本 `set -uo pipefail`（没有 -e），管道也不看退出码 → 没有任何信号。
#
# 现在判三件事，任一不过即拒：① test.sh 退出码非 0；② 拿不到结论行；③ 结论行 F ≠ 0。
# ②③ 是 fail-closed：解析不出结论 ≠ 通过。
#
# ═══════════════════════════════════════════════════════════════════════
# 怎么测（不跑真 nox —— 造一个假仓库喂给脚本的第①②步）
# ═══════════════════════════════════════════════════════════════════════
# 造 nox 仓库夹具（git 干净树 + 假 test.sh）→ 跑真 release-nox.sh →
# 断言输出里是「test.sh 未通过」还是「test.sh 全绿」。
# 第③步因 dist/ 没有 zip 必然报错退出（与本条无关），所以**只看文本不看退出码**。
#
# 反向验证（T5）：旧判据 `grep -qE "失败: [1-9]"` 对同一份失败输出不匹配
#   → 证明「测试挂了也报全绿」这个 bug 是真的（不是我们凭空造的）。
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
SCRIPT="$ROOT/scripts/tools/release-nox.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

PASS=0; FAIL=0
ok()  { echo "  ✅ $1"; PASS=$((PASS+1)); }
bad() { echo "  ❌ $1 ${2:+← $2}"; FAIL=$((FAIL+1)); }

[[ -f "$SCRIPT" ]] || { echo "❌ 找不到 $SCRIPT" >&2; exit 1; }

# 造假 nox 仓库：$1=目录 $2=test.sh 正文
mk_fixture() {
    local d="$1" body="$2"
    mkdir -p "$d/dist"
    printf '%s\n' "$body" > "$d/test.sh"
    ( cd "$d" && git init -q . \
        && GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@t GIT_COMMITTER_NAME=t \
           GIT_COMMITTER_EMAIL=t@t git add -A >/dev/null 2>&1 \
        && GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@t GIT_COMMITTER_NAME=t \
           GIT_COMMITTER_EMAIL=t@t git commit -q -m init >/dev/null 2>&1 )
}

run_step2() {   # $1=仓库目录 → stdout（全部输出）
    ( cd "$ROOT" && bash "$SCRIPT" "$1" 2>&1 )
}

# ── T1：结论行 F>0 但退出码 0（原 bug 的现场形态）→ 必须判失败 ──────────
d="$WORK/t1"; mk_fixture "$d" 'echo "=== 结果: 3 通过, 1 失败 ==="; exit 0'
out="$(run_step2 "$d")"
if printf '%s' "$out" | grep -q 'test.sh 未通过'; then
    ok "T1 结论行 1 失败（退出码 0）→ 判失败"
else
    bad "T1 结论行 1 失败仍报全绿" "$(printf '%s' "$out" | grep -E 'test.sh' | head -2 | tr '\n' ' ')"
fi
if printf '%s' "$out" | grep -q 'test.sh 全绿'; then
    bad "T1b 同时打出了「test.sh 全绿」"
else
    ok "T1b 未误报「test.sh 全绿」"
fi

# ── T2：全绿 → 必须放过 ────────────────────────────────────────────────
d="$WORK/t2"; mk_fixture "$d" 'echo "=== 结果: 3 通过, 0 失败 ==="; exit 0'
out="$(run_step2 "$d")"
if printf '%s' "$out" | grep -q 'test.sh 全绿'; then
    ok "T2 0 失败且退出码 0 → 全绿"
else
    bad "T2 正常通过却被判失败" "$(printf '%s' "$out" | grep -E 'test.sh' | head -2 | tr '\n' ' ')"
fi

# ── T3：退出码非 0（哪怕结论行写 0 失败）→ 必须判失败 ──────────────────
d="$WORK/t3"; mk_fixture "$d" 'echo "=== 结果: 3 通过, 0 失败 ==="; exit 1'
out="$(run_step2 "$d")"
if printf '%s' "$out" | grep -q 'test.sh 未通过'; then
    ok "T3 退出码非 0 → 判失败（退出码是真相信号）"
else
    bad "T3 退出码非 0 却报全绿" "$(printf '%s' "$out" | grep -E 'test.sh' | head -2 | tr '\n' ' ')"
fi

# ── T4：没有结论行（test.sh 崩了/输出格式变了）→ fail-closed 判失败 ────
d="$WORK/t4"; mk_fixture "$d" 'echo "boom"; exit 0'
out="$(run_step2 "$d")"
if printf '%s' "$out" | grep -q 'test.sh 未通过'; then
    ok "T4 拿不到结论行 → fail-closed 判失败"
else
    bad "T4 没有结论行却报全绿" "$(printf '%s' "$out" | grep -E 'test.sh' | head -2 | tr '\n' ' ')"
fi

# ── T5：反向验证 —— 旧判据对同一份失败输出不匹配（bug 是真的）──────────
if printf '=== 结果: 3 通过, 1 失败 ===' | grep -qE '失败: [1-9]'; then
    bad "T5 旧判据竟然匹配了「, 1 失败」—— 本测试的前提不成立"
else
    ok "T5 反向验证：旧判据 grep \"失败: [1-9]\" 对「, 1 失败」恒不匹配（原 bug 复现）"
fi

echo
echo "通过 $PASS，失败 $FAIL"
[[ $FAIL -eq 0 ]] || exit 1
