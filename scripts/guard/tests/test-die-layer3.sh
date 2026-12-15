#!/usr/bin/env bash
# test-die-layer3.sh — sig_raw_die 第三层（exit_group）回归测试
#
# ═══════════════════════════════════════════════════════════════════════
# 这个测试防什么（2026-12-15 加）
# ═══════════════════════════════════════════════════════════════════════
# `sig_raw_die()` 原来的终止链只有两层：
#     ① svc tgkill(SIGABRT)   → 留 tombstone（debuggerd 介入）
#     ② __builtin_trap()      → brk #1 → SIGTRAP
# 攻击者两行代码就能全绕：
#     signal(SIGABRT, SIG_IGN); signal(SIGTRAP, SIG_IGN);
# → 进程存活，防御失效。
#
# 所以加了第三层：`svc exit_group(139)` —— 内核销毁操作，不生成信号、
# 无 handler 可注册 → SIG_IGN 对它无效。
#
# 本测试验证的就是这条：**SIG_IGN 掉全部信号后，进程仍必须死**。
#
# ═══════════════════════════════════════════════════════════════════════
# 覆盖（4 组）
# ═══════════════════════════════════════════════════════════════════════
#   T1  源码：sig_raw_die 里有 exit_group，且排在 tgkill 之后
#   T2  源码：sig_raw_die 带 SIG_KILL_SECTION（原来它在 .text 明文！）
#   T3  源码：sig_raw_die 不再用 getpid()（PLT 软目标）
#   T4  **行为**：真跑一遍，SIG_IGN ×3 后仍被 exit_group 杀掉
#
# ⚠️ 为什么 T1-T3 是源码断言：这是个签名校验失败后的「要不要杀」的
#    处置函数。它生效的前提是「被调用了」——那是别的测试管的。
#    这里管的是「调用之后有没有真的死」。
#
# ⚠️ 为什么不直接跑 sig_check.c 的 sig_raw_die：它是 static 且
#    需要 sig_hash.h / NC_GUARD_SECTIONED 一整套。T4 用等价的最小
#    复现（同样的 svc 序列）验证的是【内核行为】，不是那段代码。
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
SRC="$ROOT/scripts/guard/src/sig_check.c"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

PASS=0; FAIL=0
ok()  { echo "  ✅ $1"; PASS=$((PASS+1)); }
bad() { echo "  ❌ $1 ${2:+← $2}"; FAIL=$((FAIL+1)); }
check(){ if [[ "$2" == "$3" ]]; then ok "$1"; else bad "$1" "期望[$3] 实际[$2]"; fi; }

# 抽出 sig_raw_die 的函数体（从它的 attribute 行到函数结束的 }）
_fn_body() {
    awk '
        /__attribute__\(\(noreturn, noinline\)\)/ { pending = 1 }
        pending && /static void sig_raw_die\(void\)/ { on = 1 }
        on { print; depth += gsub(/\{/, "{") - gsub(/\}/, "}") }
        on && depth == 0 && /\}/ { exit }
    ' "$SRC"
}

# 去注释 + 去预处理行 —— **只留真正的代码**。
# ⚠️ 为什么需要（2026-12-15 实测踩到）：函数体里既有 `#ifdef __NR_exit_group`
#    又有注释里提到它 —— 直接 grep -c 会数出 2 次，把"存在性断言"判成失败。
#    断言要数的是【调用点】，不是"有没有出现过这个词"。
_code_only() {
    sed 's|/\*.*\*/||g' <<<"$1" | grep -vE '^\s*(#|\*)' | grep -vE '^\s*$'
}

echo "═══ T1：exit_group 在 sig_raw_die 里，且顺序正确 ═══"
BODY="$(_fn_body)"
if [[ -z "$BODY" ]]; then
    bad "T1 抽不到 sig_raw_die 函数体" "源码结构变了？"
else
    CODE="$(_code_only "$BODY")"
    check "T1a 用 __NR_exit_group（调用点 1 处）" \
      "$(grep -c '__NR_exit_group' <<<"$CODE")" "1"
    check "T1b 用 __NR_tgkill（调用点 1 处）" \
      "$(grep -c '__NR_tgkill' <<<"$CODE")" "1"
    # 顺序：tgkill 必须在 exit_group 之前（先留 tombstone 再兜死）
    ln_tg=$(grep -n '__NR_tgkill' <<<"$CODE" | head -1 | cut -d: -f1)
    ln_ex=$(grep -n '__NR_exit_group' <<<"$CODE" | head -1 | cut -d: -f1)
    if [[ -n "$ln_tg" && -n "$ln_ex" ]] && (( ln_tg < ln_ex )); then
        ok "T1c 顺序：tgkill($ln_tg) 在 exit_group($ln_ex) 之前"
    else
        bad "T1c 顺序不对" "tgkill=$ln_tg exit_group=$ln_ex"
    fi
    # 退出码 139（128+11，与 SIGSEGV 同 —— 日志上难区分）
    check "T1d exit_group 的退出码是 139" \
      "$(grep -c '__NR_exit_group, 139' <<<"$CODE")" "1"
    # nanosleep 必须在 tgkill 与 exit_group 之间（给 debuggerd 落盘时间）
    check "T1e 有 nanosleep（给 tombstone 落盘时间）" \
      "$(grep -c '__NR_nanosleep' <<<"$CODE")" "1"
fi

echo
echo "═══ T2：sig_raw_die 必须进加密段（原来它在 .text 明文）═══"
# 判据：SIG_KILL_SECTION 出现在 sig_raw_die 的 attribute 之前
# （宏展开成 __attribute__((section(NC_SEC_CODE), ...))）
# ⚠️ 第一版用 `grep -B3 ... | grep -q SIG_KILL_SECTION` —— 反向验证没抓红。
#    原因：**注释里也写了 SIG_KILL_SECTION**（"现补上 SIG_KILL_SECTION"），
#    所以标记被删掉时 grep 仍命中注释行 → 断言恒真。
#    「靠字符串 grep 判断代码在不在」的典型坑。
#    现在只认【紧邻 sig_raw_die 的那一行是不是顶格 SIG_KILL_SECTION】。
_iface_line="$(_fn_body | head -0)"   # 占位：_fn_body 从 attribute 开始，不含宏行
_attr_line=$(grep -n '^__attribute__((noreturn, noinline))$' "$SRC" | tail -1 | cut -d: -f1)
_got=$([ -n "$_attr_line" ] && sed -n "$((_attr_line-1))p" "$SRC" || echo "")
check "T2 sig_raw_die 紧邻上一行是 SIG_KILL_SECTION（不是注释里提到）" \
  "$(grep -c '^SIG_KILL_SECTION$' <<<"$_got")" "1"

echo
echo "═══ T3：sig_raw_die 里不得再有 getpid@plt ═══"
# getpid() 是 libc 调用 → 生成 getpid@plt → 攻击者改 4 字节让 tgkill 收错 pid
if [[ -n "$BODY" ]]; then
    if grep -qE '\bgetpid\(\)' <<<"$(_code_only "$BODY")"; then
        bad "T3 仍调用 libc getpid()" "应为 svc __NR_getpid"
    else
        check "T3 改用 svc __NR_getpid" \
          "$(grep -c '__NR_getpid' <<<"$(_code_only "$BODY")")" "1"
    fi
fi

echo
echo "═══ T4：行为验证 —— SIG_IGN ×3 之后，exit_group 仍必须杀死进程 ═══"
# ⚠️ 这是本测试的核心。T1-T3 都是「源码里写着」，T4 才证明「真的有效」。
HOST_CC="${HOST_CC:-clang}"
command -v "$HOST_CC" >/dev/null || { echo "  ⏭️ 无 clang，跳过 T4"; echo; echo "通过 $PASS，失败 $FAIL"; exit 0; }
case "$(uname -m)" in
    aarch64|arm64) : ;;
    *) echo "  ⏭️ 本机 $(uname -m) 非 aarch64（内联 svc 汇编只在该架构）；跳过 T4"
       echo; echo "通过 $PASS，失败 $FAIL"; exit 0 ;;
esac

cat > "$WORK/probe.c" <<'EOF'
/* 等价复现 sig_raw_die 的 svc 序列（不 include 生产源：那需要 sig_hash.h 一整套）
 * 验证的是【内核行为】：SIG_IGN ×3 之后 exit_group 是否仍然有效。 */
#include <stdio.h>
#include <signal.h>
#include <unistd.h>
static long raw(long n,long a0,long a1,long a2,long a3,long a4,long a5){
    register long x8 __asm__("x8")=n; register long x0 __asm__("x0")=a0;
    register long x1 __asm__("x1")=a1; register long x2 __asm__("x2")=a2;
    register long x3 __asm__("x3")=a3; register long x4 __asm__("x4")=a4;
    register long x5 __asm__("x5")=a5;
    __asm__ volatile("svc #0":"+r"(x0)
        :"r"(x8),"r"(x1),"r"(x2),"r"(x3),"r"(x4),"r"(x5):"memory");
    return x0;
}
int main(void){
    signal(SIGABRT, SIG_IGN);
    signal(SIGTRAP, SIG_IGN);   /* __builtin_trap() 在 aarch64 是 brk #1 → SIGTRAP */
    signal(SIGILL,  SIG_IGN);   /* 旧文档说是 SIGILL —— 两种都忽略以防万一 */
    long tid = raw(178,0,0,0,0,0,0);          /* gettid */
    raw(131,(long)getpid(),tid,6,0,0,0);      /* tgkill SIGABRT（被忽略） */
    printf("AFTER_TGKILL\n"); fflush(stdout);
    raw(94,139,0,0,0,0,0);                    /* exit_group(139) ← 第三层 */
    printf("STILL_ALIVE\n"); fflush(stdout);  /* 走到这说明三层都失效 */
    return 0;
}
EOF

if "$HOST_CC" -O1 "$WORK/probe.c" -o "$WORK/probe" 2>"$WORK/cc.log"; then
    out="$("$WORK/probe" 2>&1)"; rc=$?
    if [[ $rc -eq 139 ]] && ! grep -q STILL_ALIVE <<<"$out"; then
        ok "T4 SIG_IGN ×3 后仍被 exit_group 杀死（rc=139）"
    elif grep -q STILL_ALIVE <<<"$out"; then
        bad "T4 三层全部失效 —— 进程存活" "rc=$rc"
    else
        bad "T4 未见预期终止" "rc=$rc out=$(head -2 <<<"$out")"
    fi
    # 反向锚点：只做到 tgkill 的话应该「活着」（证明 SIG_IGN 真的绕过了前两层）
    if grep -q AFTER_TGKILL <<<"$out"; then
        ok "T4b 对照：tgkill(SIGABRT) 被 SIG_IGN 绕过（前两层确实拦不住）"
    else
        bad "T4b 对照组没跑到" "说明前两层本来就够 —— 那第三层的前提不成立"
    fi
else
    bad "T4 探针编译失败" "$(head -3 "$WORK/cc.log")"
fi

echo
echo "────────────────────────────────────────────────────"
echo "通过 $PASS，失败 $FAIL"
[[ $FAIL -eq 0 ]] || exit 1
