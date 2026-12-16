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

# 抽出某个 sig_raw_die_N 的函数体（从它的 attribute 行到函数结束的 }）
# ⚠️ 2026-12-15：原来只有一个 sig_raw_die；现在拆成 _0/_1/_2 三个独立函数体
#    （那条「三个 delayed_kill_N 共用同一个终止体」的待办）。所以按名字抽。
_fn_body() {
    awk -v fn="$1" '
        /__attribute__\(\(noreturn, noinline\)\)/ { pending = 1 }
        pending && index($0, "static void " fn "(void)") { on = 1 }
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

DIES="sig_raw_die_0 sig_raw_die_1 sig_raw_die_2"

echo "═══ T1：exit_group 在三个 sig_raw_die_N 里，且顺序正确 ═══"
for _fn in $DIES; do
    BODY="$(_fn_body "$_fn")"
    if [[ -z "$BODY" ]]; then
        bad "T1 抽不到 $_fn 函数体" "源码结构变了？"
        continue
    fi
    CODE="$(_code_only "$BODY")"
    check "T1a $_fn 用 __NR_exit_group（调用点 1 处）" \
      "$(grep -c '__NR_exit_group' <<<"$CODE")" "1"
    check "T1b $_fn 用 __NR_tgkill（调用点 1 处）" \
      "$(grep -c '__NR_tgkill' <<<"$CODE")" "1"
    # 顺序：tgkill 必须在 exit_group 之前（先留 tombstone 再兜死）
    ln_tg=$(grep -n '__NR_tgkill' <<<"$CODE" | head -1 | cut -d: -f1)
    ln_ex=$(grep -n '__NR_exit_group' <<<"$CODE" | head -1 | cut -d: -f1)
    if [[ -n "$ln_tg" && -n "$ln_ex" ]] && (( ln_tg < ln_ex )); then
        ok "T1c $_fn 顺序：tgkill($ln_tg) 在 exit_group($ln_ex) 之前"
    else
        bad "T1c $_fn 顺序不对" "tgkill=$ln_tg exit_group=$ln_ex"
    fi
    # 退出码 139（128+11，与 SIGSEGV 同 —— 日志上难区分）
    check "T1d $_fn exit_group 的退出码是 139" \
      "$(grep -c '__NR_exit_group, 139' <<<"$CODE")" "1"
    # nanosleep 在 tgkill 与 exit_group 之间（给 debuggerd 落盘时间）
    check "T1e $_fn 有 nanosleep（给 tombstone 落盘时间）" \
      "$(grep -c '__NR_nanosleep' <<<"$CODE")" "1"
done

echo
echo "═══ T2：三个 sig_raw_die_N 都必须进加密段（原来它们在 .text 明文）═══"
# 判据：SIG_KILL_SECTION 出现在每个 die 的 attribute 行紧邻上一行。
# ⚠️ 第一版用 `grep -B3 ... | grep -q SIG_KILL_SECTION` —— 反向验证没抓红。
#    原因：**注释里也写了 SIG_KILL_SECTION**（"现补上 SIG_KILL_SECTION"），
#    所以标记被删掉时 grep 仍命中注释行 → 断言恒真。
#    「靠字符串 grep 判断代码在不在」的典型坑。
#    现在只认【紧邻那一行是不是顶格 SIG_KILL_SECTION】。
for _fn in $DIES; do
    _ln=$(grep -n "static void $_fn(void)" "$SRC" | head -1 | cut -d: -f1)
    if [ -z "$_ln" ]; then
        bad "T2 找不到 $_fn 定义" ""
        continue
    fi
    # 定义行的上一行应是 attribute 行，再上一行应是 SIG_KILL_SECTION
    _attr=$(sed -n "$((_ln-1))p" "$SRC")
    _got=$(sed -n "$((_ln-2))p" "$SRC")
    if [[ "$_attr" == '__attribute__((noreturn, noinline))' ]] && \
       [[ "$_got" == 'SIG_KILL_SECTION' ]]; then
        ok "T2 $_fn 紧邻上一行是 SIG_KILL_SECTION"
    else
        bad "T2 $_fn 不在加密段（前两行: [$_attr] [$_got]）"
    fi
done

echo
echo "═══ T3：三个 sig_raw_die_N 里不得再有 getpid@plt ═══"
# getpid() 是 libc 调用 → 生成 getpid@plt → 攻击者改 4 字节让 tgkill 收错 pid
for _fn in $DIES; do
    BODY="$(_fn_body "$_fn")"
    [[ -z "$BODY" ]] && continue
    if grep -qE '\bgetpid\(\)' <<<"$(_code_only "$BODY")"; then
        bad "T3 $_fn 仍调用 libc getpid()" "应为 svc __NR_getpid"
    else
        check "T3 $_fn 改用 svc __NR_getpid" \
          "$(grep -c '__NR_getpid' <<<"$(_code_only "$BODY")")" "1"
    fi
done

echo
echo "═══ T3b：★ 三份终止体必须【真的不一样】（否则 -Oz 会 outline 成一个单点）═══"
# 这是 2026-12-15 拆单点时实测出来的坑（宿主 aarch64 clang 21）：
#   三份完全相同的终止体 → clang 的 machine outliner 抽出 OUTLINED_FUNCTION_N，
#     三个 die 都 bl 同一个块 → **换成另一个地方的单点**（patch 一处三变体全废）
#   三份有差异（日志 id / nanosleep 时长）→ 0 个 OUTLINED，各 180 B 独立函数
# 所以三个函数体的【文本】必须互不相同 —— 差异是载荷，不是修辞。
_b0="$(_fn_body sig_raw_die_0)"
_b1="$(_fn_body sig_raw_die_1)"
_b2="$(_fn_body sig_raw_die_2)"
if [[ -n "$_b0" && -n "$_b1" && -n "$_b2" ]]; then
    if [[ "$_b0" != "$_b1" && "$_b1" != "$_b2" && "$_b0" != "$_b2" ]]; then
        ok "T3b 三份终止体文本互不相同（不会被 -Oz outline 合并回单点）"
    else
        bad "T3b 有两份终止体文本相同 —— -Oz 会把它们 outline 成共享块（单点复活）"
    fi
    # 更进一步：nanosleep 的时长必须互不相同（那是文本差异的实体来源之一）
    _d0=$(grep -oE 'ts\.tv_nsec = [0-9]+' <<<"$_b0" | head -1)
    _d1=$(grep -oE 'ts\.tv_nsec = [0-9]+' <<<"$_b1" | head -1)
    _d2=$(grep -oE 'ts\.tv_nsec = [0-9]+' <<<"$_b2" | head -1)
    if [[ -n "$_d0" && "$_d0" != "$_d1" && "$_d1" != "$_d2" && "$_d0" != "$_d2" ]]; then
        ok "T3c 三份 nanosleep 时长互不相同（$_d0 / $_d1 / $_d2）"
    else
        bad "T3c nanosleep 时长有重复（$_d0 / $_d1 / $_d2）" "差异是载荷，不能删"
    fi
fi

echo
echo "═══ T3d：★ 每个 delayed_kill_N 调【自己】的终止体（不是共用一个）═══"
# 判据（静态）：delayed_kill_0 体内只许出现 sig_raw_die_0，不许出现 _1/_2。
for _i in 0 1 2; do
    _dk="$(awk -v fn="delayed_kill_$_i" '
        index($0, "static void *" fn "(void *arg)") { on = 1 }
        on { print; depth += gsub(/\{/, "{") - gsub(/\}/, "}") }
        on && depth == 0 && /\}/ { exit }
    ' "$SRC")"
    if [[ -z "$_dk" ]]; then
        bad "T3d 抽不到 delayed_kill_$_i" ""
        continue
    fi
    _c="$(_code_only "$_dk")"
    _own=$(grep -c "sig_raw_die_$_i()" <<<"$_c")
    _other=$(grep -oE 'sig_raw_die_[0-9]+\(\)' <<<"$_c" | grep -v "sig_raw_die_$_i" | wc -l)
    if [[ "$_own" == "1" && "$_other" == "0" ]]; then
        ok "T3d delayed_kill_$_i 只调 sig_raw_die_$_i（不共用终止体）"
    else
        bad "T3d delayed_kill_$_i 的终止体不对" "自己=$_own 别的=$_other"
    fi
done

echo
echo "═══ T3e：★ 旧的单一 sig_raw_die 必须【不存在】═══"
# 若还有别的调用点走那个旧的共用函数，单点就还在。
# 判据：源码里不允许出现 `sig_raw_die(` 这个调用形态（只允许 _0/_1/_2）。
if grep -qE '\bsig_raw_die\(\)' "$SRC"; then
    bad "T3e 源码里仍有调用 sig_raw_die() —— 共用终止体（单点）还在"
else
    ok "T3e 已无 sig_raw_die() 调用（三个终止体各自被调）"
fi

echo
echo "═══ T3f：★ sig_kill_via 的 pthread_create 失败路径也按 variant 分派 ═══"
# 那条路径以前也是 `sig_raw_die()`（共用）。现在必须按 variant 走各自的。
_via=$(awk '/^static void sig_kill_via\(int variant\)/,/^}/' "$SRC")
if grep -qE 'sig_raw_die_0\(\).*sig_raw_die_1\(\).*sig_raw_die_2\(\)' <<<"$(tr '\n' ' ' <<<"$_via")"    || { grep -q 'sig_raw_die_0()' <<<"$_via" && grep -q 'sig_raw_die_1()' <<<"$_via" && grep -q 'sig_raw_die_2()' <<<"$_via"; }; then
    ok "T3f sig_kill_via 的起线程失败路径按 variant 走各自的终止体"
else
    bad "T3f sig_kill_via 的失败路径仍共用终止体" "应有三处按 variant 的分派"
fi

echo
echo "═══ T3g：★ 第二线 sig_guard2 的失败分级（与第一线 killvar 对齐，2026-12-17）═══"
# 背景：第一线 2026-12-15 就把 killvar 做成三档（环境异常 0 / 畸形输入 1 /
# 确认被重签 2），而第二线的 g2_fail() 只有【一条路径】—— 两个失败类别
# （-2 多路指纹分裂 / 基线不符）共用它。本轮补成三档，与第一线等价。
# 钉四件事：
#   T3g-1 三个类别常量定义 + 三个【独立函数体】g2_kill_hard_0/1/2
#   T3g-2 三个函数体文本互不相同（同第一线 T3b：否则 -Oz outline 回单点）
#   T3g-3 g2_verify 的两个失败点都走 g2_fail_variant(G2_KILL_TAMPER)（最重）
#   T3g-4 缺省（g2_fail）走最重（与第一线 killvar 缺省 2 同一条纪律）
G2SRC="$ROOT/scripts/guard/src/sig_guard2.c"

if [[ -f "$G2SRC" ]]; then
    for _k in G2_KILL_ENVINT G2_KILL_MALFORMED G2_KILL_TAMPER; do
        if grep -qE "^#define $_k" "$G2SRC"; then
            ok "T3g-1a 第二线有失败类别常量 $_k"
        else
            bad "T3g-1a 第二线缺 $_k"
        fi
    done
    for _i in 0 1 2; do
        if grep -qE "^static void g2_kill_hard_$_i\(void\)" "$G2SRC"; then
            ok "T3g-1b 第二线有独立处置函数 g2_kill_hard_$_i"
        else
            bad "T3g-1b 第二线缺 g2_kill_hard_$_i（三个变体必须各自独立）"
        fi
    done

    # 三个函数体文本互不相同（否则 outliner 会抽回一个共享块 = 单点）
    _gb() {
        awk -v fn="$1" '
            index($0, "static void " fn "(void)") { on = 1 }
            on { print; depth += gsub(/\{/, "{") - gsub(/\}/, "}") }
            on && depth == 0 && /\}/ { exit }
        ' "$G2SRC"
    }
    _g0="$(_gb g2_kill_hard_0)"; _g1="$(_gb g2_kill_hard_1)"; _g2="$(_gb g2_kill_hard_2)"
    if [[ -n "$_g0" && -n "$_g1" && -n "$_g2" ]]; then
        if [[ "$_g0" != "$_g1" && "$_g1" != "$_g2" && "$_g0" != "$_g2" ]]; then
            ok "T3g-2 第二线三份处置体文本互不相同（不会被 -Oz outline 回单点）"
        else
            bad "T3g-2 第二线有两份处置体文本相同 —— outliner 会把它们合并回单点"
        fi
        # 差异的实体来源：volatile 变体字节必须互不相同（第一线用 nanosleep
        # 时长，第二线不能加 sleep（立即 SIGKILL 是原语义，sleep 会开窗口）→
        # 用 volatile 字节 —— 实测 -O2 下 `movb $0x51,0xf(%rsp)` 在产物里）。
        _gd0=$(grep -oE 'volatile unsigned char pad = 0x[0-9A-Fa-f]+' <<<"$_g0" | head -1)
        _gd1=$(grep -oE 'volatile unsigned char pad = 0x[0-9A-Fa-f]+' <<<"$_g1" | head -1)
        _gd2=$(grep -oE 'volatile unsigned char pad = 0x[0-9A-Fa-f]+' <<<"$_g2" | head -1)
        if [[ -n "$_gd0" && "$_gd0" != "$_gd1" && "$_gd1" != "$_gd2" && "$_gd0" != "$_gd2" ]]; then
            ok "T3g-2b 第二线三份 volatile 变体字节互不相同"
        else
            bad "T3g-2b 第二线变体字节有重复或缺失（$_gd0 / $_gd1 / $_gd2）"
        fi
    else
        bad "T3g-2 抽不到第二线的 g2_kill_hard_N 函数体" ""
    fi

    # 两个失败调用点都必须走最重的 G2_KILL_TAMPER，不能退回通用 g2_fail()
    _nv=$(grep -c 'g2_fail_variant(G2_KILL_TAMPER)' "$G2SRC")
    if [[ "$_nv" -ge 2 ]]; then
        ok "T3g-3 第二线两个失败点都走 G2_KILL_TAMPER（$_nv 处）"
    else
        bad "T3g-3 第二线失败点仍走未分级的 g2_fail()（只 $_nv 处显式分级）"
    fi
    if grep -qE 'g2_fail\(\);' "$G2SRC"; then
        bad "T3g-3b sig_guard2.c 里仍有 g2_fail() 调用 —— 分级没接到调用点"
    else
        ok "T3g-3b 第二线的失败调用点都已改用 g2_fail_variant"
    fi
    # 缺省 = 最重（第一线 killvar 缺省 2 同一条纪律）
    if grep -qE 'static void g2_fail\(void\) \{ g2_fail_variant\(G2_KILL_TAMPER\)' "$G2SRC"; then
        ok "T3g-4 g2_fail 缺省走最重（G2_KILL_TAMPER）"
    else
        bad "T3g-4 g2_fail 缺省不是最重类别"
    fi
    # 第二线不得复用第一线的处置函数（零代码共享）。
    # ⚠️ 只看【代码行】：注释里写"不复用 delayed_kill_N"不算违规
    #    （本仓库的注释大量引用第一线的名字做对照 —— 直接 grep 必假红）。
    _g2code=$(grep -vE '^\s*(\*|/\*|//)' "$G2SRC")
    if grep -qE '\b(delayed_kill|sig_raw_die)[_a-z0-9]*\(' <<<"$_g2code"; then
        bad "T3g-5 第二线复用了第一线的处置函数 —— 违反零代码共享"
    else
        ok "T3g-5 第二线处置独立实现（未复用 delayed_kill / sig_raw_die）"
    fi
else
    bad "T3g 找不到 sig_guard2.c" "$G2SRC"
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
