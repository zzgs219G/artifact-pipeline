#!/usr/bin/env bash
# test-lr-probe.sh — LR 返回地址检测探针的宿主回归
#
# ==== 为什么需要它 ====
# lr_probe 是 2026-11-28 追加的反 hook 探针（反Frida调研 §3.1 最后一项）。
# 它的判定完全依赖运行期环境（LR 值），且有两个"当时写得对不对"的
# 关键点（dl_iterate_phdr 边界计算、PAC mask）—— 静态编译绿了不代表
# 判定对。本测试在宿主上构造【两种已知 LR 场景】验证判定：
#
#   D1 直接调用（调用者在本模块）        → lr_probe 必须 0
#   D2 外部 so 调用（调用者在别的模块）   → lr_probe 必须 1（命中）
#      ↑ 这就是"被 hook"的等价形态：调用者不在本 so 加载范围内。
#        helper.so 经 dlopen 进来，主 exe 的 lr_probe 符号由
#        --export-dynamic 导出，helper 调它 —— LR 落在 helper.so 内，
#        与 Frida 跳板"模块外匿名内存"同属"调用者不在本模块"。
#
#   R1 反向验证：把判定比较反转 → D1/D2 必须同时变红
#
# ==== 抽取纪律（AGENTS.md §2.2 镜像）====
# 从 env_probes.c 按【函数名锚点 + 大括号配平】原样抽出 lr_probe /
# lr_phdr_cb / lr_bounds_t —— 是"取生产代码"不是"抄生产逻辑"，反向
# 验证（R1）证明抽取体跟生产侧联动：改生产判定式 → 本测试红。
#
# 依赖: cc/clang（宿主编译器，aarch64 Linux/Termux 均可；不需要 NDK）。
set -euo pipefail

_HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
_ROOT="$(cd "$_HERE/../.." && pwd)"          # tests → guard → scripts
SRC="$_ROOT/guard/src/env_probes.c"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); echo "  ✅ $1"; }
bad() { FAIL=$((FAIL+1)); echo "  ❌ $1" >&2; }

# ── 宿主编译器（避开 NDK PATH：CI 的 clang 可能被转发成 ARM 交叉）──────
CC_BIN="${PROBE_CC:-}"
if [ -z "$CC_BIN" ]; then
    for cand in cc clang gcc; do
        p="$(command -v "$cand" 2>/dev/null || true)"
        [ -n "$p" ] && { CC_BIN="$p"; break; }
    done
fi
[ -n "$CC_BIN" ] || { echo "⚠️ 跳过：找不到宿主编译器（cc/clang/gcc）"; exit 0; }
# 可执行性判据而非名字（AGENTS.md §3 教训）：产出一个 hello 试跑
_T="$(mktemp -d)"; trap 'rm -rf "$_T"' EXIT
echo 'int main(void){return 0;}' > "$_T/h.c"
if ! "$CC_BIN" -o "$_T/h" "$_T/h.c" 2>/dev/null || ! "$_T/h" 2>/dev/null; then
    echo "⚠️ 跳过：宿主编译器 $CC_BIN 不可执行（可能是交叉编译器转发）"; exit 0
fi

echo "==> 从 env_probes.c 抽取 lr_probe / lr_phdr_cb / lr_bounds_t"
python3 - "$SRC" "$_T/lr.c" <<'PY'
import re, sys
src_path, out = sys.argv[1], sys.argv[2]
src = open(src_path, encoding='utf-8').read()

def extract_block(name, kind='func'):
    """按名字找定义，用大括号配平抽到结束。"""
    if kind == 'var':
        # 声明行（可能带 /* 注释 */ 尾巴，故用整行而非 ";\n" 收尾）
        pat = re.compile(r'\nstatic [^\n]*\b' + name + r'\b[^\n]*\n')
        m = pat.search(src)
        return m.group(0) if m else None
    if kind == 'typedef':
        # typedef struct { ... } NAME;  —— 名字要精确匹配（前面还有个 trap_ctx_t 也
        # 是这个形状 —— 2026-12-17 实测：只按「第一个 typedef struct」匹配会抽错）
        pat = re.compile(r'\ntypedef\s+struct\s*\{(?:[^{}]|\{[^{}]*\})*\}\s*'
                         + name + r'\s*;')
        m = pat.search(src)
        return m.group(0) if m else None
    # 函数定义：属性行（可无）+ 返回类型 + 名字 + 任意参数 + 函数体（大括号配平）。
    # ⚠️ 属性内容允许一层嵌套括号（section(NC_SEC_CODE) 自带一对）——
    #    2026-11-28 实测踩过：[^)]* 在 NC_SEC_CODE 的 ) 处截断，属性组
    #    整体不匹配 → 属性行没被抽出 → noinline 丢失 → 测试壳把函数
    #    内联了 → D2 判定翻车（假绿）。正则改为显式允许一对嵌套。
    pat = re.compile(
        r'\n(?:__attribute__\(\((?:[^()]|\([^()]*\))*\)\)\s*\n)?'
        r'[A-Za-z_][\w \*]*?\b' + name + r'\s*\([^{]*?\)\s*\{', re.S)
    m = pat.search(src)
    if not m: return None
    i = src.index('{', m.start())
    depth = 0; k = i
    while True:
        if src[k] == '{': depth += 1
        elif src[k] == '}':
            depth -= 1
            if depth == 0: break
        k += 1
    return src[m.start():k+1]

blocks = []
# 顺序：lr_bounds_t（结构体，不是变量 —— 2026-12-17 起 g_lr_bounds 已挪到栈上）
#       → lr_phdr_cb（被 lr_probe 用）→ lr_probe
for name, kind in (('lr_bounds_t', 'typedef'), ('lr_phdr_cb', 'func'), ('lr_probe', 'func')):
    b = extract_block(name, kind)
    if not b:
        print(f"❌ 抽取失败: {name}（env_probes.c 的结构变了？测试要跟着改）")
        sys.exit(1)
    blocks.append(b)

header = """/* 本文件由 test-lr-probe.sh 从 env_probes.c 原样抽取（勿手改）。
 * 只保留 lr_probe 及其私有依赖（回调 + 静态变量），不带动其它探针对
 * env_check 基础设施的依赖 —— 这样宿主编译不需要 nox/NDK 环境。 */
/* ⚠️ 2026-12-15：必须最先定义 _GNU_SOURCE ——
 *    struct dl_phdr_info 在 glibc 的 link.h 里受 #ifdef __USE_GNU 守卫。
 *    Termux/bionic 的 link.h 没这个守卫 → 本地编得过；
 *    CI（Ubuntu glibc）没定义它 → "invalid use of undefined type
 *    'struct dl_phdr_info'" → 整套 test-lr-probe.sh 在 CI 上红。
 *    （本地能过、CI 不能过 = 最坏的一类环境差异） */
#define _GNU_SOURCE 1
#include <stdint.h>
#include <stddef.h>
#include <elf.h>
#include <link.h>
#include <dlfcn.h>

#define PT_LOAD_LOCAL PT_LOAD
"""
# 属性行处理：只摘掉 .ncx 段标记（宿主没有 nox 解锁设施），
# 【noinline 等语义属性必须保留】—— 2026-11-28 实测踩过：按整行删除
# 连 noinline 一起删了 → 函数被内联 → __builtin_return_address(0)
# 拿到的是调用方的调用者 → D2（外部调用）判定为 0，测试"假绿"。
# 这正是生产代码里给 lr_probe 加 noinline 的原因，测试壳同理会抹掉它。
def fix_attr(l):
    if '__attribute__' not in l:
        return l
    l = l.replace('section(NC_SEC_CODE)', 'used_marker_placeholder')
    l = re.sub(r'\bretain\b', 'used_marker_placeholder', l)
    l = re.sub(r'used_marker_placeholder,?\s*', '', l)
    l = l.replace(', )', ')').replace('(,', '(')
    return l

cleaned = '\n'.join(
    fix_attr(l) for b in blocks for l in b.split('\n')
)
open(out, 'w', encoding='utf-8').write(header + '\n' + cleaned + '\n')
print("抽取完成:",
      " / ".join(n for n, _ in (('lr_bounds_t','typedef'),('lr_phdr_cb','func'),('lr_probe','func'))))
PY

grep -q 'int lr_probe(void)' "$_T/lr.c" || { echo "❌ 抽体缺 lr_probe" >&2; exit 1; }

cat > "$_T/main.c" <<'C'
#include <dlfcn.h>
#include <stdio.h>
extern int lr_probe(void);
int main(void) {
    int d = lr_probe();                 /* D1：调用者在本模块 → 期望 0 */
    void *h = dlopen("./helper.so", RTLD_NOW);
    if (!h) { fprintf(stderr, "dlopen: %s\n", dlerror()); return 2; }
    int (*fn)(void) = (int (*)(void))dlsym(h, "helper_call_lr");
    if (!fn) { fprintf(stderr, "dlsym 失败\n"); return 2; }
    int e = fn();                       /* D2：调用者在 helper.so → 期望 1 */
    printf("D1(direct)=%d D2(external)=%d\n", d, e);
    return (d == 0 && e == 1) ? 0 : 1;
}
C
cat > "$_T/helper_call.c" <<'C'
/* helper.so：故意【不链】lr_probe，运行时解析主 exe 导出符号
 * （--export-dynamic）—— 于是调用点在 helper.so、函数在主 exe，
 * LR 落在"模块外"，等价于被 hook 的调用链。
 *
 * ⚠️ 禁尾调用是硬约束（2026-11-28 实测）：单句 `return lr_probe();`
 *   在 -O2 下被 clang 编成 `b lr_probe`（tail call，不设 LR）——
 *   进 lr_probe 时 x30 里放的是【helper 的调用者】而非 helper 自身，
 *   恰好落回主 exe 范围 → 判定 0 → 测试假绿。
 *   noinline + volatile sink 让调用必须 `bl`（真设 LR）。
 *   （生产侧同理：Frida 跳板用 `bl` 因为它要返回 hook 点，
 *     所以本壳禁了尾调用才等价。） */
extern int lr_probe(void);
__attribute__((noinline, used))
int helper_call_lr(void) {
    int r = lr_probe();
    __asm__ volatile("" :: "r"(r) : "memory");   /* 副作用，堵死 tail call */
    return r;
}
C

echo "==> 编译主程序 + helper.so（$CC_BIN）"
"$CC_BIN" -O2 -fPIC -D_GNU_SOURCE -o "$_T/lr.o" -c "$_T/lr.c" \
    || { echo "❌ lr.c 编译失败" >&2; exit 1; }
"$CC_BIN" -O2 -D_GNU_SOURCE -o "$_T/test_lr" "$_T/main.c" "$_T/lr.o" \
          -Wl,--export-dynamic -ldl \
    || { echo "❌ 主程序链接失败（--export-dynamic 符号导出？）" >&2; exit 1; }
"$CC_BIN" -O2 -shared -fPIC -D_GNU_SOURCE -o "$_T/helper.so" "$_T/helper_call.c" \
          -fno-optimize-sibling-calls -ldl \
    || { echo "❌ helper.so 编译失败" >&2; exit 1; }

echo "==> 判定 D1/D2"
if OUT="$(cd "$_T" && ./test_lr 2>&1)"; then
    ok "$OUT（D1 本模块内=0，D2 外部 so=1）"
else
    bad "判定不符预期: $OUT（期望 D1=0 D2=1）"
fi

echo "==> 反向验证：反转判定式必须两个都红"
cp "$_T/lr.c" "$_T/lr.c.bak"
python3 - "$_T/lr.c" "$_T/lr_bad.c" <<'PY'
import sys
src, dst = sys.argv[1], sys.argv[2]
s = open(src, encoding='utf-8').read()
old = "if (lr < start || lr >= end) return 1;"
assert old in s, "破坏锚点没找到：lr_probe 的判定式变了？"
s = s.replace(old, "if (lr < start || lr >= end) return 0;", 1)
# lr_probe 函数体末尾的 `return 0;` → `return 1;`（正常路径判反）
i = s.rindex("int lr_probe(void)")
j = s.rindex("return 0;")
assert j > i, "lr_probe 末尾 return 0 没找到"
s = s[:j] + "return 1;" + s[j + len("return 0;"):]
open(dst, "w", encoding="utf-8").write(s)
print("破坏完成：模块外判 0 / 模块内判 1（两项都翻面）")
PY
"$CC_BIN" -O2 -D_GNU_SOURCE -o "$_T/test_lr_bad" "$_T/main.c" "$_T/lr_bad.c" \
          -Wl,--export-dynamic -ldl 2>"$_T/build_bad.log" \
    || { bad "反向验证中止：破坏版编译失败 $(tail -1 "$_T/build_bad.log")"; }
if [ -x "$_T/test_lr_bad" ]; then
    if OUTB="$(cd "$_T" && ./test_lr_bad 2>&1)"; then
        bad "反向验证失败：破坏后仍绿（$OUTB）—— 假断言"
    else
        ok "反向验证：破坏后 D1/D2 翻面（$OUTB），断言咬得住生产逻辑"
    fi
fi
cp "$_T/lr.c.bak" "$_T/lr.c"

echo
echo "=== 结果: $PASS 通过, $FAIL 失败 ==="
[ "$FAIL" -eq 0 ]