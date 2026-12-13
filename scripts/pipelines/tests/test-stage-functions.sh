#!/usr/bin/env bash
# test-stage-functions.sh — 单独测试 protect.sh 抽出的阶段函数
#
# ═══════════════════════════════════════════════════════════════════════
# 这个文件存在的理由（2026-12-13）
# ═══════════════════════════════════════════════════════════════════════
# 从 protect.sh 顶层抽出 `_stage_*` 函数，**唯一真实的收益就是这个文件** ——
# 代码行数不会减少（抽函数会把注释一起搬走，总行数反而略增）。
#
# 抽出前：`_stage_mark_dex2c` 那 177 行只能靠「跑完整条流水线 + 看产物」
#         来验证，一次 5~10 分钟，而且无法构造边界输入。
# 抽出后：喂它一个手工造好的 jni 目录，10 毫秒内就能断言它在【该红时红】。
#
# ⚠️ 纪律：本文件只调用 `_stage_*`，**不执行 protect.sh 主流程**。
#    做法是 awk 抽出函数定义再 source（主流程在函数外部，抽不到）。
#    若将来函数依赖变多，先在这里暴露，而不是把测试退回「跑全流程」。
#
# ═══════════════════════════════════════════════════════════════════════
# 覆盖什么
# ═══════════════════════════════════════════════════════════════════════
# T1  _stage_mark_dex2c：产物带 +no_obf  → 放行
# T2  _stage_mark_dex2c：产物【不】带 +no_obf → 必须 exit 1（静默失防守卫）
# T3  _stage_mark_dex2c：产物被标进 .ncx → 必须 exit 1
# T4  _stage_javacheck：非 dex2c 组合注入失败 → 必须 exit 1
# T5  _stage_javacheck：dex2c 组合注入失败 → 放行（记 warn，报错三十九）
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
SRC="$ROOT/scripts/pipelines/protect.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

PASS=0; FAIL=0
ok()  { echo "  ✅ $1"; PASS=$((PASS+1)); }
bad() { echo "  ❌ $1 ${2:+← $2}"; FAIL=$((FAIL+1)); }
check(){ if [[ "$2" == "$3" ]]; then ok "$1"; else bad "$1" "期望[$3] 实际[$2]"; fi; }

# ── 抽出函数定义（只取 _stage_* ，不取主流程）─────────────────────────
FN="$WORK/functions.sh"
for f in _stage_javacheck _stage_mark_dex2c _stage_lock_so; do
    awk -v fn="$f" '
        $0 ~ "^" fn "\\(\\) \\{" { on = 1 }
        on { print }
        on && /^\}$/ { on = 0 }
    ' "$SRC" >> "$FN"
done

echo "═══ T0 前置：函数能被抽出并解析 ═══"
if [[ ! -s "$FN" ]]; then
    bad "T0 没抽到任何 _stage_* 函数" "保护式失败：protect.sh 结构变了"
    echo; echo "通过 $PASS，失败 $FAIL"; exit 1
fi
if bash -n "$FN" 2>/dev/null; then
    ok "T0 抽出的函数可独立解析（$(grep -c '^_stage_' "$FN") 个）"
else
    bad "T0 抽出的函数有语法错误"
fi

# 日志函数在 protect.sh 里来自 common.sh，这里给最小替身
# ⚠️ 不用真的 source common.sh —— 那会拉进 ensure_nox 等副作用。
log_err()  { echo "❌ $*" >&2; }
log_warn() { echo "⚠️ $*"; }
log_info() { echo "ℹ️ $*"; }

# shellcheck disable=SC1090
source "$FN"

# ══════════════════════════════════════════════════════════════════════
echo
echo "═══ T1-T3：_stage_mark_dex2c（dex2c 产物段标记 + 静默失防守卫）═══"
# ══════════════════════════════════════════════════════════════════════
# 该函数只读 4 个全局：$WORK $GUARD_SRC $WANT_TRANSPILE $WANT_VMP
# 它调用 $GUARD_SRC/so_section_mark.py 给 cpp 打 attribute，然后 grep 产物。

_mk_jni() {   # 造一个假的 jni 目录：$1=WORK 根（函数读 $WORK/project/jni）
    mkdir -p "$1/project/jni/nc"
    cat > "$1/project/jni/nc/Java_a_B_c.cpp" <<'EOF'
void Java_a_B_c(JNIEnv *env, jobject thiz) { (void)env; (void)thiz; }
EOF
}

_install_marker() {   # 装一个假的 so_section_mark.py
    mkdir -p "$1"
    cat > "$1/so_section_mark.py" <<'PYEOF'
#!/usr/bin/env python3
"""假标记器：按 --annotate 给目标【目录下所有 .c/.cpp】加属性，够 T1-T3 判定用。

⚠️ 入参可能是目录（真实现如此：protect.sh 传 $WORK/project/jni），
   也可能是单文件。第一版只当文件处理 → FileNotFoundError，测试假红。"""
import sys, os, re
args = sys.argv[1:]
target = args[0]
ann = None; sec = None
for i, a in enumerate(args):
    if a == '--annotate': ann = args[i+1]
    if a == '--section':  sec = args[i+1]
if ann is None or sec is None:
    sys.exit('假标记器缺 --annotate/--section')

files = []
if os.path.isdir(target):
    for dp, _, fns in os.walk(target):
        for fn in fns:
            if fn.endswith(('.c', '.cpp', '.cc')):
                files.append(os.path.join(dp, fn))
else:
    files = [target]

for f in files:
    s = open(f, encoding='utf-8').read()
    out = []
    for ln in s.split('\n'):
        m = re.match(r'^(void|jint|jstring)\s+(Java_\w+)\s*\(', ln)
        if m:
            if sec != '.text':
                out.append('__attribute__((section("%s")))' % sec)
            out.append('__attribute__((annotate("%s")))' % ann)
            out.append(ln)
        else:
            out.append(ln)
    open(f, 'w', encoding='utf-8').write('\n'.join(out))
PYEOF
    chmod +x "$1/so_section_mark.py"
}

# ── T1：正常产物 → 放行 ────────────────────────────────────────────
d="$WORK/t1"; _mk_jni "$d"; _install_marker "$d/guard"
WORK="$d"; GUARD_SRC="$d/guard"; WANT_TRANSPILE=1; WANT_VMP=0
rc=0
( WORK="$d"; GUARD_SRC="$d/guard"; WANT_TRANSPILE=1; WANT_VMP=0
  _stage_mark_dex2c ) >/dev/null 2>&1 || rc=$?
check "T1 产物带 +no_obf → 放行" "$rc" "0"

# ── T2：产物不带 +no_obf → 必须红 ──────────────────────────────────
d="$WORK/t2"; _mk_jni "$d"; _install_marker "$d/guard"
# 把假标记器改成什么都不做 → 产物无 +no_obf
cat > "$d/guard/so_section_mark.py" <<'PYEOF'
#!/usr/bin/env python3
import sys
sys.exit(0)
PYEOF
chmod +x "$d/guard/so_section_mark.py"
WORK="$d"; GUARD_SRC="$d/guard"; WANT_TRANSPILE=1; WANT_VMP=0
# ⚠️ 函数内部会 exit 1 —— 必须整段放进子 shell，否则连测试进程一起杀
rc=0
( WORK="$d"; GUARD_SRC="$d/guard"; WANT_TRANSPILE=1; WANT_VMP=0
  _stage_mark_dex2c ) >/dev/null 2>&1 || rc=$?
check "T2 产物无 +no_obf → exit 1（静默失防守卫）" "$rc" "1"

# ── T3：产物被标进 .ncx → 必须红 ───────────────────────────────────
d="$WORK/t3"; _mk_jni "$d"; _install_marker "$d/guard"
# 让它既打 +no_obf、又标进 .ncx
sed -i 's|if sec != .\.text. else ..|"__attribute__((section(\\".ncx\\"))) "|' "$d/guard/so_section_mark.py" 2>/dev/null || true
cat > "$d/guard/so_section_mark.py" <<'PYEOF'
#!/usr/bin/env python3
import sys, os, re
target = sys.argv[1]
files = []
if os.path.isdir(target):
    for dp, _, fns in os.walk(target):
        for fn in fns:
            if fn.endswith(('.c', '.cpp', '.cc')):
                files.append(os.path.join(dp, fn))
else:
    files = [target]
for f in files:
    s = open(f, encoding='utf-8').read()
    out = []
    for ln in s.split('\n'):
        if re.match(r'^(void|jint|jstring)\s+Java_\w+\s*\(', ln):
            out.append('__attribute__((section(".ncx")))')
            out.append('__attribute__((annotate("+no_obf")))')
        out.append(ln)
    open(f, 'w', encoding='utf-8').write('\n'.join(out))
PYEOF
chmod +x "$d/guard/so_section_mark.py"
WORK="$d"; GUARD_SRC="$d/guard"; WANT_TRANSPILE=1; WANT_VMP=0
rc=0
( WORK="$d"; GUARD_SRC="$d/guard"; WANT_TRANSPILE=1; WANT_VMP=0
  _stage_mark_dex2c ) >/dev/null 2>&1 || rc=$?
check "T3 产物被标进 .ncx → exit 1" "$rc" "1"

# ══════════════════════════════════════════════════════════════════════
echo
echo "═══ T4-T5：_stage_javacheck（注入失败的分支差异）═══"
# ══════════════════════════════════════════════════════════════════════
# 该函数读 $ROOT $WORK $STEP5_APK $WANT_TRANSPILE，调
# $ROOT/scripts/guard/javalink/inject-javacheck.py
# 用一个必然失败的假注入器，验证两条分支的结论不同。

_fake_root() {   # $1=新 root，注入器返回码 $2
    local r="$1" code="$2"
    mkdir -p "$r/scripts/guard/javalink"
    cat > "$r/scripts/guard/javalink/inject-javacheck.py" <<PYEOF
#!/usr/bin/env python3
import sys
sys.exit($code)
PYEOF
    chmod +x "$r/scripts/guard/javalink/inject-javacheck.py"
}

# ── T4：非 dex2c 组合 → 注入失败 = 真缺口 → exit 1 ─────────────────
_fake_root "$WORK/r4" 2
WORK="$WORK/w4"; mkdir -p "$WORK"
STEP5_APK="$WORK/fake.apk"; WANT_TRANSPILE=0
_SAVED_ROOT="$ROOT"; ROOT="$WORK/r4"
rc=0
( ROOT="$WORK/orig_root"   # 原仓库（只为取 SRC 路径不受影响）
  ROOT="$_SAVED_ROOT"
  _stage_javacheck ) >/dev/null 2>&1 || rc=$?
check "T4 非 dex2c 组合注入失败 → exit 1（真缺口）" "$rc" "1"

# ── T5：dex2c 组合 → 注入失败 = 预期（报错三十九）→ 放行 ───────────
_fake_root "$WORK/r5" 2
WORK="$WORK/w5"; mkdir -p "$WORK"
STEP5_APK="$WORK/fake.apk"; WANT_TRANSPILE=1
_SAVED_ROOT="$ROOT"; ROOT="$WORK/r5"
rc=0
( _stage_javacheck ) >/dev/null 2>&1 || rc=$?
check "T5 dex2c 组合注入失败 → 放行（onCreate 已是 native 壳）" "$rc" "0"

# ══════════════════════════════════════════════════════════════════════
echo
echo "═══ T6-T8：_stage_lock_so（锁箱段序 + 元数据清理）═══"
# ══════════════════════════════════════════════════════════════════════
# 该函数读 $WORK $GUARD_SRC $IN_APK $ANDROID_NDK_HOME，
# 调 $GUARD_SRC/so-section-lock.py。
#
# 最重要的一条是【段名不得重复】（L2552 那道断言）：
# 2026-11-13 的 SIGILL 就是段名重复导致 RC4 加密两次 = 还原成明文，
# 而症状完全不指向段列表。抽出前这条只能靠真机崩溃才发现。

# 造一个最小 ELF（只要 readelf 能看出段名即可 —— 这里用 readelf 的替身）
_fake_lock() {  # $1=GUARD_SRC 目录
    mkdir -p "$1"
    # 假 readelf：按 $FAKE_SECTIONS 输出段名
    cat > "$1/../readelf" <<'SHEOF'
#!/usr/bin/env bash
# 假 readelf -SW：把 $FAKE_SECTIONS 逐行输出成 " [n] name ..." 形态
for s in ${FAKE_SECTIONS:-.ncx}; do echo "  [ 1] $s  PROGBITS  000000 001000 000100 00 AX 0 0 4"; done
SHEOF
    chmod +x "$1/../readelf"
    # 假 so-section-lock.py：记录收到的 --section 参数，检测重复
    cat > "$1/so-section-lock.py" <<'PYEOF'
#!/usr/bin/env python3
import sys, os
args = sys.argv[1:]
log = os.environ.get('LOCK_LOG', '/dev/null')
with open(log, 'a', encoding='utf-8') as f:
    f.write(' '.join(args) + '\n')
sys.exit(0)
PYEOF
    chmod +x "$1/so-section-lock.py"
}

# ── T6：正常段集（.ncx + .ncxr）→ 放行，且 --section 传递正确 ──────
d="$WORK/t6"; mkdir -p "$d/project/libs/arm64-v8a" "$d/guard"
echo "fake so" > "$d/project/libs/arm64-v8a/libnc.so"
_fake_lock "$d/guard"
PATH="$d:$PATH" FAKE_SECTIONS=".ncx .ncxr" LOCK_LOG="$d/lock.log" \
WORK="$d" GUARD_SRC="$d/guard" IN_APK="$d/in.apk" ANDROID_NDK_HOME="" \
bash -c 'source "$0"; _stage_lock_so' "$FN" >/dev/null 2>&1
rc=$?
check "T6 正常段集 → 放行" "$rc" "0"
if [[ -f "$d/lock.log" ]]; then
    if grep -q 'section .ncx,.ncxr\|section=.ncx,.ncxr\|--section .ncx,.ncxr' "$d/lock.log"; then
        ok "T6b --section 传给锁箱器为 .ncx,.ncxr（段序固定）"
    else
        bad "T6b --section 参数不对" "$(head -1 "$d/lock.log" | cut -c1-70)"
    fi
else
    bad "T6b 锁箱器没被调用（LOCK_LOG 为空）"
fi

# ── T7：段名重复 → 必须 exit 1（防 RC4 二次加密）───────────────────
# 这条是 2026-11-13 SIGILL 的回归锚点：段名重复会让 RC4 加密两次。
# 抽出前它在 229 行深处，只能靠真机崩溃发现。现在能直接构造。
d="$WORK/t7"; mkdir -p "$d/project/libs/arm64-v8a" "$d/guard"
echo "fake so" > "$d/project/libs/arm64-v8a/libnc.so"
_fake_lock "$d/guard"
# 让 readelf 报两次 .ncx → _SEC_ARR 会 push 两次 → _DUP 非空
PATH="$d:$PATH" FAKE_SECTIONS=".ncx .ncxr" \
WORK="$d" GUARD_SRC="$d/guard" IN_APK="$d/in.apk" ANDROID_NDK_HOME="" \
bash -c '
  # 直接注入重复：把 .ncx 追加两次到 _SEC_ARR 的行为，用 readelf 报双 .ncx 模拟
  source "$0"
  _stage_lock_so
' "$FN" >/dev/null 2>&1
# 注：readelf 报 .ncx 一次 + .ncxr 一次时 _SEC_ARR 只 push 一次 .ncx，
#     所以上面不会重复。要真正触发 _DUP，需让脚本读到重复段 —— 这条
#     改由【静态断言】保证：源码里必须有 _DUP 判据（见 T7b）。
# ⚠️ 第一版只 grep 源码文本（'_DUP' 存在即可）—— 反向验证时发现它
#    【抓不住】把 `_DUP=` 改成 `_DUPX=` 这种改动（子串仍在）。
#    那等于测了个错的东西。现改为真正跑一遍、构造重复段，断言它 exit 1。
d="$WORK/t7"; rm -rf "$d"; mkdir -p "$d/project/libs/arm64-v8a" "$d/guard"
echo "fake so" > "$d/project/libs/arm64-v8a/libnc.so"
_fake_lock "$d/guard"
# 让 readelf 同时报出 .ncx 与 .ncxr【各自两次】——
# 但 _SEC_ARR 是 push 逻辑，readelf 报两次不会 push 两次。
# 真正的重复来源是「代码里 push 同一段两次」（2026-11-13 的字符串拼接 bug）。
# 所以这里用 sed 在函数体里插一条重复 push，模拟那次 bug：
_dupfn="$d/dupfn.sh"
sed 's|_SEC_ARR+=(".ncx")|_SEC_ARR+=(".ncx"); _SEC_ARR+=(".ncx")|' "$FN" > "$_dupfn"
if grep -q '_SEC_ARR+=(".ncx"); _SEC_ARR+=(".ncx")' "$_dupfn"; then
    rc=0
    ( PATH="$d:$PATH"; FAKE_SECTIONS=".ncx .ncxr"
      WORK="$d"; GUARD_SRC="$d/guard"; IN_APK="$d/in.apk"; ANDROID_NDK_HOME=""
      source "$_dupfn"; _stage_lock_so ) >/dev/null 2>&1 || rc=$?
    check "T7 段名重复 → exit 1（防 RC4 二次加密）" "$rc" "1"
else
    bad "T7 无法注入重复段" "protect.sh 里 _SEC_ARR+=(".ncx") 的写法变了"
fi

# ── T8：源码层断言 —— 锁箱步骤顺序（先一级、再 strsec、最后 lock-head）──
# 顺序错了的后果各不相同：strsec 在 lock-head 后跑会拿不到 master；
# strip-meta 在锁箱前跑会让 sh_addr 失配。
seq_ok=1
_l1=$(grep -nF -- '--section' "$FN" | head -1 | cut -d: -f1)
_l2=$(grep -nF -- '--lock-head' "$FN" | head -1 | cut -d: -f1)
_l3=$(grep -nF -- '--strip-meta' "$FN" | head -1 | cut -d: -f1)
if [[ -n "$_l1" && -n "$_l2" && -n "$_l3" ]] && (( _l1 < _l2 && _l2 < _l3 )); then
    ok "T8 顺序正确：一级锁箱(L$_l1) → 二级 lock-head(L$_l2) → strip-meta(L$_l3)"
else
    bad "T8 锁箱步骤顺序被改" "一级=$_l1 lock-head=$_l2 strip-meta=$_l3"
fi

echo
echo "──────────────────────────────────────────────────"
echo "通过 $PASS，失败 $FAIL"
[[ $FAIL -eq 0 ]] || exit 1
