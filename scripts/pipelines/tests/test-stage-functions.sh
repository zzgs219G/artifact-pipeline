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
# T9  _stage_assert_hide_load：系统库 / 原包旧缺失依赖不误报（只查本次新增）
# T10 _stage_assert_hide_load：注入写错名（a.so）→ 必须 exit 4
# T11 _stage_assert_hide_load：写了 libnc.so 但包里没有文件 → 必须 exit 3
# T12 _stage_assert_hide_load：没有业务 so（只有 libnc.so）→ 不适用，放行
# T13 _use_byte_layer：贴顶 + jar 无 DexSplit → 只报贴顶/无 DexSplit，不报缺 jar（B9）
# T14 _use_byte_layer：贴顶 + jar 有 DexSplit → 放行并置 NEED_BYTE_SPLIT=1
# T15 _use_byte_layer：池有余量 + jar 无 DexSplit → 放行，不置拆分标志
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
REPO_ROOT="$ROOT"     # T4 之后 ROOT 会被替身覆盖，临时夹具仍要读真仓库
SRC="$ROOT/scripts/pipelines/protect.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

PASS=0; FAIL=0
ok()  { echo "  ✅ $1"; PASS=$((PASS+1)); }
bad() { echo "  ❌ $1 ${2:+← $2}"; FAIL=$((FAIL+1)); }
check(){ if [[ "$2" == "$3" ]]; then ok "$1"; else bad "$1" "期望[$3] 实际[$2]"; fi; }

# ── 抽出函数定义（只取 _stage_* ，不取主流程）─────────────────────────
FN="$WORK/functions.sh"
for f in _stage_javacheck _stage_mark_dex2c _stage_lock_so _stage_assert_hide_load \
         _core_needs_so _use_byte_layer _dex_has_room _selected_modules; do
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

# 调用处的兜底告警块（BYTE_LAYER=0 … fi）：B9 误报就发生在 else 的「缺 jar」里
BLOCK="$WORK/byte_layer_block.sh"
awk '/^BYTE_LAYER=0$/{on=1} on{print} on && /^fi$/{exit}' "$SRC" > "$BLOCK"

# 日志函数在 protect.sh 里来自 common.sh，这里给最小替身
# ⚠️ 不用真的 source common.sh —— 那会拉进 ensure_nox 等副作用。
log_err()  { echo "❌ $*" >&2; }
log_warn() { echo "⚠️ $*"; }
log_info() { echo "ℹ️ $*"; }
# _use_byte_layer 需要现场编桥接 class；本测试只验判据，stub 掉 javac 步骤
_ensure_dexbytes_classes() { return 0; }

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

# ══════════════════════════════════════════════════════════════════════
echo
echo "═══ T9-T12：_stage_assert_hide_load（只查本次新增的 DT_NEEDED）═══"
# ══════════════════════════════════════════════════════════════════════
# 2026-12-25 云端 run 51805896348：断言把系统库（libz/libEGL/libmediandk…）
# 和原包自带悬空依赖（libc++_shared/libplt-unwind…）当成本次注入的 ghost →
# 误杀真实包。判据改为：输入 APK 里就有的 needed 不管，新增的只允许 libnc.so。
# 用 test_inject_needed.py 的 build_elf 造最小合法 ELF，不复制构造器。

_mk_hide_apk() {   # $1=输出 apk；其余参数 "路径|needed1,needed2"
    local out="$1"; shift
    REPO_ROOT="$REPO_ROOT" python3 - "$out" "$@" <<'PYEOF'
import sys, os, zipfile, struct, ast
out = sys.argv[1]
src_path = os.path.join(os.environ['REPO_ROOT'], 'scripts/repack/tests/test_inject_needed.py')
tree = ast.parse(open(src_path, encoding='utf-8').read())
fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'build_elf')
ns = {'struct': struct}
exec(compile(ast.Module(body=[fn], type_ignores=[]), src_path, 'exec'), ns)
build_elf = ns['build_elf']
with zipfile.ZipFile(out, 'w') as z:
    for spec in sys.argv[2:]:
        path, _, needed = spec.partition('|')
        nds = tuple(x for x in needed.split(',') if x)
        z.writestr(path, build_elf(True, needed=nds, soname=path.rsplit('/', 1)[-1]))
PYEOF
}

# ── T9：系统库 + 原包旧缺失依赖；本次只新增 libnc.so → 必须放行 ──────
d="$WORK/t9"; mkdir -p "$d"
_mk_hide_apk "$d/in.apk" \
  'lib/arm64-v8a/libfoo.so|libc.so,libz.so,libgone.so'
_mk_hide_apk "$d/unsigned.apk" \
  'lib/arm64-v8a/libfoo.so|libc.so,libz.so,libgone.so,libnc.so' \
  'lib/arm64-v8a/libnc.so|'
rc=0
( ROOT="$REPO_ROOT"; WORK="$d"; IN_APK="$d/in.apk"; _stage_assert_hide_load ) >/dev/null 2>&1 || rc=$?
check "T9 原包已有的系统库/缺失依赖不误报 → 放行" "$rc" "0"

# ── T10：注入写错名 a.so（同包另一 so 正常有 libnc.so）→ 必须 exit 4 ──
d="$WORK/t10"; mkdir -p "$d"
_mk_hide_apk "$d/in.apk" \
  'lib/arm64-v8a/libgood.so|libc.so' \
  'lib/arm64-v8a/libbad.so|libc.so'
_mk_hide_apk "$d/unsigned.apk" \
  'lib/arm64-v8a/libgood.so|libc.so,libnc.so' \
  'lib/arm64-v8a/libbad.so|libc.so,a.so' \
  'lib/arm64-v8a/libnc.so|'
rc=0; out=""
out="$( ROOT="$REPO_ROOT"; WORK="$d"; IN_APK="$d/in.apk"; _stage_assert_hide_load 2>&1 )" || rc=$?
check "T10 注入新增非 libnc.so 的依赖名 → 失败" "$rc" "1"
if [[ "$out" == *"不是 libnc.so"* && "$out" == *"NEEDED a.so"* ]]; then
    ok "T10b 报错文案点出写错的 a.so"
else
    bad "T10b 报错文案没点出 a.so" "$(echo "$out" | tail -3 | tr '\n' ' ' | cut -c1-120)"
fi

# ── T11：needed 写了 libnc.so 但包里没有该文件 → 必须失败（rc=3） ────
d="$WORK/t11"; mkdir -p "$d"
_mk_hide_apk "$d/in.apk" 'lib/arm64-v8a/libfoo.so|libc.so'
_mk_hide_apk "$d/unsigned.apk" 'lib/arm64-v8a/libfoo.so|libc.so,libnc.so'
rc=0; out=""
out="$( ROOT="$REPO_ROOT"; WORK="$d"; IN_APK="$d/in.apk"; _stage_assert_hide_load 2>&1 )" || rc=$?
check "T11 挂了 libnc.so 但包内无该文件 → 失败" "$rc" "1"
if [[ "$out" == *"包里没有 libnc.so"* ]]; then
    ok "T11b 报错点出缺 libnc.so 文件"
else
    bad "T11b 报错文案不对" "$(echo "$out" | tail -2 | tr '\n' ' ' | cut -c1-120)"
fi

# ── T12：只有 libnc.so、没有业务 so → 本层不适用，放行 ───────────────
d="$WORK/t12"; mkdir -p "$d"
_mk_hide_apk "$d/in.apk" 'lib/arm64-v8a/libnc.so|'
_mk_hide_apk "$d/unsigned.apk" 'lib/arm64-v8a/libnc.so|'
rc=0
( ROOT="$REPO_ROOT"; WORK="$d"; IN_APK="$d/in.apk"; _stage_assert_hide_load ) >/dev/null 2>&1 || rc=$?
check "T12 无业务 so → 本层不适用，放行" "$rc" "0"

# ══════════════════════════════════════════════════════════════════════
echo
echo "═══ T13-T15：_use_byte_layer 贴顶判据与误报拦截（B9）═══"
# ══════════════════════════════════════════════════════════════════════
# 旧问题：贴顶时 _dex_has_room 打「贴顶」、调用处兜底 else 又补打「缺 jar/桥接 class」。
# 现在：_dex_has_room 静默返回，_use_byte_layer 按真实原因打一次并置 _BL_WARNED；
#       有 DexSplit 时改标 NEED_BYTE_SPLIT=1 继续走字节层。

# 造一个只含最小 dex 头的 APK 夹具；$2=method_ids_size
_mk_dex_apk() {
    python3 - "$1" "$2" <<'PYEOF'
import struct, sys, zipfile
out, methods = sys.argv[1], int(sys.argv[2])
b = bytearray(112)
b[0:8] = b'dex\n035\x00'
struct.pack_into('<I', b, 0x20, 112)        # file_size
struct.pack_into('<I', b, 0x24, 112)        # header_size
struct.pack_into('<I', b, 0x28, 0x12345678) # endian_tag
struct.pack_into('<I', b, 0x58, methods)    # method_ids_size
with zipfile.ZipFile(out, 'w') as z:
    z.writestr('classes.dex', bytes(b))
PYEOF
}

# 造一个临时 ROOT：tools/ 三个 jar 在；lib-dex.py 在；DexSplit.class 按参数决定有无
_mk_bl_root() {
    local root="$1" has_split="$2"
    mkdir -p "$root/tools" "$root/scripts/lib"
    cp "$REPO_ROOT/scripts/lib/lib-dex.py" "$root/scripts/lib/lib-dex.py"
    python3 - "$root/tools" "$has_split" <<'PYEOF'
import os, sys, zipfile
tools, has_split = sys.argv[1], sys.argv[2] == '1'
for name in ('dexpatcher.jar', 'kotlin-stdlib.jar', 'smali-dexlib2.jar'):
    with zipfile.ZipFile(os.path.join(tools, name), 'w') as z:
        z.writestr('META-INF/MANIFEST.MF', 'Manifest-Version: 1.0\n')
        if name == 'dexpatcher.jar' and has_split:
            z.writestr('dexpatcher/DexSplit.class', b'x')
PYEOF
}

# 跑一次 _use_byte_layer，输出统一带 RC/SPLIT/WARN
_run_bl() {   # $1=ROOT $2=IN_APK
    ROOT="$1"; IN_APK="$2"
    WANT_TRANSPILE=0 WANT_ANTIDIFF=1 WANT_SIGCHECK=1 WANT_STRINGENC=0
    STUB_IMPL=native LINK_STUB=0 WANT_PROFILEABLE=0 WANT_ENVCHECK=0 WANT_NATIVE_STUB=0
    NEED_BYTE_SPLIT=0 _BL_WARNED=0 DEX_INJECT_NEED=16
    local rc=0
    _use_byte_layer
    rc=$?
    printf 'RC=%s SPLIT=%s WARN=%s\n' "$rc" "$NEED_BYTE_SPLIT" "$_BL_WARNED"
}

# 跑 protect.sh 真实的调用处兜底块（含 else 里的「缺 jar」告警）
_run_bl_block() {   # $1=ROOT $2=IN_APK
    ROOT="$1"; IN_APK="$2"
    WANT_TRANSPILE=0 WANT_ANTIDIFF=1 WANT_SIGCHECK=1 WANT_STRINGENC=0
    STUB_IMPL=native LINK_STUB=0 WANT_PROFILEABLE=0 WANT_ENVCHECK=0 WANT_NATIVE_STUB=0
    DEX_INJECT_NEED=16
    # shellcheck disable=SC1090
    source "$BLOCK"
    printf 'BYTE=%s SPLIT=%s WARN=%s\n' "$BYTE_LAYER" "$NEED_BYTE_SPLIT" "$_BL_WARNED"
}

# T13：贴顶 + jar 无 DexSplit → 失败，报贴顶/无 DexSplit，不报「缺 dexpatcher.jar」
d="$WORK/t13"; mkdir -p "$d"
_mk_dex_apk "$d/top.apk" 65530
_mk_bl_root "$d/root" 0
out="$(_run_bl "$d/root" "$d/top.apk" 2>&1)"
if [[ "$out" == *"RC=1 SPLIT=0 WARN=1"* && "$out" == *"贴顶"* && "$out" == *"无 DexSplit"* ]]; then
    ok "T13 贴顶且无 DexSplit → 失败并只报贴顶/无 DexSplit"
else
    bad "T13 贴顶且无 DexSplit 行为不对" "$(echo "$out" | tr '\n' ' ' | cut -c1-180)"
fi
if [[ "$out" != *"缺 dexpatcher.jar"* && "$out" != *"缺 jar"* ]]; then
    ok "T13b 不再误报「缺 dexpatcher.jar / 缺 jar」"
else
    bad "T13b 出现缺 jar 误报" "$(echo "$out" | tr '\n' ' ' | cut -c1-180)"
fi
if grep -q 'if \[\[ \$_BL_WARNED -eq 0' "$SRC"; then
    ok "T13c 调用处兜底 else 受 _BL_WARNED 守卫"
else
    bad "T13c 调用处兜底 else 缺 _BL_WARNED 守卫"
fi

# T13d：真实调用处兜底块也不能补打「缺 jar」（旧 bug 的现场）
out="$(_run_bl_block "$d/root" "$d/top.apk" 2>&1)"
if [[ "$out" == *"BYTE=0 SPLIT=0 WARN=1"* && "$out" == *"贴顶"* && "$out" != *"缺 dexpatcher.jar"* ]]; then
    ok "T13d 调用处 else 不再补打「缺 dexpatcher.jar」"
else
    bad "T13d 调用处仍有缺 jar 误报" "$(echo "$out" | tr '\n' ' ' | cut -c1-200)"
fi

# T14：贴顶 + jar 有 DexSplit → 放行，置 NEED_BYTE_SPLIT=1
d="$WORK/t14"; mkdir -p "$d"
_mk_dex_apk "$d/top.apk" 65530
_mk_bl_root "$d/root" 1
out="$(_run_bl "$d/root" "$d/top.apk" 2>&1)"
if [[ "$out" == *"RC=0 SPLIT=1 WARN=0"* && "$out" == *"贴顶"* && "$out" == *"DexSplit 拆分"* ]]; then
    ok "T14 贴顶且有 DexSplit → 放行并标记拆分"
else
    bad "T14 贴顶且有 DexSplit 行为不对" "$(echo "$out" | tr '\n' ' ' | cut -c1-180)"
fi

# T14b：真实调用处兜底块：有 DexSplit 时启用字节层、不出现「未启用」
out="$(_run_bl_block "$d/root" "$d/top.apk" 2>&1)"
if [[ "$out" == *"BYTE=1 SPLIT=1"* && "$out" == *"dex 字节层已启用"* && "$out" != *"未启用"* ]]; then
    ok "T14b 调用处启用字节层并标记拆分"
else
    bad "T14b 调用处没启用字节层" "$(echo "$out" | tr '\n' ' ' | cut -c1-200)"
fi

# T15：池有余量 + jar 无 DexSplit → 放行，不标拆分、不告警
d="$WORK/t15"; mkdir -p "$d"
_mk_dex_apk "$d/ok.apk" 100
_mk_bl_root "$d/root" 0
out="$(_run_bl "$d/root" "$d/ok.apk" 2>&1)"
if [[ "$out" == *"RC=0 SPLIT=0 WARN=0"* && "$out" != *"未启用"* ]]; then
    ok "T15 池有余量且无 DexSplit → 正常放行不告警"
else
    bad "T15 池有余量行为不对" "$(echo "$out" | tr '\n' ' ' | cut -c1-180)"
fi

# ══════════════════════════════════════════════════════════════════════
echo
echo "═══ T16：_selected_modules（勾选日志只列真正勾的模块，待办 B10）═══"
# ══════════════════════════════════════════════════════════════════════
# 原 bug：日志写死 5 个名字（sigcheck → dex2c → stringenc → anti-diff → packer），
# 只勾 sigcheck+anti-diff 的构建（run 52121013729）也照打 dex2c/stringenc/packer。
_sel() {   # $1..$7 = 各 WANT_* 值（0/1），按 protect.sh 的顺序
    ( WANT_SIGCHECK="$1"; WANT_DEX2C="$2"; WANT_STRINGENC="$3"; WANT_ANTIDIFF="$4"
      WANT_ENVCHECK="$5"; WANT_OBFUSCATE="$6"; WANT_PACKER="$7"
      _selected_modules )
}

got="$(_sel 1 0 0 1 0 0 0)"
check "T16 只勾 sigcheck+anti-diff → 只列出这两个" "$got" "sigcheck → anti-diff"
if [[ "$got" != *dex2c* && "$got" != *stringenc* && "$got" != *packer* ]]; then
    ok "T16b 不再出现未勾选的 dex2c/stringenc/packer"
else
    bad "T16b 出现了未勾选的模块名" "$got"
fi

got="$(_sel 0 0 0 0 1 0 0)"
check "T16c 只勾 envcheck → 只列 envcheck" "$got" "envcheck"

got="$(_sel 1 1 1 1 1 1 1)"
check "T16d 7 项全勾 → 顺序与 protect.sh 一致（含 envcheck/obfuscate）" "$got" \
      "sigcheck → dex2c → stringenc → anti-diff → envcheck → obfuscate → packer"

# T16e：名字个数恒等于 $TOTAL（同一个 7 项集合）—— 防「数字与名字对不上」复发
bad_cnt=0
for mask in 1 2 4 8 16 32 64 3 5 17 21 63 127; do
    v=(); for i in 0 1 2 3 4 5 6; do v+=($(( (mask >> i) & 1 ))); done
    names="$(_sel "${v[@]}")"
    n=$(( $(printf '%s' "$names" | grep -o ' → ' | wc -l) + 1 ))
    t=0; for i in "${v[@]}"; do t=$((t+i)); done
    [[ "$n" -eq "$t" ]] || { bad_cnt=$((bad_cnt+1)); echo "    mask=$mask 名字 $n 个 vs 总数 $t" >&2; }
done
if [[ $bad_cnt -eq 0 ]]; then
    ok "T16e 13 组掩码下：名字个数 == 勾选总数"
else
    bad "T16e 名字个数与勾选总数不一致（$bad_cnt 组）"
fi

# T16f：调用点必须真的用 $(_selected_modules)，不是写死名单（反向验证的抓手）
#      —— 上面 T16a-d 只测函数本体；把日志行改回写死的 5 个名字时它们照样绿。
LOG_LINE="$(grep -n 'log "勾选 \$TOTAL 个模块' "$SRC" | head -1 | cut -d: -f2-)"
if printf '%s' "$LOG_LINE" | grep -q '_selected_modules'; then
    ok "T16f 日志行引用 _selected_modules（未写死模块名单）"
else
    bad "T16f 日志行没引用 _selected_modules" "$LOG_LINE"
fi
# 真把日志行跑一遍（log 换成 echo），确认输出里只有勾的模块
run_log_line() {
    ( WANT_SIGCHECK=1; WANT_DEX2C=0; WANT_STRINGENC=0; WANT_ANTIDIFF=1
      WANT_ENVCHECK=0; WANT_OBFUSCATE=0; WANT_PACKER=0; TOTAL=2
      log() { echo "$*"; }; _selected_modules() { :; }
      source "$FN"; eval "$LOG_LINE" ) 2>/dev/null
}
gotlog="$(run_log_line)"
if [[ "$gotlog" == *"勾选 2 个模块"* && "$gotlog" == *"sigcheck → anti-diff"* \
      && "$gotlog" != *dex2c* && "$gotlog" != *stringenc* && "$gotlog" != *packer* ]]; then
    ok "T16g 日志行实跑：只勾 2 个 → 打印「勾选 2 个模块 … sigcheck → anti-diff」"
else
    bad "T16g 日志行实跑输出不对" "$gotlog"
fi

echo
echo "──────────────────────────────────────────────────"
echo "通过 $PASS，失败 $FAIL"
[[ $FAIL -eq 0 ]] || exit 1
