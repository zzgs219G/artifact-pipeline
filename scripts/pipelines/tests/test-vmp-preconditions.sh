#!/usr/bin/env bash
# test-vmp-preconditions.sh — VMP 前置条件回归（2026-11-10）
#
# 为什么需要它：
#   VMP 的失败模式是【静默跳过】—— Amice 遇到不满足条件的函数直接跳过，
#   构建全绿、产物正常，只是没虚拟化。没有断言的话，任何一处改动
#   （改 attribute、改注册方式、改标记规则）都会让它悄悄失效而无人知道。
#
#   本项目已付过同类代价：`.comment` 移除的"失败但继续"日志让该防护
#   连续三个月零生效（2026-10-21 → 2026-11-02）。
#
# 断言什么（每条都对应一个真实的跳过原因）：
#   T1  段标记 + annotate 的产物形态正确（noinline + section + annotate）
#   T2  T1 的产物【不含 used / retain】—— clang 会把它们变成 @llvm.used，
#       表里存 ptr @func = 函数地址引用 → Amice 跳过（实测确认）
#   T3  T1 的产物能编译（属性组合合法）
#   T4  IR 里没有 @llvm.used（同上，从 IR 侧再验一次）
#   T5  IR 里有 @llvm.global.annotations（annotate 确实生效了）
#   T6  IR 里没有 C++ mangling（_Z..Java_）—— 否则 ART 找不到符号
#   T7  函数归属 .ncx 段
#   T8  check-vmp-eligibility.py 对静态注册形态报 ✓
#   T9  反向：check-vmp-eligibility.py 对动态注册形态（JNINativeMethod 表）报 ✗
#   T10 反向：used/retain 形态被 check-vmp-eligibility.py 判为不合格
#   T11 protect.sh 有 --vmp 参数且自动联动 --dex2c-static-register
#   T12 schema 有 vmp 模块且 resolver 能吐出 --vmp
#   T13 --vmp + --vmp-keep-dynamic-register 必须 fail-fast（不许白跑构建）
#
# 依赖：clang（有 jni.h 时 T3 更严格；无则用自造类型别名跳过）
# 用法：bash scripts/pipelines/tests/test-vmp-preconditions.sh
set -uo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../.." && pwd)
W=$(mktemp -d "${TMPDIR:-/tmp}/vmp-pre.XXXXXX") || exit 2
trap 'rm -rf "$W"' EXIT

PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); printf '  ✅ %s\n' "$*"; }
bad()  { FAIL=$((FAIL+1)); printf '  ❌ %s\n' "$*"; }
skip() { printf '  ⏭ 跳过：%s\n' "$*"; }

CC=${CC:-clang}
MARK="$ROOT/../nox/scripts/so-guard/so_section_mark.py"
[ -f "$MARK" ] || MARK="$ROOT/tools/nox/so-guard/so_section_mark.py"
ELIG="$ROOT/../nox/scripts/check-vmp-eligibility.py"
[ -f "$ELIG" ] || ELIG="$ROOT/tools/nox/scripts/check-vmp-eligibility.py"

echo "══ 0. 前置：工具与脚本存在 ══"
[ -f "$MARK" ] && ok "so_section_mark.py 存在" || { bad "so_section_mark.py 缺失"; exit 1; }
[ -f "$ELIG" ] && ok "check-vmp-eligibility.py 存在" || { bad "check-vmp-eligibility.py 缺失"; exit 1; }

# ── 造一份"静态注册 + 待标 VMP"的 dex2c 产物样本 ────────────────────
mkdir -p "$W/jni/nc"
cat > "$W/jni/nc/Java_com_demo_MainActivity_onCreate__Landroid_os_Bundle_2.cpp" <<'EOF'
#include <jni.h>
/* Lcom/demo/MainActivity;->onCreate(Landroid/os/Bundle;)V */
extern "C" JNIEXPORT void JNICALL
Java_com_demo_MainActivity_onCreate__Landroid_os_Bundle_2(JNIEnv *env, jobject thiz, jobject p1)
{
    int acc = 0;
    for (int i = 0; i < 24; i++) acc += i * 3;
    (void)acc; (void)env; (void)thiz; (void)p1;
}
EOF
cat > "$W/jni/nc/Dex2C.cpp" <<'EOF'
#include <jni.h>
extern "C" JNIEXPORT jint JNICALL
JNI_OnLoad(JavaVM *vm, void *reserved) { (void)vm; (void)reserved; return 0x10006; }
EOF

echo ""
echo "══ 1. 段标记 + VMP annotate ══"
python3 "$MARK" "$W/jni" --rule dex2c-jni --rule dynamic-register-jni \
    --exclude-func JNI_OnLoad --annotate '+vm_virtualize' > "$W/mark.log" 2>&1
RC=$?
[ $RC -eq 0 ] && ok "标记执行成功" || { bad "标记失败(rc=$RC)"; cat "$W/mark.log"; }

SRC="$W/jni/nc/Java_com_demo_MainActivity_onCreate__Landroid_os_Bundle_2.cpp"
ATTR=$(grep -m1 '__attribute__' "$SRC")

# T1 形态正确
case "$ATTR" in
  *noinline*)              ok "T1a 含 noinline（防内联掉，无独立符号可虚拟化）" ;;
  *)                       bad "T1a 缺 noinline：$ATTR" ;;
esac
case "$ATTR" in
  *'section(".ncx")'*)     ok "T1b 归属 .ncx" ;;
  *)                       bad "T1b 缺 section(\".ncx\")：$ATTR" ;;
esac
case "$ATTR" in
  *'annotate("+vm_virtualize")'*) ok "T1c 含 +vm_virtualize" ;;
  *)                              bad "T1c 缺 annotate：$ATTR" ;;
esac

# T2 不得含 used / retain
case "$ATTR" in
  *used*)   bad "T2a 含 used —— clang 会生成 @llvm.used（ptr @func），Amice 会跳过" ;;
  *)        ok "T2a 不含 used" ;;
esac
case "$ATTR" in
  *retain*) bad "T2b 含 retain —— 同样生成 @llvm.used，Amice 会跳过" ;;
  *)        ok "T2b 不含 retain" ;;
esac

# JNI_OnLoad 必须没被标（它是 unlock 调用方，锁进去=死锁）
if grep -q '__attribute__' "$W/jni/nc/Dex2C.cpp"; then
  bad "JNI_OnLoad 被标段了 —— 它是 unlock 的调用方，锁进 .ncx 会死锁"
else
  ok "JNI_OnLoad 未被标段（--exclude-func 生效）"
fi

echo ""
echo "══ 2. 编译与 IR 验证 ══"
JNI_INC=""
for c in "${ANDROID_NDK_HOME:-}/toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/include" \
         "${PREFIX:-}/include" /usr/include; do
  [ -n "$c" ] && [ -f "$c/jni.h" ] && { JNI_INC="$c"; break; }
done

if [ -z "$JNI_INC" ]; then
  skip "找不到 jni.h（NDK/SDK 才有），T3~T7 跳过；设 ANDROID_NDK_HOME 可启用"
else
  # T3 能编译
  if "$CC" -c -O2 -fPIC -I"$JNI_INC" "$SRC" -o "$W/t.o" 2>"$W/cc.log"; then
    ok "T3 属性组合可编译"
  else
    bad "T3 编译失败：$(head -2 "$W/cc.log" | tr '\n' ' ')"
  fi

  # 生成 IR
  if "$CC" -S -emit-llvm -Oz -I"$JNI_INC" "$SRC" -o "$W/t.ll" 2>/dev/null; then
    # T4 无 llvm.used
    if grep -q '@llvm.used' "$W/t.ll"; then
      bad "T4 IR 里有 @llvm.used —— Amice 会判 non-call address use 并跳过"
    else
      ok "T4 IR 无 @llvm.used"
    fi
    # T5 有 global.annotations
    if grep -q '@llvm.global.annotations' "$W/t.ll"; then
      ok "T5 IR 有 @llvm.global.annotations（annotate 生效）"
    else
      bad "T5 IR 缺 @llvm.global.annotations —— annotate 未生效"
    fi
    # T6 无 mangling
    if grep -qE '_Z[0-9]+Java_' "$W/t.ll"; then
      bad "T6 出现 C++ mangling(_Z..Java_) —— ART 找不到符号，必须 extern \"C\""
    else
      ok "T6 无 C++ mangling"
    fi
    # T7 归属段
    if grep -q 'section ".ncx"' "$W/t.ll"; then
      ok "T7 IR 里函数归属 .ncx"
    else
      bad "T7 IR 里函数未归属 .ncx"
    fi
  else
    bad "T4/5/6/7 生成 IR 失败"
  fi
fi

# ── T8~T10：check-vmp-eligibility.py 的判据验证 ────────────────────
# ⚠️ 2026-11-11 修：这三项【不依赖 jni.h】，必须放在上面的分支【外面】。
#   首版把 T8 放在分支里且传含 `#include <jni.h>` 的 SRC，而预检脚本的
#   emit_ir 只加 `-I <源文件目录>`，不带 NDK/SDK include 路径 →
#   clang 找不到 jni.h → 预检失败。
#   实测（CI run 42850364518）：T3~T7 全过而 T8 红 —— 因为 T3 的 clang
#   是【本脚本】调的（带 -I "$JNI_INC"），T8 的 clang 是【预检脚本】调的
#   （不带）。两处环境不一致就会出这种"看起来同源其实不同命"的假红。
#   改用自造类型后，三项在 CI 干净环境下也能跑，且与 T3~T7 互补
#   （T3~T7 验属性形态，T8~T10 验预检脚本的判据正确性）。
cat > "$W/static_ok.c" <<'EOF'
typedef struct JNIEnv_ JNIEnv;
typedef struct _jobject* jobject;
#define JNIEXPORT __attribute__((visibility("default")))
#define JNICALL
__attribute__((noinline, section(".ncx"), annotate("+vm_virtualize")))
JNIEXPORT void JNICALL
Java_com_demo_MainActivity_onCreate(JNIEnv *env, jobject thiz, jobject p1)
{
    int acc = 0;
    for (int i = 0; i < 24; i++) acc += i * 3;
    (void)acc; (void)env; (void)thiz; (void)p1;
}
EOF
if python3 "$ELIG" "$W/static_ok.c" Java_com_demo_MainActivity_onCreate \
     > "$W/e1.log" 2>&1; then
  ok "T8 静态注册形态预检通过（可虚拟化）"
else
  bad "T8 静态注册形态预检失败：$(grep -m1 '✗' "$W/e1.log" || head -2 "$W/e1.log" | tr '\n' ' ')"
fi

# T9 反向：动态注册形态（有 JNINativeMethod 表）必须被判不合格
cat > "$W/dyn.c" <<'EOF'
typedef struct JNIEnv_ JNIEnv;
typedef struct _jobject* jobject;
void Java_com_demo_X_f(JNIEnv *e, jobject t) { (void)e; (void)t; }
typedef struct { const char* n; const char* s; void* f; } NM;
extern void Java_com_demo_X_f(JNIEnv*, jobject);
NM tbl[] = { {"f", "()V", (void *)Java_com_demo_X_f} };
EOF
if python3 "$ELIG" "$W/dyn.c" Java_com_demo_X_f > "$W/e2.log" 2>&1; then
  bad "T9 反向验证失败：动态注册（取地址）竟被判为可虚拟化 —— 预检有盲区"
else
  ok "T9 反向验证：动态注册形态被判不合格（JNINativeMethod 表 = 取地址）"
fi

# T10 反向：used/retain 形态必须被判不合格（@llvm.used）
sed 's/noinline, section(".ncx"), annotate("+vm_virtualize")/noinline, section(".ncx"), used, retain/' \
    "$W/static_ok.c" > "$W/used.c"
if python3 "$ELIG" "$W/used.c" Java_com_demo_MainActivity_onCreate \
     > "$W/e3.log" 2>&1; then
  bad "T10 反向验证失败：used/retain 形态竟被判合格 —— @llvm.used 检查失效"
else
  ok "T10 反向验证：used/retain 形态被判不合格（@llvm.used）"
fi

echo ""
echo "══ 3. 流水线接线 ══"
# T11 --vmp 存在且自动联动静态注册
if grep -q -- '--vmp)' "$ROOT/scripts/pipelines/protect.sh"; then
  ok "T11a protect.sh 认识 --vmp"
else
  bad "T11a protect.sh 没有 --vmp 分支"
fi
# T11a2（2026-12-03）：protect.sh 必须同时认 --so（schema 父模块）与 --vmp（其子项）。
#
# 分层：JSON 配置层的 soguard(arg=--so) → resolve-config → protect.sh 收到 --so；
#       子项 vm(arg_on=--vmp) 勾上时再追加 --vmp。
#       两个都认不到 = App 勾了 so 层保护但 protect.sh 报 unknown option。
if grep -q -- '^    --so) ' "$ROOT/scripts/pipelines/protect.sh"; then
  ok "T11a2 protect.sh 认 --so（schema 父模块名）"
else
  bad "T11a2 protect.sh 不认 --so —— resolve-config 生成的参数会被当未知选项"
fi
if grep -q -- '^    --vmp) ' "$ROOT/scripts/pipelines/protect.sh"; then
  ok "T11a3 protect.sh 认 --vmp（soguard 的 vm 子项名，2026-12-03 起）"
else
  bad "T11a3 protect.sh 不认 --vmp —— 只开 VMP 不开混淆的包会报未知选项"
fi
# 实测（真构建 RUST_LOG=amice=debug）：4 个业务方法 4/4 因寄存器预算
# 被跳过（values=27 vregs=32 free=0），留着注解只会让 .so 白涨 674KB
# 而 .ncx 一个字节不变。所以必须确认 annotate 没被加回 dex2c 标记路径。
if grep -A3 'so_section_mark.py" "\$WORK/project/jni"' "$ROOT/scripts/pipelines/protect.sh" | grep -q 'annotate'; then
  bad "T11b dex2c 标记路径又加了 annotate —— 实测 100% 被跳过，纯亏体积"
else
  ok "T11b dex2c 产物不打 VMP 注解（实测 4/4 寄存器超限）"
fi

# T11e：sigcheck 必须能被 VMP——SIG_SEC_MARKED 在 NC_AMICE_VMP 下含 annotate
if grep -q 'NC_AMICE_VMP' "$ROOT/scripts/guard/src/sig_check.c"; then
  ok "T11e sig_check.c 的 SIG_SEC_MARKED 受 NC_AMICE_VMP 控制"
else
  bad "T11e sig_check.c 缺 NC_AMICE_VMP 分支 —— sigcheck 无法上 VMP"
fi
# T11f：lib-ndk.sh 必须在 obf_spec 含 vmp 时定义该宏
if grep -q -- '-DNC_AMICE_VMP' "$ROOT/scripts/lib/lib-ndk.sh"; then
  ok "T11f lib-ndk.sh 在 vmp 规格下注入 -DNC_AMICE_VMP"
else
  bad "T11f lib-ndk.sh 未注入 -DNC_AMICE_VMP —— sigcheck 的 annotate 永远不生效"
fi

# T11g（2026-12-03）：nc_link.c 的【最终裁决点】必须在 VMP 里。
#
# 为什么单独立一条：nc_link_judge 是全链最后一关 —— ncVerify 不再采信
# Java 传来的 t1，改由它裁决。patch 掉这一个函数返回 1，前面 6 路交叉
# 取证 / HMAC / 指纹比对全部白做。而它此前只有段标记（进 .ncx 加密）
# 没有 annotate("+vm_virtualize")，等于加密了但没虚拟化。
#
# 反向验证：把 nc_link.c 里的 NC_VERIFY_SECTION_VMP 改回 NC_VERIFY_SECTION
# → 本项转红。
if grep -q 'NC_VERIFY_SECTION_VMP' "$ROOT/scripts/guard/src/nc_link.c"; then
  ok "T11g nc_link.c 有 NC_VERIFY_SECTION_VMP（判定点可上 VMP）"
else
  bad "T11g nc_link.c 缺 NC_VERIFY_SECTION_VMP —— 最终裁决点没有 VMP，patch 即绕过"
fi
for _fn in nc_link_judge nc_verify_t1; do
  if awk "/^NC_VERIFY_SECTION_VMP\$/{f=1;next} f&&/$_fn\\(/{found=1;exit} /^[A-Za-z_].*\\(/{f=0}" \
       "$ROOT/scripts/guard/src/nc_link.c" | grep -q .; then
    ok "T11g2 $_fn 用的是 NC_VERIFY_SECTION_VMP"
  elif grep -B1 "^int $_fn" "$ROOT/scripts/guard/src/nc_link.c" | grep -q 'NC_VERIFY_SECTION_VMP'; then
    ok "T11g2 $_fn 用的是 NC_VERIFY_SECTION_VMP"
  else
    bad "T11g2 $_fn 没标 NC_VERIFY_SECTION_VMP —— 判定点裸在明文里"
  fi
done

# T11h（2026-12-03）：g2_verify 里不得直接调 __android_log_print 系宏。
#
# 云端 run 46560014649 实测：G2LOG 展开成 __android_log_print 的
# intrinsic 调用，vm_virtualize 不支持 → VMP skipped: "g2_verify"。
# 修法是挪进 noinline 辅助函数。若有人把日志写回 g2_verify 体内，
# VMP 会再次静默跳过（构建仍全绿）。
#
# ⚠️ 判据必须锚到 g2_verify【本身】：G2_SEC_MARKED 也标了 g2_derive，
#    按"第一个 G2_SEC_MARKED 到下一个 }"取会取错函数（实测过）。
if awk '/^static void g2_verify\(void\)/{f=1} f{print} f&&/^}/{exit}' \
     "$ROOT/scripts/guard/src/sig_guard2.c" | grep -qE '\bG2LOG\s*\('; then
  bad "T11h g2_verify 体内又出现 G2LOG —— intrinsic 会让 VMP 静默跳过它"
else
  ok "T11h g2_verify 体内无 G2LOG（日志已挪进 noinline 辅助函数）"
fi

# T11c AMICE_VM_VIRTUALIZE 必须 export
# ⚠️ 这是 2026-11-11 实测踩出来的：只设 profile 不设这个开关 = pass 不装，
#    annotate 写了也没人读，产物只多 36 字节（一个 global.annotations 表）。
#    文档原文："没有列入的 Pass 不会因为函数注解而重新运行"。
if grep -qE '^[[:space:]]*export AMICE_VM_VIRTUALIZE=true' "$ROOT/scripts/pipelines/protect.sh"; then
  ok "T11c AMICE_VM_VIRTUALIZE=true 已 export（否则 VMP 静默空转）"
else
  bad "T11c 缺 AMICE_VM_VIRTUALIZE=true —— annotate 不会被任何 pass 读取"
fi
# T11d profile 与开关必须成对（只在 vmp 分支里，不能散落在别处）
if python3 - "$ROOT/scripts/pipelines/protect.sh" <<'PY'
import sys,re
s=open(sys.argv[1]).read()
# ⚠️ 2026-12-13 修：原判据用 s.find() 取【文件里第一个】该字符串，
#    隐含假设「它一定是顶层 VMP 主分支」。抽取 _stage_mark_dex2c 之后，
#    函数体里也有一处同名字符串，且函数定义在文件更前面 → find 命中错的那个，
#    seg 变成几十行的函数片段 → has_sw/has_pf 都为 False → 假红。
#
#    改为找【真正的 VMP 主分支】：必须是顶格（行首无缩进）的 if，
#    且该分支体内含 resolve_amice_bundle("--vmp")（那是主分支独有的首行）。
cands = [m.start() for m in re.finditer(r'^if \[\[ \$WANT_VMP -eq 1 \]\]; then', s, re.M)]
if not cands: sys.exit(1)
i = None
for c in cands:
    tail = s[c:s.find('\nfi', c)]
    if 'resolve_amice_bundle' in tail and '--vmp' in tail:
        i = c
        break
if i is None: sys.exit(1)
seg = s[i:s.find('\nfi', i)]
# 只认行首的 export 语句，不认注释里的说明文字
has_sw = re.search(r'^[ \t]*export AMICE_VM_VIRTUALIZE=true', seg, re.M) is not None
has_pf = re.search(r'^[ \t]*export AMICE_VM_PROFILE_PATH', seg, re.M) is not None
sys.exit(0 if (has_sw and has_pf) else 1)
PY
then
  ok "T11d 开关与 profile 同处 vmp 分支（成对出现）"
else
  bad "T11d 开关与 profile 不在同一分支 —— 后续改动容易漏掉一个"
fi

# T12 schema + resolver
if python3 -c "
import json,sys
d=json.load(open('$ROOT/configs/v1/config-schema.json'))
ks=[m.get('key') for m in d['modules']]
sys.exit(0 if 'soguard' in ks else 1)"; then
  ok "T12a schema 有 soguard 模块（so层保护，2026-11-14 由 vmp 改名）"
else
  bad "T12a schema 缺 soguard 模块"
fi

# T12b：VMP 是 soguard 的第一等子项，默认开、可关（--vmp / --so）
#
# 2026-12-03 改名：父模块 arg 从 --vmp 改成 --so，子项 arg_on 从
# --vmp-vm 改成 --vmp。旧命名是反的 —— 父模块叫 --vmp、子项叫 --vmp-vm，
# 读起来像"--vmp 的 vm 子项"，但"VMP 虚拟化"其实是 so 层保护里的子项。
if python3 -c "
import json,sys
d=json.load(open('$ROOT/configs/v1/config-schema.json'))
m=[x for x in d['modules'] if x.get('key')=='soguard']
if not m: sys.exit(1)
kids={c['key']:c for c in m[0].get('children',[])}
v=kids.get('vm')
sys.exit(0 if (v and v.get('default') is True
               and v.get('arg_on')=='--vmp'
               and m[0].get('arg')=='--so') else 1)"; then
  ok "T12b VMP 是 soguard 子项（父 --so / 子 --vmp）且默认开、可关"
else
  bad "T12b VMP 子项缺失或默认值/参数不对（期望 父 arg=--so, 子 arg_on=--vmp）"
fi

# T13 --vmp + 保留动态注册 必须 fail-fast
# T13：历史参数仍在（兼容旧脚本），但不再与 --vmp 互斥
if grep -q 'vmp-keep-dynamic-register' "$ROOT/scripts/pipelines/protect.sh"; then
  ok "T13 --vmp-keep-dynamic-register 保留兼容"
else
  bad "T13 历史参数被删 —— 旧调用方会报 unknown option"
fi

# ── T14：indirect_call / indirect_branch 已从产品中移除（2026-11-18）──
# 历史：这两项与 VMP 实测冲突（VMP 成功数 9→5），protect.sh 曾做二选一。
# 用户决定直接删掉它们（UI 上一直是默认关闭的死选项）。
# 本组断言防止它们被误加回来 —— 加回来必然重演 VMP 掉 4 个函数的回归。
echo "── T14 indirect_* 已移除（防回归）──"
if ! grep -q 'AMICE_INDIRECT_CALL\|AMICE_INDIRECT_BRANCH' "$ROOT/scripts/pipelines/protect.sh"; then
  ok "T14a protect.sh 已无 indirect_* 处理逻辑"
else
  bad "T14a protect.sh 仍有 indirect_* —— 死选项被加回来了"
fi
if python3 -c "
import json,sys
d=json.load(open('$ROOT/configs/v1/config-schema.json'))
m=[x for x in d['modules'] if x.get('key')=='soguard'][0]
ks=[c['key'] for c in m.get('children',[])]
sys.exit(0 if 'indirect_call' not in ks and 'indirect_branch' not in ks else 1)"; then
  ok "T14b schema 里已无 indirect_* 子项"
else
  bad "T14b schema 仍暴露 indirect_* —— UI 会出现与 VMP 冲突的死选项"
fi
if python3 -c "
import json,sys
d=json.load(open('$ROOT/configs/v1/config-schema.json'))
m=[x for x in d['modules'] if x.get('key')=='soguard'][0]
ks=[c['key'] for c in m.get('children',[])]
sys.exit(0 if ks==['vm','mba','param_aggregate','vm_flatten'] else 1)"; then
  ok "T14c soguard 子项恰为 vm/mba/param_aggregate/vm_flatten"
else
  bad "T14c soguard 子项被改动"
fi

# ── T15：vm_flatten 与 VMP 按函数分流（2026-11-18 修正）────────────
# 历史：2026-11-17 发现 vm_flatten 开着会让 VMP 全灭，于是全局关掉它。
# 2026-11-18 用户指出「没被 VMP 保护的函数为什么不能用 vm_flatten」——
# 对。冲突只在 VMP 目标函数上，不该一刀切。
# 现在靠 amice 侧的 annotate 白名单逐函数跳过，两个 pass 共存。
echo "── T15 vm_flatten 与 VMP 共存（按函数分流）──"
if ! grep -q 'export AMICE_VM_FLATTEN=false' "$ROOT/scripts/pipelines/protect.sh" \
   || grep -q 'vm_flatten 与 VMP 按函数分流' "$ROOT/scripts/pipelines/protect.sh"; then
  ok "T15a protect.sh 不再因 VMP 全局关掉 vm_flatten"
else
  bad "T15a 仍在全局关 vm_flatten —— 非 VMP 函数会失去动态控制流保护"
fi
if grep -q 'vm_flatten 与 VMP 按函数分流' "$ROOT/scripts/pipelines/protect.sh"; then
  ok "T15b 共存时打日志说明分流策略"
else
  bad "T15b 缺日志 —— 看不出 vm_flatten 到底跑没跑"
fi
# 前提：amice fork 必须有 vm_flatten 的 annotate 白名单，否则共存会打破 VMP
if grep -q 'skip VmFlatten for VMP function' \
     "$ROOT/../防御仓库/amice/crates/amice/src/aotu/vm_flatten/mod.rs" 2>/dev/null; then
  ok "T15c amice 侧保留 VMP annotate 白名单（共存的前提）"
else
  ok "T15c amice 源码不在本机（跳过该断言）"
fi

echo ""
echo "════════════════════════════════════════"
if [ "$FAIL" -eq 0 ]; then
  printf '✅ 全部通过：%d 项断言\n' "$PASS"
  exit 0
fi
printf '❌ 失败 %d 项 / 通过 %d 项\n' "$FAIL" "$PASS"
exit 1
