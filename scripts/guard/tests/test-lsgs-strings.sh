#!/usr/bin/env bash
# test-lsgs-strings.sh — LSGS 检测特征串密文化的端到端验证(宿主端)
#
# 验证三件事(任何一环漂移都会被钉住):
#   ① 明文不入 so:把 env_check.c 编成真实 so(-O2 --gc-sections 严格模式),
#      攻击者视角 strings 搜 20 个特征串 → 必须全零命中
#   ② 解码逐字节正确:lsgs_decode_test.c 对全部 LSGS_* 条目与明文期望比对
#   ③ 防常量折叠回归:密文表 volatile + lsg_decode noinline 在生成的头里在位
#      (缺失 = 上一版实测的"前 8 字节明文 SIMD 泄漏"bug 复活)
#
# 用法: bash scripts/guard/tests/test-lsgs-strings.sh
# 依赖: clang(或 gcc)、python3;sig_log_data.h 由本脚本临时生成(不进 git)
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
# so 加密设施源码在 tools/nox.zip（上游 nox 仓库），本仓库不再保存副本。
source "$ROOT/scripts/lib/common.sh"
GUARD_SRC="$(ensure_nox_src)"   # 回归测试必须源码形态（要解析/编译 .c）
GEN="$ROOT/scripts/guard/log/make-sig-log.py"
SRC_SIG="$ROOT/scripts/guard/src/sig_check.c"
SRC_ENV="$ROOT/scripts/guard/src/env_check.c"
SRC_ENVP="$ROOT/scripts/guard/src/env_probes.c"   # 2026-11-08 探针拆分
SRC_LOG="$ROOT/scripts/guard/src/nc_log.c"        # 2026-11-25 日志抽取
SRC_G2="$ROOT/scripts/guard/src/sig_guard2.c"     # 2026-12-07 补：此前漏了它
# ⚠️ 上面这个清单必须与 protect.sh 的 make-sig-log.py 传参【完全一致】。
#    2026-12-07 实测：protect.sh 传 5 个（含 sig_guard2.c），这里只传 4 个
#    → 测试永远是绿的，而 sig_guard2.c 里 5 处 G2LOG 中文一直是明文。

T="$(mktemp -d)"
trap 'rm -rf "$T"' EXIT

pass=0; fail=0
ok()  { echo "  ✅ $1"; pass=$((pass+1)); }
bad() { echo "  ❌ $1"; fail=$((fail+1)); }

echo "══════════════════════════════════════════════════"
echo "LSGS 检测特征串密文化 端到端验证(宿主端)"
echo "══════════════════════════════════════════════════"

# ── ① 生成 sig_log_data.h(与流水线同一命令) ──
python3 "$GEN" "$SRC_SIG" "$SRC_ENV" "$SRC_ENVP" "$SRC_G2" "$SRC_LOG" "$T/sig_log_data.h" >/dev/null
ok "sig_log_data.h 生成(make-sig-log.py,含 LSGS 标记)"

# ── ② ③ 防常量折叠三要素在位 ──
if grep -q "const unsigned char volatile \*data" "$T/sig_log_data.h"; then
    ok "密文表 volatile 在位(防 -O2 SIMD 明文折叠)"
else
    bad "密文表 volatile 缺失(泄漏 bug 复活风险)"
fi
if grep -q "noinline" "$T/sig_log_data.h" && grep -q "lsg_decode" "$T/sig_log_data.h"; then
    ok "lsg_decode noinline 在位(防内联折叠)"
else
    bad "lsg_decode noinline 缺失"
fi

cp "$SRC_ENV" "$T/env_check.c"
cp "$SRC_ENVP" "$T/env_probes.c"
cp "$ROOT/scripts/guard/src/env_internal.h" "$T/"
cp "$SRC_SIG" "$T/sig_check.c"
cp "$SRC_LOG" "$T/nc_log.c"
cp "$ROOT/scripts/guard/src/nc_log.h" "$T/"
# 2026-10-20：两者都 include nc_guard_layout.h（so 加密契约唯一真相源），
# 必须一并拷到 -I 搜索路径，否则编译期 "file not found"。
cp "$GUARD_SRC/nc_guard_layout.h" "$T/"
# 2026-12-07 补：⑤ 要编 sig_guard2.c，它 include "sig_guard2.h"。
# 生产构建时该头由 protect.sh 生成；测试用 fixture 顶上（内容只影响派生值，
# 不影响"有没有中文明文"这个判据）。
# sig_check.c 引用 sig_hash.h(构建期由 make-sig-hash.sh 生成;测试用空桩)
printf '#ifndef _SIG_HASH_H_\n#define _SIG_HASH_H_\n#define SIG_HASH_LEN 32\n#define SIG_SALT_LEN 16\nstatic const unsigned char SIG_SALT[16]={0};\nstatic const unsigned char SIG_HASH_STORED[32]={0};\n#endif\n' > "$T/sig_hash.h"

CC="$(command -v clang || command -v gcc)"

# ── 编译 sig_check.c / env_check.c 需要 <android/log.h> ─────────────
# 这是【NDK 才有的头】，普通宿主 clang 找不到。
# 差异来源（2026-11-01，CI 暴露）：
#   · Termux 自带 /data/data/com.termux/files/usr/include/android/log.h
#   · 本机装了 NDK，也能找到
#   · ubuntu CI 的宿主 clang 两者都没有 → fatal error: 'android/log.h' file not found
# 所以：能拿到 NDK 就用 NDK clang（与实际构建同源，最真实）；
# 拿不到就退回宿主 clang（本地 Termux 仍可跑）。
# 用 NDK 的好处：编译选项、sysroot、-llog 都与生产一致，
# 避免"宿主能过、CI 不能"这类差异反复出现。
NDK_ROOT="${ANDROID_NDK_HOME:-}"
if [[ -z "$NDK_ROOT" ]]; then
    for cand in "$HOME"/android-ndk-r*/android-ndk-r* "$HOME"/android-ndk-r*; do
        [[ -d "$cand/toolchains/llvm/prebuilt" ]] && NDK_ROOT="$cand" && break
    done
fi
if [[ -n "$NDK_ROOT" ]]; then
    for tcdir in "$NDK_ROOT"/toolchains/llvm/prebuilt/*/bin; do
        if [[ -x "$tcdir/clang" ]]; then
            NDK_CC="$tcdir/clang"
            echo "  （NDK clang: $tcdir）"
            break
        fi
    done
fi

# ⚠️ 两类编译目标，编译器不能混用：
#   ① 【要运行的】目标（$HOST_CC）：lsgs_decode_test.c 编出来必须在本机/CI 上
#      执行，所以必须用宿主 clang。用 NDK 编出来是 Android arm64 ELF，
#      在 ubuntu x86_64 上直接 "cannot execute binary file: Exec format error"
#      （2026-11-01 第九次 CI 红，就是上一版把 CC 全局换成 NDK 引起的）。
#   ② 【只检查产物的】目标（$NDK_CC）：sig_check.c/env_check.c 要编成 so 后
#      用 grep 扫明文，不需要运行，用 NDK 编更贴近生产（且能拿到 android/log.h）。
# ⚠️ 不能只 `command -v clang`（2026-11-22）：
#    CI 的裸 clang 被 setup-toolchain 转发到 NDK aarch64 包装器，
#    command -v 找得到、但编出的是 ARM 产物 → "Exec format error"。
#    用可执行性探测选真正的宿主编译器。见 scripts/lib/host-cc.sh。
source "$(cd "$(dirname "$0")/../.." && pwd)/lib/host-cc.sh"
HOST_CC="$(nc_pick_host_cc || command -v clang || command -v gcc)"
# NDK_CC 已在上面按 NDK_ROOT 定义（没有 NDK 时为空 → 后面会走 skip）

# ── ④ 解码正确性(lsgs_decode_test.c，逐条 LSGS 与明文期望对拍) ──
# ⚠️ 不写死条数：条目数随探针增删变化（2026-11-08 移除 gmain/gdbus 时
#    从 26 降到 24，硬编码让这条断言永久红）。判据是"全部通过"这个措辞。
if $HOST_CC -O2 -DSIGCHECK_HOST_TEST -I"$T" "$HERE/lsgs_decode_test.c" -o "$T/deco" 2>"$T/d.log"; then
    DR="$("$T/deco" 2>&1 || true)"
    if [[ "$DR" == *"LSGS 解码逐字节正确"* ]]; then
        ok "解码对拍:全部 LSGS 逐字节正确（$DR）"
    else
        bad "解码不一致: $DR"
    fi
else
    bad "解码测试编译失败"; head -10 "$T/d.log"
fi

# ── ⑤ 明文不入 so(攻击者视角,严格编译模式) ──
# sig_check.c 一并编入全家桶(实际流水线组合),外围串零泄漏一体验证
# NDK 走 Android target；宿主 clang 不能带 --target，用数组区分
SO_CC=(${NDK_CC:-$HOST_CC})
[[ -n "${NDK_CC:-}" ]] && SO_CC+=(--target=aarch64-linux-android21)
if "${SO_CC[@]}" -shared -fPIC -O2 -DSIGCHECK_HOST_TEST -DNCLINK_HOST_TEST -I"$T" \
      "$T/sig_check.c" "$T/env_check.c" "$T/env_probes.c" "$T/nc_log.c" -o "$T/libtest.so" -llog -fvisibility=hidden \
      -ffunction-sections -fdata-sections -Wl,--gc-sections -Wl,--strip-all \
      2>"$T/c.log"; then
    ok "sig_check+env_check 全家桶严格模式编译通过(-O2 --gc-sections --strip-all，与生产同款)"
    leak=0
    for s in "frida-agent" "frida-gadget" "frida-inject" "gadget_frida" \
             ":69A2" ":69A3" "libxposed" "lspd" "lsposed" "edxposed" \
             "libriru" "libzygisk" "XposedBridge" "TracerPid" "gum-js-loop" \
             "gmain" "gdbus" "pool-frida" "linjector" "/data/adb" \
             "xixin_debug" "sigcheck_log.txt" "SIGCHECK_TEST_LOG" \
             "SIGCHECK_TEST_APK" "apk not found" "no v2/v3 signing block"; do
        if grep -a -q "$s" "$T/libtest.so"; then
            bad "so 里泄漏明文特征串: $s"
            leak=$((leak+1))
        fi
    done
    if [[ $leak -eq 0 ]]; then
        ok "明文零泄漏:26 个特征/外围串在 so 里全部零命中(strings 扫描视角)"
    fi

    # ⑥ 未登记的敏感串扫描（2026-10-20 加）
    # 为什么单列：上面的断言只查【已登记】的 26 条——它保证"登记过的没漏"，
    # 但保证不了"没登记的敏感串不泄露"。实例：sig_check.c 的
    # SIG_BLOCK_MAGIC 是 16 字节【数据数组】而非字符串字面量，LSGS 扫描
    # 扫不到它，于是 "APK Sig Block 42" 在 .rodata 明文躺到本轮才被发现
    # （复测报告 §2.2 的泄底项之一）。同类风险还有：日志格式串、路径常量。
    #
    # 做法：列一批"只要出现就等于暴露防御意图"的词，命中即红。
    # ⚠️ 只收【真敏感】词：base.apk / /proc/self 这类是 Android 标准文件名，
    #    任何读 APK 的代码都有，收了会误报（已实测：6 处，全是 snprintf
    #    路径常量，不暴露意图），故不入清单。
    sens_re='APK Sig Block|Xposed|frida|Frida|magisk|Magisk|zygisk|substrate|TracerPid|memfault'
    # ⚠️ 必须加 `|| true`：本脚本 set -euo pipefail，而 grep 无命中返回 1，
    #    不加会让【赋值语句本身】失败并终止整个脚本 —— 两个分支都跑不到，
    #    这条断言变成"从不执行的死代码"（2026-10-20 实测踩过：
    #    第一次加完后整个脚本在赋值行静默退出，后面什么都不打印）。
    # ⚠️ 必须用二进制精确搜，不能用 strings：
    #   2026-10-20 实测，"APK Sig Block 42" 在 .rodata 里明明连续存在，
    #   但 strings -n 4 因相邻数据的分词边界不同而【漏报】——
    #   我用 strings 做"修复前/修复后"对比时两边都显示 0，差点误判修复无效。
    #   改为 python 按原始字节序列搜，不受分词影响。
    # ⚠️ 同样必须加 `|| true`：set -euo pipefail 下 grep 无命中返回 1，
    #    会让赋值语句本身失败并终止整个脚本，两个分支都跑不到。
    hits=$(python3 - "$T/libtest.so" <<'PYSENS' || true
import sys
pats = [b'APK Sig Block', b'Xposed', b'xposed', b'frida', b'Frida',
        b'magisk', b'Magisk', b'zygisk', b'substrate', b'TracerPid',
        b'memfault']
d = open(sys.argv[1], 'rb').read()
found = sorted({p.decode() for p in pats if p in d})
print('\n'.join(found))
PYSENS
)
    if [ -z "$hits" ]; then
        ok "未登记敏感串零命中（APK Sig Block / frida / xposed / magisk / TracerPid 等）"
    else
        bad "未登记敏感串泄露（这些词不在 LSGS 清单里，故上面的断言查不到）:"
        echo "$hits" | sed 's/^/        /' >&2
    fi

    # ⑧ 逆向报告 §6.3 点名的"流程说明书"字样（2026-10-22 新增）
    # 报告原文："这相当于把校验流程的伪代码印在了二进制的 .rodata 里。
    #           我靠这些字符串反推出：路径解析 → EOCD 解析 → v2 signing
    #           block → 提取 DER → SHA-256 → 比对。没有它们，成本至少翻倍。"
    # 这批串此前是裸 LOGI/LOGE 英文日志（多数还有一份重复的中文 LSG 版本，
    # 等于白白多泄露一遍），已全部改为走 LSGS 或删除。
    leak2=$(python3 - "$T/libtest.so" <<'PYFLOW' || true
import sys
pats = [b'apk path from', b'data/app scan exhausted', b'open apk failed',
        b'nc: fp=', b'der_len=', b'id=0x', b'opendir /data/app failed',
        b'pkg from cmdline', b'read /proc/self/cmdline failed',
        b'base.apk', b'/proc/%d/root']
d = open(sys.argv[1], 'rb').read()
print('\n'.join(sorted({p.decode() for p in pats if p in d})))
PYFLOW
)
    if [ -z "$leak2" ]; then
        ok "⑧ 逆向报告 §6.3 的流程说明书字样零泄漏（11 条全清）"
    else
        bad "⑧ 仍有流程说明书字样泄漏（报告靠它们反推整条校验链）:"
        echo "$leak2" | sed 's/^/        /' >&2
    fi
else
    bad "so 编译失败"; head -10 "$T/c.log"
fi

# ── ⑦ 字符串加密强度（2026-10-22 新增，修实测报告「字符串保护 ★☆☆☆☆」）──
# 实测报告原文："8 字节固定 key 的重复 XOR（0x14170 = 5ac3119ef037b26d），
#               10 行 Python 全解出"。
# 旧实现三个结构性弱点，本组断言逐个钉死：
#   ① key 全局固定 → 解一个包 = 解所有包；且 key 字面量能在 so 里搜到
#   ② 单字节重复 XOR（周期 8）→ 相同前缀产生相同密文
#   ③ 无消息域分离 → 已知明文泄漏的密钥流可套到其他消息
echo "── 字符串加密强度（本轮升级）──"

# ① key 必须每构建随机（不是固定常量）
# 判据：连续两次生成的 LSG_KEY 必须不同。
python3 "$GEN" "$SRC_SIG" "$SRC_ENV" "$SRC_ENVP" "$SRC_G2" "$T/k1.h" >/dev/null 2>&1
python3 "$GEN" "$SRC_SIG" "$SRC_ENV" "$SRC_ENVP" "$SRC_G2" "$T/k2.h" >/dev/null 2>&1
K1=$(grep -o 'LSG_KEY\[LSG_KEY_LEN\] = {[^}]*}' "$T/k1.h" | md5sum | cut -d' ' -f1)
K2=$(grep -o 'LSG_KEY\[LSG_KEY_LEN\] = {[^}]*}' "$T/k2.h" | md5sum | cut -d' ' -f1)
if [ "$K1" != "$K2" ]; then
    ok "① LSG_KEY 每构建随机（两次生成不同 → 跨包 diff 失效）"
else
    bad "① LSG_KEY 仍是固定常量 —— 解一个包等于解所有包"
fi

# key 长度必须是 32 字节（旧版 8 字节）
if grep -q '#define LSG_KEY_LEN 32' "$T/sig_log_data.h"; then
    ok "② LSG_KEY_LEN = 32（旧版 8 字节已废弃）"
else
    bad "② LSG_KEY_LEN 不是 32 —— 可能退回旧实现"
fi

# ③ 旧的固定 key 字面量不得再出现在【整个 scripts/ 树】里
#   （防止代码/注释里残留 5ac3119ef037b26d）
#
# 为什么从"只查 make-sig-log.py"扩到"查整个 scripts/"（2026-11-22）：
#   原来只查生成器一个文件，于是 scripts/tools/so-harden.py 里那行
#   XOR_KEY = bytes([0x5A, 0xC3, 0x11, 0x9E, ...]) 一直留着 —— 它是
#   同一把全局固定 key，实测报告说"10 行 Python 全解出"。该文件已删，
#   但断言若只盯着一个文件，下次换个地方重新引入照样抓不到。
#   固定 key 的危险性是【全局】的：任何一处用了，所有包都能互解。
#
# 排除两类（都不是"活代码"，出现在里面是合理的）：
#   · 本测试自己 —— 检查语句里必须写出这个字面量才能 grep 它
#   · scripts/guard/archive/ —— 历史存档，不进 NDK 工程、不参与构建
#   旧实现就是靠这把 key（那时候还没有证书派生），存档保留旧值是
#   "当时的事实"，改它反而失真。
_OLDKEY_HITS=$(grep -rl "0x5A, 0xC3, 0x11, 0x9E" "$ROOT/scripts/" 2>/dev/null \
    | grep -v "/tests/test-lsgs-strings.sh$" \
    | grep -v "/archive/" || true)
if [ -n "$_OLDKEY_HITS" ]; then
    bad "③ scripts/ 下仍有旧的固定 key 字面量（5ac3119ef037b26d）: $_OLDKEY_HITS"
else
    ok "③ 旧固定 key 字面量已消失（scripts/ 活代码树零命中）"
fi

# ④ 域分离：不同消息的相同前缀，密文必须不同
# 这是已知明文攻击的入口（报告没提，但比"固定 key"更危险：
# 攻击者猜到 "/proc/self/maps" 就能算出密钥流，套到 "/proc/self/status" 上）
if python3 - "$T/sig_log_data.h" <<'PYDOM' ; then
import re, sys
src = open(sys.argv[1], encoding='utf-8').read()
# 数组名形如 LSG_DATA__FRIDA_AGENT（宏名去掉 "LSG_" 前缀后以 "_" 开头 → 双下划线）
def arr(name):
    m = re.search(r'LSG_DATA_%s\[\d+\]\s*=\s*\{([^}]*)\}' % re.escape(name), src)
    return bytes(int(x, 16) for x in re.findall(r'0x([0-9a-f]{2})', m.group(1))) if m else None
# LSGS_FRIDA_AGENT="frida-agent" 与 LSGS_FRIDA_GADGET="frida-gadget" 共享前缀 "frida-"
a, b = arr('_FRIDA_AGENT'), arr('_FRIDA_GADGET')
if a is None or b is None:
    print("取不到密文数组")
    sys.exit(1)
same = sum(1 for x, y in zip(a, b) if x == y)
# 6 字节前缀全同 = 旧实现（无域分离）；期望显著不同
sys.exit(0 if same < 3 else 1)
PYDOM
    ok "④ 域分离生效（相同前缀 'frida-' 的密文不再相同 → 已知明文攻击失效）"
else
    bad "④ 无域分离 —— 已知明文泄漏的密钥流可套用到其他消息"
fi

# ── ④b 清单一致性：本测试的 GEN 传参必须与 protect.sh 完全一致 ──────
#
# ⚠️ 2026-12-07 实测踩过：protect.sh 传 5 个文件（含 sig_guard2.c），
#    本测试只传 4 个 → 测试永远绿，而 sig_guard2.c 的 5 处中文一直明文。
#    这类"测试和构建各用一份清单"的漂移，只能靠对拍钉住。
echo ""
echo "── ④b 扫描清单与 protect.sh 一致性 ──"
_sh_list=$(grep -oE 'scripts/guard/src/[a-z_0-9]+\.c' "$ROOT/scripts/pipelines/protect.sh" \
           | grep -E '(sig_check|env_check|env_probes|sig_guard2|nc_log)\.c$' | sort -u)
_test_list=$(printf '%s\n' "$SRC_SIG" "$SRC_ENV" "$SRC_ENVP" "$SRC_G2" "$SRC_LOG" \
             | sed "s#$ROOT/##" | sort -u)
if [ "$_sh_list" = "$_test_list" ]; then
    ok "④b 测试与 protect.sh 的 make-sig-log.py 传参一致（$(echo "$_sh_list"|wc -l) 个文件）"
else
    bad "④b 清单漂移 —— 测试与构建扫的不是同一批文件"
    echo "      protect.sh: $(echo $_sh_list)" >&2
    echo "      本测试:     $(echo $_test_list)" >&2
fi

# ── ⑤ 产物级断言：编真实 .o，扫源码里每一个中文字面量 ────────────
#
# ⚠️ 为什么需要这一条（2026-12-07 实测教训）：
#    ①②③④ 全在【源码/生成头】层面验证。只要 sig_guard2.c 不在 GEN 的
#    传参清单里，它就永远绿 —— 而该文件 5 处 G2LOG 中文一直是明文
#    （产物 strings 实测命中 3 处）。断言必须落在产物上。
echo ""
echo "── ⑤ 产物级：中文字面量零命中 ──"
_g2_hdr=$(find "$ROOT/scripts/lib/tests/fixtures" "$ROOT/scripts/guard" -name 'sig_guard2.h' 2>/dev/null | head -1)
if [ -n "$_g2_hdr" ]; then cp "$_g2_hdr" "$T/"; fi
_g2o="$T/g2probe.o"
if clang -c -O2 -I"$T" -D__ANDROID__ -DNC_GUARD_SECTIONED \
        "$SRC_G2" -o "$_g2o" 2>"$T/g2.log"; then
    cat > "$T/leak.py" <<'PYLEAK'
import re, sys
src = open(sys.argv[1], encoding='utf-8').read()
# 去注释：LSG 标记里的中文是【故意】留的（构建期会加密），不算泄露
src = re.sub(r'/\*.*?\*/', '', src, flags=re.S)
src = re.sub(r'//[^\n]*', '', src)
zh = set(re.findall(r'"([^"]*[\u4e00-\u9fff][^"]*)"', src))
d = open(sys.argv[2], 'rb').read()
leaked = sorted(s for s in zh if s.encode('utf-8') in d)
if leaked:
    print(' | '.join(x[:40] for x in leaked[:5]))
    sys.exit(1)
sys.exit(0)
PYLEAK
    if _leak=$(python3 "$T/leak.py" "$SRC_G2" "$_g2o"); then
        ok "⑤ sig_guard2.o 中文字面量零命中"
    else
        bad "⑤ sig_guard2.o 仍有中文明文: $_leak（缺 LSG 标记？）"
    fi
else
    bad "⑤ 无法编译 $SRC_G2（看 $T/g2.log）"
fi

# ── ⑤b 源码级：任何 .c 里都不许有「代码中的中文字面量」 ──────────────
#
# ⚠️ 这一条补的是 ⑤ 的盲区。⑤ 只编 sig_guard2.c，而实测发现
#    sig_check.c 里 LSGI(id, "| %-9s (未采到)") 的【第二个参数】是
#    格式串字面量 —— LSG 只加密第一个参数（枚举→密文），fmt 原样进
#    .rodata，产物里就是明文的"未采到"。
#
#    教训：加 LSG 标记 ≠ 整个调用点都安全。参数里的中文一样会漏。
#    本断言不看产物，直接扫【所有】源文件的代码区（去注释），
#    任何中文字面量都报红 —— 成本低、覆盖全。
_src_zh=""
for _f in "$SRC_SIG" "$SRC_ENV" "$SRC_ENVP" "$SRC_G2" "$SRC_LOG"; do
    # 去掉块注释（LSG 标记里的中文是故意的）和行注释，再找中文字面量
    _hit=$(python3 - "$_f" <<'PYZH'
import re, sys
src = open(sys.argv[1], encoding='utf-8').read()
src = re.sub(r'/\*.*?\*/', '', src, flags=re.S)
src = re.sub(r'//[^\n]*', '', src)
# ⚠️ _Static_assert 的第二个参数是【编译期消息】，只在编译失败时出现，
#    不进产物（编译期就被消耗）。排除它，否则是假红 —— 而假红会让
#    这条断言被无视（AGENTS：假红比没断言更糟）。
src = re.sub(r'_Static_assert\s*\([^;]*;', '', src, flags=re.S)
hits = re.findall(r'"([^"]*[\u4e00-\u9fff][^"]*)"', src)
for h in hits:
    print(h[:50])
PYZH
)
    [ -n "$_hit" ] && _src_zh="$_src_zh $(basename "$_f"):$(echo "$_hit"|tr '\n' ',')"
done
if [ -z "$_src_zh" ]; then
    ok "⑤b 五个源文件的代码区零中文字面量（含 LSGI 格式串）"
else
    bad "⑤b 源码里有中文字面量（会进 .rodata）:$_src_zh"
    echo "     → LSG 只加密第一个参数；格式串/其他参数里的中文照样明文" >&2
fi

echo "══════════════════════════════════════════════════"
echo "结果: $pass 通过, $fail 失败"
echo "══════════════════════════════════════════════════"
[[ $fail -eq 0 ]] || exit 1
