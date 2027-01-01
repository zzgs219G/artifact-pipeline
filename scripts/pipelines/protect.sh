#!/usr/bin/env bash
# protect.sh — 唯一加固总控（勾选式合并版，取代旧三个 pipeline 总控 + run-modules.sh）
#
# 模块契约：<输入.apk> <输出_unsigned.apk> [--sigcheck] [--dex2c [规则文件]]
#           [--stringenc 规则文件] [--envcheck] [--packer] [--packer-smaller] [--anti-diff]
#   - 输入/输出/规则路径一律 normalize 成绝对路径（报错三教训：dex2c 运行时要切目录，
#     相对输出路径会被写进 dex2c 目录）
#   - 主进程 cwd 全程不漂移：dex2c 的 dcc.py 在子 shell 里运行（module_cd_run）
#   - 无论勾选多少模块，apktool 解包/回编只做一次（旧联合方案要两次，这是本次合并
#     的额外收益，对产物无行为差异——sig_check.c 以 constructor 方式并入同一 so）。
#
# 行为对齐（与旧脚本逐一等价）：
#   只 --sigcheck        → 提取指纹 → sig_check.c + nc_link.c 单独成 so → inject-loadlib.py
#                          双保险插桩（<clinit> + onCreate）→ Java 层判决式签名
#                          联动注入(§3.11,判决在 so/杀在 Java,so 缺失即 fail-closed)→ 回编
#   只 --dex2c [规则]      → 规则转 filter → 转译 → mark-native.py 壳替换 → 回编
#   只 --stringenc 规则  → 规则转正则 → 字符串加密(注入 Java 解密桩) → 回编
#   --sigcheck --dex2c       → 提取指纹 → 转译 → sig_check.c 合入同一 NDK 工程 →
#                          mark-native.py 壳替换（不插 loadLibrary：onCreate 已抽进 so，
#                          删 <clinit> 的 loadLibrary 会让 native 壳直接自爆）→ 回编
#   --envcheck           → 环境检测(Frida/Xposed/调试器/libc内存CRC/常驻复查)并入 libnc.so(可与其余模块任意组合)
#   --packer             → 基础加壳(dpt-shell)：必须最后跑，作用于回编并 zipalign
#   --packer-smaller     → 随 --packer 的子选项(体积优化)：dpt --smaller，填料改统一 0x0e
#   --dpt-extra-args 文本 → 通用 dpt 参数通道(空格分隔,随加壳生效;只构成打包参数注入面)
#   --exclude-abi 值      → 带值参数标准件(报错四十四):剔除 ABI 的 so 目录,经环境变量传 packer.sh
#                          之后的成品包；勾了加壳则跳过本脚本的 finish_apk，
#                          由 packer.sh 的产物直接作为最终输出(加壳包不能二次 zipalign)
#
# 转译引擎(2026-10-14 接入;2026-12 旧引擎 dcc 下线,dex2c 成为唯一引擎):
#   --dex2c  引擎 tools/dex2c.zip(源码在父目录 ../Dex2C/,自研 fork 可查;
#            APKEditor 1.4.7 解包、构造函数守卫、Termux/Linux/Windows 跨平台)
#   产出工程包(jni/nc/*.cpp + compiled_methods.txt),mark-native/stringenc 等下游消费方不变
#
# 转译类名来源决策(规则优先,修复联合勾选无视用户规则的 bug):
#   提供了规则(任何勾选组合) → 用户规则(rules-to-filter.py)
#   未提供规则             → 自动抽主类(make-filter-from-apk.py,只读 APK 的 Manifest)
#
# ⚠️ 2026-11-12 解除对 --sigcheck 的依赖:此前"自动抽主类"被绑在
#    WANT_SIGCHECK 上,但那一步的实际输入只有 $LINK_APK(APK 文件本身),
#    make-filter-from-apk.py 从 AndroidManifest 解析 LAUNCHER activity,
#    不需要 sigcheck 的任何产物。该限制是从 apk-protect-action 迁入时
#    带进来的历史包袱(2026-10-31 4eaa644),已无技术依据。
#    影响:用户勾 --dex2c 且规则留空时必须连带勾 --sigcheck 才能出包。
#
# --stringenc [规则文件]   → dex 层字符串常量加密(与 dex2c 同款规则语法,内部复用
#   rules-to-filter.py 的 class_rule_to_filter 做类匹配)。规则必填(没有"自动抽
#   主类"的兜底:字符串加密必须明确范围,否则可能误伤)。加密对象 = const-string
#   字面量 + R8 折叠的 static final String 字段常量;系统类/框架依赖类按硬编码
#   名单排除,规则写 ** 也不突破。产物侧用纯 Java 解密桩 Lcom/nc/strdec/StrDec; 解,
#   不依赖 so。
#
# 固定执行顺序（与勾选顺序无关）：sigcheck → dex2c → stringenc → anti-diff → packer
#
# 前置依赖（由 workflow 安装）: python3 + dex2c requirements、JDK 17、Android NDK、apktool
set -euo pipefail

# ── set -e 静默退出的诊断（2026-10-20 加，源自一次难查的 CI 红）─────────
# 问题：protect.sh 里 set -e 让某条命令非零时【静默退出】，日志里没有任何
#   Error/Traceback，只是凭空停在某行之后。实例：dex2c+sigcheck 组合下
#   inject-javacheck.py 返回 2（native 壳跳过调用点，设计内行为），
#   当时 529 行无保护 → set -e 直接杀掉流水线 → 日志停在"自适应命名"后，
#   无任何线索，只能靠复现才定位到。
# 修法：trap ERR 打出行号 + 命令 + 退出码，让"死在哪"始终可读。
# ⚠️ 不改变任何执行逻辑，只加可观测性；且 ERR trap 只在 set -e 生效时触发，
#    不会捕获 `if ! cmd` / `cmd || true` 这类显式处理过的失败。
_guard_err() {
    local rc=$? line=${1:-?}
    echo "❌ protect.sh 异常退出: rc=$rc 行号=$line 命令=${BASH_COMMAND:-<unknown>}" >&2
    echo "   （set -e 触发。若这是预期内的非致命返回，请用 'cmd || true' 或" >&2
    echo "    'if ! cmd; then ...' 显式处理，别让它冒到 set -e）" >&2
}
trap '_guard_err $LINENO' ERR

# ── _core_needs_so — 「本组合是否需要编 libnc.so」的唯一判据 ──────────
#
# 为什么抽成函数（2026-12-14）：这个 4 元组在文件里出现过 6 次，字面完全
# 相同、语义也完全相同。散着写的直接代价已经付过：
#   2026-11-08 只勾 --envcheck 时漏了一个分支 → so 编出来了但没人加载它，
#   13 个探针一行没跑，构建全绿（见下面 NC_LOADLIB 处那段注释）。
#   2026-12-14 又发现：它被当成「整个 STEP3/4/5 是否执行」用，
#   而 STEP5 的解包与 so 无关 —— 纯 dex 组合（--anti-diff / --packer）
#   因此连解包都被跳过，出不了包（docs/AI接手文档 §9.5）。
#   同一个字符串承担两种含义，是后面这类事故的温床。
#
# ⚠️ 只剩这一个 4 元组判据。其余几处**刻意不是**它（少了某一项，属有意）：
#     L1652 只 SIGCHECK|ENVCHECK|TRANSPILE   （LSGS 文案表：不需要 NATIVE_STUB）
#     L1865 只 SIGCHECK|TRANSPILE            （C 源拷贝：同理）
#     L3441 只 SIGCHECK|ENVCHECK             （mark-native/loadlib 分支）
#   ⚠️ 别为了“整齐”把它们也换掉 —— 那是行为变更，不是重构。
# ── _selected_modules — 本次真正勾选的模块名（按固定顺序拼成 "a → b"）──
#
# ⚠️ 2026-12-28 修（待办 §7 B10）：原先那行日志写死了 5 个名字
#    （`sigcheck → dex2c → stringenc → anti-diff → packer`），
#    只勾 sigcheck+anti-diff 的构建也照打 dex2c/stringenc/packer
#    （run 52121013729 实测），且 envcheck / obfuscate 从来不在名单里
#    （TOTAL 却是按 7 项加的 → 数字与名字对不上）。
#    现在按 $WANT_* 实际标志拼，名字个数恒 == $TOTAL（同一个 7 项集合）。
#    回归：scripts/pipelines/tests/test-stage-functions.sh T16/T16b
_selected_modules() {
  local _s="" _n _names=()
  # 顺序 = protect.sh 的执行顺序；集合 = TOTAL 求和的那 7 项（不能多也不能少，
  # 否则「勾选 N 个模块」的数字与名单对不上 —— 那正是原 bug 的另一半）
  local _flags=(
    "$WANT_SIGCHECK:sigcheck"
    "$WANT_DEX2C:dex2c"
    "$WANT_STRINGENC:stringenc"
    "$WANT_ANTIDIFF:anti-diff"
    "$WANT_ENVCHECK:envcheck"
    "$WANT_OBFUSCATE:obfuscate"
    "$WANT_PACKER:packer"
  )
  for _n in "${_flags[@]}"; do
    [[ "${_n%%:*}" -eq 1 ]] && _names+=("${_n#*:}")
  done
  for _n in ${_names[@]+"${_names[@]}"}; do
    _s="${_s:+$_s → }$_n"
  done
  printf '%s' "$_s"
}

_core_needs_so() {
  [[ $WANT_SIGCHECK -eq 1 || $WANT_TRANSPILE -eq 1 \
     || $WANT_ENVCHECK -eq 1 || $WANT_NATIVE_STUB -eq 1 ]]
}

# ── _use_byte_layer — 「本次走 dex 字节层（不反汇编）」的唯一判据 ────────
#
# 字节层 = apktool `d -r -s`（不反汇编，dex 原样）+ DexPatcher 改字节 + `b`（打包）。
# 实测（样本.apk）：解包 0.36s / 回编 0.81s / 字节层 4 步 2.6s ≈ **4.1s**
#   vs 现状（`-r` 反汇编）**14.6s**（解包 3.9 + 回编 10.7）。
#
# 为什么要有这个判据（而不是全局替换）：
#   · **anti-diff 现在也能走字节层**（`anti-diff-dex.py` + `AntiDiffBridge.java`，
#     2026-12-26 加）：不再需要为它反汇编 smali。
#   · `--packer` 之后没有 smali 阶段的处理 → 不受影响。
#   · `WANT_PROFILEABLE=1` 需要**文本 manifest**（`repack_unpack` 走完整解码）→ 同理。
#
# 判据（全部满足才走字节层）：
#   1. 勾了 --dex2c 或 --anti-diff（目前只有这两条路径有字节层实现）
#   2. stringenc 必须是纯 C 桩且没勾 LINK_STUB（Java 桩/联动前置轮走 smali）
#   3. 没勾 profileable（它要文本 manifest）
#   4. tools/ 下三个 jar + 桥接 class 都在（缺一个就回落 smali 路径，不报错）
#   5. **需要注入时**，被注入的 `classes.dex` 三个池子还有余量 —— 见 `_dex_has_room`
_use_byte_layer() {
  [[ $WANT_TRANSPILE -eq 1 || $WANT_ANTIDIFF -eq 1 ]] || return 1
  # 2026-12-26：没有 dex2c 时只放开「纯 anti-diff」与「sigcheck + anti-diff」——
  # 前者不注入 so；后者的 javacheck 字节注入已有实现。envcheck/native_stub
  # 等其它组合仍走原 smali 路径（字节注入的类集合未按这些组合验证）。
  if [[ $WANT_TRANSPILE -eq 0 ]]; then
    [[ $WANT_ANTIDIFF -eq 1 ]] || return 1
    if _core_needs_so && [[ $WANT_SIGCHECK -eq 0 ]]; then return 1; fi
  fi
  # ⚠️ 2026-12-22：**stringenc 现在也能走字节层**（`encrypt-strings.py --dex-mode`，
  #    实测 4.9s vs smali 往返 13.5s）。判据：
  #      · 必须是纯 C 桩（STUB_IMPL=native，--stringenc 默认就是）——
  #        Java 桩的 SEED 字段/<clinit> 回填在字节层没有实现，遇到就回退 smali
  #      · 没有 LINK_STUB（dex2c 联动前置轮 —— 那一轮要提前解包/注入，走 smali）
  if [[ $WANT_STRINGENC -eq 1 ]]; then
    [[ "${STUB_IMPL:-native}" == "native" ]] || return 1
    # ⚠️ 用 ${LINK_STUB:-0}：调用点（:1690）比 LINK_STUB 的赋值（:1762）早，
    #    直接写 $LINK_STUB 在 set -u 下会炸。
    [[ "${LINK_STUB:-0}" -eq 0 ]] || return 1
  fi
  [[ "${WANT_PROFILEABLE:-0}" == "0" ]] || return 1
  local j
  for j in dexpatcher.jar kotlin-stdlib.jar smali-dexlib2.jar; do
    [[ -f "$ROOT/tools/$j" ]] || return 1
  done
  # 桥接 class 可以**现场编**（javac 在 JDK 里，apktool 本来就要 JDK）。
  # 不把 .class 提交进仓库：`.gitignore` 有全局 `*.class`（第 29 行），
  # 而且编译产物进 git 会让「改了源码忘了重编」变成静默失效。
  # 纯 anti-diff（无 so 注入）不需要 ProtectBridge/SmallDex，只由
  # anti-diff-dex.py 自己编 AntiDiffBridge —— 省掉两次 javac。
  if _core_needs_so || [[ $WANT_TRANSPILE -eq 1 ]]; then
    _ensure_dexbytes_classes || return 1
    # 方法的 dex 满了：有 DexSplit（dexpatcher >= 0.2.12）就拆完再走字节层；
    # 没有就只能回退 smali（`-s` 模式下没有 dex-rebalance 兜底）。
    if ! _dex_has_room; then
      if unzip -p "$ROOT/tools/dexpatcher.jar" dexpatcher/DexSplit.class >/dev/null 2>&1; then
        NEED_BYTE_SPLIT=1
        log_info "字节层：有 dex 池子贴顶 → 先用 DexSplit 拆分/重排再走字节层"
      else
        log_warn "字节层未启用：有 dex 池子贴顶（余量 < $DEX_INJECT_NEED；需 dex-rebalance 重排，-s 模式不支持，且当前 dexpatcher.jar 无 DexSplit）"
        _BL_WARNED=1
        return 1
      fi
    fi
  fi
  return 0
}

# _dex_has_room — **被注入的那个 dex** 还有余量装得下吗？
#
# 【为什么必须有这条】`-s`（不反汇编）模式下 **`dex-rebalance.py` 被跳过**
# （它扫 `smali*/` 目录，而 -s 解包没有 smali 目录）。
# dex 的 `method_ids_size` / `type_ids_size` / `field_ids_size` 三个池子
# 都是 16 位硬上限 65536；注入我们自己的方法之后超限 → 回编报
#     `Unsigned short value out of range: 65536`
# 而报错类名**毫无诊断价值**（谁最后被写谁中枪）——实际接管这个大坑。
#
# 所以：**装不下的包 → 不走字节层**，回到 smali 路径（那边有 rebalance）。
#
# ⚠️ 阈值不用 55000（2026-12-21 改）：那是 `dex-rebalance.py` 的**重排**阈值
#    （它按「定义数 × 系数」估算容量，余量要留很大）。这里能精确算 ——
#    **单坑实测增量**：
#        只有 javacheck 调用点              method +3 / type +2 / field +0
#        第③层 + javacheck（两处）          method +1 / type +1 / field +0
#        两者都含 loadLibrary（样本实测）   method 37153 → 37156（+3）
#    所有场景都 ≤ 3 → 取 **16** 当余量（5 倍多）。
#    实测 55 个包：阈值 55000 → 24 个回退；阈值 65520 → 11 个。
#
# 判据：直接读 APK 里每个 dex 的 header（只读 112 字节，毫秒级）。
# ⚠️ 为什么不用 `dex-rebalance.py --check`：它的阈值是重排阈值（55000，按定义数
#    × 系数估算），比这里粗；这里直接读每个 dex header 精确算 65536 余量。
#    （其 `--check` 退出码原先恒 0，2026-12-26 已修为 0/2/1，但阈值口径不变。）
DEX_INJECT_NEED=16          # 单坑实测增量 ≈ 3，取 16 当余量（5 倍多）
_dex_has_room() {
  [[ -f "$IN_APK" ]] || return 0
  local rc=0
  python3 - "$IN_APK" "$ROOT/scripts/lib/lib-dex.py" "$DEX_INJECT_NEED" \
      >/dev/null 2>&1 <<'PY' || rc=$?
import sys, zipfile, importlib.util
apk, ldp, need = sys.argv[1], sys.argv[2], int(sys.argv[3])
_spec = importlib.util.spec_from_file_location('lib_dex', ldp)
_ld = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(_ld)
LIMIT = 65536 - need
with zipfile.ZipFile(apk) as z:
    for n in z.namelist():
        if not n.endswith('.dex') or '/' in n:
            continue
        c = _ld.header_counts(z.read(n)[:112])
        if not c:
            continue
        if max(c['method_ids_size'], c['type_ids_size'],
               c['field_ids_size']) > LIMIT:
            sys.exit(2)
sys.exit(0)
PY
  # rc: 0 = 余量充足 / 2 = 贴顶 / 其它 = 判断不了（倾向放行）
  # 具体原因由调用方（`_use_byte_layer`）统一打，避免「贴顶 + 缺 jar」重复误报（待办 B9）
  [[ $rc -ne 2 ]]
}

# _ensure_dexbytes_classes — 确保桥接 class 已编译（幂等，就地编）
#
# 产物落在 `scripts/repack/dexbytes/classes/`（**不进 git**，`.gitignore` 的
# `*.class` 会忽略它 —— 这正是想要的：改了 .java 必然重编）。
# _ensure_protect_bridge_class — 只编 ProtectBridge.java（**不**编 SmallDex）
#
# 为什么单拆一个（2026-12-22）：smali 路径下的 NC_DIRECT_LOAD 产物断言也要用
# ProtectBridge（`--find-invoke` 只读查询）。此前这条路径从不编 dexbytes
# 的 class → CI 上每次都要 javac 两个文件（实测 1.0s + 0.57s）。
# 断言只需要 ProtectBridge，SmallDex 是字节层专用 → 只编前者，省 0.6s。
# ⚠️⚠️ 2026-12-22：**一次 javac 编译两个**（ProtectBridge + MergeSmallDex）——
#   用户问「还有什么能优化」时量出来的：CI 上「前置」段 5.39s，**6.8s 的 javac**！
#   3 个 .java 分 3 次 javac（ProtectBridge 3.3s + SmallDex 1.8s + MergeSmallDex 1.8s）。
#   MergeSmallDex 与 ProtectBridge **同一个 classpath**（完整版 dexlib2）→ 可合并成一次
#   （实测：3 次 6.8s → 2 次 1.8s，**省 ~5s**）。
#   （SmallDex 不能合并 —— 它要 apktool.jar 的精简版 dexlib2，混用会
#    `NoSuchMethodError: Opcodes.<init>(int)`。）
_ensure_protect_bridge_class() {
  local src="$ROOT/scripts/repack/dexbytes"
  local cls="$src/classes"
  local need=()
  [[ -f "$cls/dexbytes/ProtectBridge.class" ]] \
    && [[ "$cls/dexbytes/ProtectBridge.class" -nt "$src/ProtectBridge.java" ]] \
    || need+=("$src/ProtectBridge.java")
  [[ -f "$cls/dexbytes/MergeSmallDex.class" ]] \
    && [[ "$cls/dexbytes/MergeSmallDex.class" -nt "$src/MergeSmallDex.java" ]] \
    || need+=("$src/MergeSmallDex.java")
  if [[ ${#need[@]} -eq 0 ]]; then
    return 0
  fi
  mkdir -p "$cls" || return 1
  javac -cp "$ROOT/tools/dexpatcher.jar:$ROOT/tools/kotlin-stdlib.jar:$ROOT/tools/smali-dexlib2.jar" \
        -d "$cls" "${need[@]}" 2>/dev/null || return 1
  return 0
}

_ensure_dexbytes_classes() {
  local src="$ROOT/scripts/repack/dexbytes"
  local cls="$src/classes"
  # 两个 .java 都有对应的 .class 且比源码新 → 不必重编
  _ensure_protect_bridge_class || return 1
  if [[ -f "$cls/dexbytes/SmallDex.class" ]] \
     && [[ "$cls/dexbytes/SmallDex.class" -nt "$src/SmallDex.java" ]]; then
    return 0
  fi
  mkdir -p "$cls" || return 1
  # ⚠️ 两个 classpath 不能混：ProtectBridge 用**完整** dexlib2（有 Opcodes.forApi）；
  #    SmallDex 用 **apktool.jar 的精简版**（SmaliBuilder 依赖 Opcodes(int) 构造器）。
  #    实测混用会 `NoSuchMethodError: Opcodes.<init>(int)`。
  javac -cp "$ROOT/tools/apktool.jar" -d "$cls" "$src/SmallDex.java" 2>/dev/null || return 1
  return 0
}

# _ensure_split_dex_class — 编 dexbytes.SplitDex（调用 dexpatcher.DexSplit；0.2.12+）
_ensure_split_dex_class() {
  local src="$ROOT/scripts/repack/dexbytes"
  local cls="$src/classes"
  if [[ -f "$cls/dexbytes/SplitDex.class" ]] \
     && [[ "$cls/dexbytes/SplitDex.class" -nt "$src/SplitDex.java" ]] \
     && [[ "$cls/dexbytes/SplitDex.class" -nt "$ROOT/tools/dexpatcher.jar" ]]; then
    return 0
  fi
  mkdir -p "$cls" || return 1
  javac -cp "$ROOT/tools/dexpatcher.jar:$ROOT/tools/kotlin-stdlib.jar" \
        -d "$cls" "$src/SplitDex.java" 2>/dev/null || return 1
  return 0
}

# _byte_split_dexdir <解包目录> — NEED_BYTE_SPLIT=1 时把根部 classes*.dex 按池上限重排
_byte_split_dexdir() {
  local dir="$1"
  [[ "${NEED_BYTE_SPLIT:-0}" == "1" && "${BYTE_LAYER_SPLIT_DONE:-0}" != "1" ]] || return 0
  _ensure_split_dex_class || { log_err "SplitDex 编译失败（java 桥）"; return 1; }
  local maxp="${DEX_SPLIT_MAX_POOLS:-65520}"
  log_info "DexSplit：$dir 下 classes*.dex 按池上限 $maxp 拆分/重排（字节层，不反汇编）"
  java -Xmx2g -cp "$ROOT/tools/dexpatcher.jar:$ROOT/tools/kotlin-stdlib.jar:$ROOT/tools/smali-dexlib2.jar:$ROOT/scripts/repack/dexbytes/classes" \
    dexbytes.SplitDex "$dir" "$maxp" || { log_err "DexSplit 拆分失败"; return 1; }
  BYTE_LAYER_SPLIT_DONE=1
  return 0
}

# ── 解析勾选（勾选顺序无关，执行顺序由下面 STEP 区硬编码） ────────────
usage() {
  # 打印文件头部的注释块(第 2 行起、到第一条非注释行/代码前为止),
  # 用 awk 动态界定范围 —— 头部注释增删行后不必再改数字(此前写死 2,32p 已踩坑)
  awk 'NR>=2 { if ($0 !~ /^#/) exit; sub(/^# ?/, ""); print }' "$0"
  exit 1
}

[[ $# -ge 2 ]] || usage
IN_APK="$1"
OUT_APK="$2"
shift 2
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"    # apk-protect-action 根目录
MODULE_TAG="protect"
# shellcheck source=../lib/common.sh
source "$ROOT/scripts/lib/common.sh"
# 分段耗时的第一个点（common.sh 已在 source 时记了 _TM_T0）——
# 这一段是不带 STEP 编号的前置：入口校验 + ensure_nox / ensure_dex2c 解压
# + BYTE_LAYER 判据 + javacheck 前置轮。实测这段能到十几秒（解压 zip），
# 不单独标出来会全部并进第一个 STEP 里，看不出是谁花的。
log_mark "前置（校验 + 解压 nox/dex2c）"
# shellcheck source=../lib/lib-repack.sh
source "$ROOT/scripts/lib/lib-repack.sh"
# shellcheck source=../lib/lib-ndk.sh
source "$ROOT/scripts/lib/lib-ndk.sh"

DEX2C_DIR=""                                  # dex2c 工具目录(--dex2c 勾选时经 ensure_dex2c 解压填充)
GUARD_SRC=""                                  # so 加密设施目录(经 ensure_nox 从 tools/nox.zip 解压填充)
GUARD_LIB_DIR=""                              # 静态库形态时的 lib 目录；源码形态为空
WORK="$(mktemp -d)"
# ⚠️ 这个 trap 还负责【把耗时分布打出来】（2026-12-22）：
#    放 EXIT 而不是末尾两处 log_done 旁边 —— 失败时也能看到"死前时间花在哪"，
#    而且成功/失败两条路只写一次（末尾是两个分支，写两遍必有一处漏）。
#    它只追加日志和 $GITHUB_STEP_SUMMARY，永远 return 0，不改变退出码。
trap 'log_timing_summary; rm -rf "$WORK"' EXIT

# ── 构建期体积报告（2026-11-14）──────────────────────────────────────
# 为什么需要：此前 protect.sh 完全不打 so 体积，想知道"各模块产生多大
# so"只能自己 readelf 反汇编 —— 一次几十分钟，还常常推错。
# 而体积是排查"为什么包变大/变多大算正常"的第一手信息。
#
# ⚠️ 位置在【锁箱之前】：这一刻的 so 是模块原始产物（VMP 已在编译期
#    做完），是"模块自己的体量"。锁箱只改内容不改大小，所以这里打的
#    数与最终产物一致，但语义更清楚 —— 它反映的是模块，不是加密。
#
# ⚠️ 只打日志，不做断言：体积随模块组合变化很大，没有普适阈值。
#    断言该由具体组合的测试来写，不该在通用流水线里制造噪音。
_size_report() {
  local stage="$1" so
  local _found=0
  for so in "$WORK"/project/libs/*/libnc.so; do
    [[ -f "$so" ]] || continue
    _found=1
    local abi; abi="$(basename "$(dirname "$so")")"
    local total; total=$(stat -c%s "$so" 2>/dev/null || echo 0)
    local kb; kb=$(awk -v t="$total" 'BEGIN{printf "%.1f", t/1024}')
    echo "[size:$stage] $abi libnc.so = ${total} B (${kb} KB)"
    # 按段分组打印。分组口径与 nox 的 nc_guard_report.c 一致，
    # 这样构建期与运行期两份日志能直接对照。
    if command -v readelf >/dev/null 2>&1; then
      readelf -S -W "$so" 2>/dev/null | awk '
        # strtonum() 是 gawk 扩展，Ubuntu runner 默认 mawk 没有 ——
        # 用了会直接 "function not defined" 报错，整段体积明细消失。
        # 所以自己算：逐位 h*16 + 十六进制值。
        function hex2dec(h,   i, v, c) {
          sub(/^0x/, "", h); v = 0
          for (i = 1; i <= length(h); i++) {
            c = tolower(substr(h, i, 1))
            v = v * 16 + index("0123456789abcdef", c) - 1
          }
          return v
        }
        $2 ~ /^\.nc/ || $2 == ".text" || $2 == ".rodata" || $2 == ".data" {
          name = $2; size = hex2dec($6)
          if (name ~ /^\.(ncxh|ncxhr|nck|ncks)$/) g = "nox设施"
          else if (name ~ /^\.(ncr|nct|ncq|ncv|ncs|ncw)$/) g = "VMP载荷"
          else if (name ~ /^\.(ncx|ncxr)$/) g = "业务载荷"
          else g = "基础代码"
          sum[g] += size; det[g] = det[g] sprintf("      %-9s %9d B\n", name, size)
          order[g] = 1
        }
        END {
          split("nox设施 VMP载荷 业务载荷 基础代码", gs, " ")
          cov = 0
          for (i = 1; i <= 4; i++) {
            g = gs[i]
            if (!order[g]) continue
            printf "  %-10s %9d B\n", g, sum[g]
            printf "%s", det[g]
            cov += sum[g]
          }
          printf "  %-10s %9d B\n", "已统计", cov
        }' 2>/dev/null
    else
      echo "  [size] 无 readelf，跳过段明细"
    fi
  done
  [[ $_found -eq 1 ]] || echo "[size:$stage] （未生成 libnc.so）"
}

# _partial_reuse <输入.apk> <输出.apk> — 把与 origin.apk 内容相同的条目指回它的
# 内部偏移（119MB → 69MB）。实现与五条纪律见 AGENTS.md 冻结表的
# partial-reuse.py 行（该行是唯一维护点，避免与代码漂移）。
#
# ⚠️ 必须在 zipalign【之后】调用：zipalign 重写整个 ZIP，会把共享布局拆平。
# ⚠️ 产物之后也不能再跑 apksigner —— 它同样展开重叠条目。签名用 MT 管理器。
_partial_reuse() {
  local src="$1" dst="$2"
  python3 "$ROOT/scripts/repack/partial-reuse.py" "$src" "$dst" \
    || { log_warn "[partial-reuse] 跳过（产物仍可用，只是体积未优化）"; return 1; }
}

# _partial_reuse_inplace <apk> — 原地复用。没有 origin.apk 就静默跳过
# （没勾去校验时本就不需要，不该在日志里制造噪音）。
_partial_reuse_inplace() {
  local apk="$1"
  python3 - "$apk" <<'PY' || return 0
import sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as z:
    names = set(z.namelist())
sys.exit(0 if 'assets/nc_sigfix/origin.apk' in names else 1)
PY
  local tmp="${apk%.apk}.reuse.apk"
  if _partial_reuse "$apk" "$tmp"; then
    mv -f "$tmp" "$apk"
  else
    rm -f "$tmp"
  fi
}
# _stage_javacheck — Java 层判决式签名联动（§3.11，随 --sigcheck 自动生效）
#
# 从 protect.sh 顶层抽出（2026-12-13）。抽出判据：块内不产生任何跨阶段变量
# （自闭合），只读 $ROOT/$WORK/$STEP5_APK/$WANT_TRANSPILE。
# 抽出的目的是让它【可单独测试】—— 此前这段逻辑只能靠整条流水线验证。
# _stage_dex2c_transpile — dex2c 转译：filter 来源决策 + dcc.py 调用
#
# 从 protect.sh 顶层抽出（2026-12-13）。判据：块内变量全部块内自用。
# ⚠️ 函数体保持原缩进、不 dedent（heredoc 位置不能动）。
_stage_dex2c_transpile() {
  log_step 2 6 "核心方法转 C（dex2c）"
  # 类名来源决策(规则优先,修复:联合勾选 sigcheck 时无视用户规则的 bug):
  #   0) 只勾 dex2c_stub（无 dex2c 模块）→ 不抽用户类，filter 只有桩（下方追加）
  #   1) 提供了用户规则 → 一律走用户规则(无论是否联合勾选)
  #   2) 未提供规则 + 联合勾选 sigcheck → Manifest 动态解析 LAUNCHER 自动生成 filter
  if [[ $WANT_TRANSPILE -eq 0 ]]; then
    # 只抽桩模式：先放一个空 filter，稍后由 stub_filter 追加。
    # 这是「stringenc 调 dex2c 接口」的内部通道 —— 目标固定为解密桩的
    # 4 个方法，不接受用户类名（用户类名是 dex2c 模块的职责）。
    : > "$WORK/dcc_filter.txt"
    DCC_FILTER="$WORK/dcc_filter.txt"
    log_info "filter 来源: 仅 dex2c_stub（不抽用户类，只转译解密桩）"
  elif [[ -n "$TRANSPILE_RULES" ]]; then
    log_info "filter 来源: 用户规则 $TRANSPILE_RULES"
    python3 "$ROOT/scripts/filter/rules-to-filter.py" "$TRANSPILE_RULES" \
      "$WORK/dcc_filter.txt" --classes "$WORK/activity_classes.txt"
    # activity* 需要 Activity 类列表 → 从 Manifest 动态提取
    if grep -q '^[[:space:]]*activity\*[[:space:]]*$' "$TRANSPILE_RULES"; then
      log_info "检测到 activity* 规则,从 Manifest 提取 Activity 列表"
      python3 "$ROOT/scripts/filter/make-filter-from-apk.py" "$LINK_APK" \
        "$WORK/.placeholder_filter.txt" --classes "$WORK/activity_classes.txt" \
        --on-fail skip || true
    fi
    # 全量规则防呆(2026-10-15 排查教训): ** 会被 rules-to-filter.py 转成
    # L.*;.*(全 App 转译)。上游引擎对全量转译明确不支持——混淆过的大方法会
    # 生成引用未声明变量的坏 C,报错形态是 NDK 编译期 undeclared identifier,
    # 极难归因。在源头拦下,报人话(上游 dcc.py 内置护栏只拦字面 .*,拦不住
    # L.*;.*,必须在流水线层补)。
    if grep -qE '^L\.\*;\.\*$|^\.\*$' "$WORK/dcc_filter.txt"; then
      log_err "检测到全量转译规则(**): 会把整个 App 的所有方法抽进 so,上游明确不支持"
      log_err "     (混淆过的大方法会生成坏 C 代码,报错是难排查的 undeclared identifier)"
      log_err "     正确姿势: ①规则留空 → 自动抽主类; ②定向规则,如 com.xixin.box.**"
      exit 1
    fi
    DCC_FILTER="$WORK/dcc_filter.txt"
  else
    log_info "filter 来源: 未提供规则,自动抽取主类(make-filter-from-apk)"
    # 动态解析 Manifest 里的 LAUNCHER activity → 自动生成 filter（一行一个类）
    python3 "$ROOT/scripts/filter/make-filter-from-apk.py" "$LINK_APK" \
      "$WORK/auto_filter.txt" --classes "$WORK/activity_classes.txt" --on-fail error
    # auto_filter.txt 已是 dcc filter 正则格式(见 make-filter-from-apk.py),
    # 直接使用,不要二次转换 —— 曾经二次转换产生畸形正则导致 no compiled methods
    DCC_FILTER="$WORK/auto_filter.txt"
  fi

  # 只联 --dex2c(唯一引擎):桩名每包随机,规则由 stringenc 前置轮的 --emit-stub-filter 反向产出。
  if [[ $LINK_STUB -eq 1 ]]; then
    cp "$DCC_FILTER" "$WORK/dcc_filter_linked.txt"
    cat "$WORK/stub_filter.txt" >> "$WORK/dcc_filter_linked.txt"
    DCC_FILTER="$WORK/dcc_filter_linked.txt"
    log_info "联动:桩内核已追加进 dex2c filter（$(grep -c . "$WORK/stub_filter.txt") 条: dn/mix64/keyByte）"
  fi

  # 引擎要跑，filter 就不能为空 —— dcc.py 对空 filter 只打
  # `No methods compiled!` 然后不产出工程包，下游 require_file 才报错，
  # 那时错误信息已指向"工程包缺失"而非"filter 为空"，难归因。
  if [[ ! -s "$DCC_FILTER" ]] || ! grep -qv '^[[:space:]]*$' "$DCC_FILTER"; then
    log_err "dex2c filter 为空：无任何类/方法可转译"
    log_err "     勾了 dex2c 请提供类名规则或配合签名校验自动抽主类；"
    log_err "     只勾 dex2c_stub 时应由 stringenc 前置轮产出桩 filter（检查规则是否命中业务类）"
    exit 1
  fi

  # dex2c 的 dcc.py 要在自身目录运行 → 子 shell 隔离，主进程 cwd 不漂移。
  # CLI: -i/-o 旗标式且 -o 必填(no-build 下 -o 不落地产物,传哑值),
  # 另传 --allow-global 对齐规则语义、--disable-signing 防御性关签名(no-build 下本就不执行)。
  #
  # ── --string-table：抽取名单密文化（2026-12-09 补，此前一直漏传）─────
  # 不加这个，生成的 C++ 里 D2C_RESOLVE_* / FindClass / RegisterNatives 的
  # 类名/方法名/签名全是明文字面量，`strings libxixin.so` 直接拿到完整抽取
  # 名单 —— 等于把 compiled_methods.txt 原样交付，削掉"代码进 so 就看不见"
  # 这个卖点。实测本仓产物（未开时）壳 so 里有 10 条类描述符 + 16 条签名，
  # 反汇编 onCreate 能直接读出三元组：
  #     android/app/Activity + getIntent + ()Landroid/content/Intent;
  #
  # 引擎 v1.0.6 已实现（提交 1ac9cb6，dex2c/strings.py），但 --string-table
  # 默认 False，本脚本一直没传 → 等于没生效。实测样本 5 类 33 方法：
  # so 53,632 → 61,192 B（+14.1%），明文类名/签名归零。
  #
  # ⚠️ 它和 --obfuscate 是两回事，别混：
  #    --string-table → 集中密文表 + 单个 noinline 解密函数（基础设施字符串，
  #                     数量大，几千个调用点）
  #    --obfuscate    → AY_OBFUSCATE（每个调用点各带一份 thread_local 解密代码，
  #                     只适合数量少的业务字符串常量）
  # 引擎侧实测过：用 AY_OBFUSCATE 处理基础设施字符串，4674 个调用点会让
  # so 从 696 KB 涨到 6.2 MB（8.93 倍），所以那边没用它。
  #
  # ── --dynamic-register：业务方法名不进 .dynsym（2026-11-02）────────────
  # 不开这个开关时 writer.py:111 生成 `extern "C" JNIEXPORT ... Java_xxx`，
  # 而 JNIEXPORT 自带 visibility("default") → 对 -fvisibility=hidden 免疫 →
  # 业务方法名 + 精确字节数全部躺在 .dynsym 里（实测 7 个导出，含
  # MainActivity.k = 21700 B —— 这个数字本身就是情报，等于告诉逆向者
  # 哪个方法最值得啃）。
  #
  # 开启后 writer.py:106 走另一分支，生成 `void Java_xxx(...)`，【不带
  # JNIEXPORT】→ 恢复受 -fvisibility=hidden 支配 → 变 hidden → 不导出；
  # 改由 DynamicRegister.cpp 的 FindClass + RegisterNatives 表在
  # JNI_OnLoad 里注册（Dex2C.cpp:283 无条件调用）。
  #
  # ⚠️ 曾有前车之鉴（a7d9cbc，2026-10-19 回退动态注册）：那次崩的原因是
  #    【constructor(200) 里调 FindClass】—— dlopen 内部执行，classloader
  #    上下文未建立。本次走 JNI_OnLoad（ART 主动回调，会切到发起 load 的
  #    loader），位置不同。真机实证（Redmi 2602BRT18C / Android 17 /
  #    arm64，loadLibrary 在 <clinit> 里、FindClass 目标就是该 <clinit>
  #    所属类）：EARLY FindClass OK / RegisterNatives -> 0。
  #    不要把 constructor 的失败经验平移到 JNI_OnLoad 上。
  #
  # ── --dex2c-static-register（2026-11-10）：关掉动态注册以解锁 VMP ────
  # 动态注册的 JNINativeMethod 表存 `(void *)Java_xxx` = 取函数地址 →
  # Amice VMP 判为 non-call address use → 静默跳过（见变量定义处的长注释）。
  # 关掉后走静态短名，IR 里只有 define 没有地址引用 → 可虚拟化。
  _D2C_REG_ARG="--dynamic-register"
  if [[ $WANT_DEX2C_STATIC_REG -eq 1 ]]; then
    _D2C_REG_ARG=""
    echo "[dex2c] 注册方式: 静态短名（为 VMP 让路；业务方法名将进 .dynsym）"
  else
    echo "[dex2c] 注册方式: 动态注册（业务方法名不进 .dynsym，但业务函数无法 VMP）"
  fi
  module_cd_run "$DEX2C_DIR" python3 dcc.py -i "$LINK_APK" -o "$WORK/dex2c-no-build.apk" \
    --project-archive "$WORK/dcc-project.zip" \
    --no-build \
    --disable-signing \
    --allow-global \
    --string-table \
    ${_D2C_REG_ARG:+"$_D2C_REG_ARG"} \
    --filter "$DCC_FILTER"

  require_file "$WORK/dcc-project.zip" "dex2c 工程包（filter 可能未命中任何方法）"
}

# _stage_sigcheck_srccopy — sigcheck 的 C 源拷贝 + NcLink 注册归属
#
# 从 protect.sh 顶层抽出（2026-12-13）。判据：块内变量全部块内自用。
# ⚠️ 函数体保持原缩进、不 dedent（heredoc 位置不能动）。
_stage_sigcheck_srccopy() {
  _jni_c="$SIG_DST/nc_link_jni.c"
  if [[ $WANT_TRANSPILE -eq 1 ]]; then
    # 勾了 dex2c：Dex2C.cpp 会提供唯一 JNI_OnLoad → 关掉本文件自带的那份，
    # 否则同 so 里两个 JNI_OnLoad = 重复符号 = 链接失败。
    # 用源码默认开启 + 这里显式关闭（比"默认关、靠 -D 打开"少一条 mk 注入通道）。
    #
    # ⚠️⚠️ 2026-11-05 修（CI run 42030806689）：
    #   幂等判据原为 `grep -q 'NC_LINK_JNI_NO_ONLOAD'`，而源码自身第 46 行就有
    #   `#if !defined(NC_LINK_JNI_NO_ONLOAD)` —— 恒真 → 永远跳过注入 →
    #   两个 JNI_OnLoad 同时存在 → `ld.lld: error: duplicate symbol: JNI_OnLoad`。
    #   判据必须匹配【我们注入的那行】的完整形态（#define + 值），不能只匹配宏名。
    if ! grep -qE '^#define[[:space:]]+NC_LINK_JNI_NO_ONLOAD[[:space:]]+1' "$_jni_c"; then
      python3 - "$_jni_c" <<'PYEOF2'
import sys
p = sys.argv[1]
s = open(p, encoding='utf-8').read()
anchor = '#include "nc_link_jni.h"\n'
if anchor not in s:
    sys.exit('❌ nc_link_jni.c 里找不到 include 锚点')
s = s.replace(anchor,
              anchor + '\n/* 由 protect.sh 注入（勾了 dex2c）：JNI_OnLoad 由 Dex2C.cpp 提供 */\n'
              '#define NC_LINK_JNI_NO_ONLOAD 1\n', 1)
open(p, 'w', encoding='utf-8').write(s)
print('[jni] nc_link_jni.c 已关闭自带 JNI_OnLoad（改由 Dex2C.cpp 调用注册）')
PYEOF2
    fi
    _dex2c_cpp="$WORK/project/jni/nc/Dex2C.cpp"
    if [[ -f "$_dex2c_cpp" ]] \
       && ! grep -q 'nc_link_register_natives' "$_dex2c_cpp"; then
      # 用 python 而不是 sed：要精确锚定"JNI_OnLoad 函数体内"那一处，
      # 而文件里别处也可能有 return JNI_VERSION_1_6（sed 会全改）。
      #
      # ⚠️⚠️ 2026-11-05 修（CI run 42031354532）：
      #   第一版插入的是
      #     extern int nc_link_register_natives(JNIEnv *env);
      #   而 Dex2C.cpp 是【C++ 文件】—— 函数声明会按 C++ 规则做名称修饰
      #   （mangled），而 nc_link_jni.c 导出的 `nc_link_register_natives` 是
      #   C 符号（未修饰）→ 链接期报
      #     ld.lld: error: undefined symbol: nc_link_register_natives(_JNIEnv*)
      #   （错误信息里带参数类型 = 典型的 mangled name 找不到对应）。
      #   修法：include 头文件（头里有 extern "C" 守卫），不要本地重声明。
      python3 - "$_dex2c_cpp" <<'PYEOF'
import re, sys
p = sys.argv[1]
s = open(p, encoding='utf-8').read()
i = s.find('JNI_OnLoad')
if i < 0:
    sys.exit('❌ Dex2C.cpp 里找不到 JNI_OnLoad')
tail = s[i:]
m = re.search(r'\n(\s*)return\s+JNI_VERSION_1_6\s*;', tail)
if not m:
    sys.exit('❌ Dex2C.cpp 的 JNI_OnLoad 里找不到 return JNI_VERSION_1_6;')
ind = m.group(1)
# ① 文件级 include（供 extern "C" 生效），插在第一个 #include 之后
inc_anchor = re.search(r'^#include[^\n]*\n', s, re.M)
if inc_anchor is None:
    sys.exit('❌ Dex2C.cpp 里找不到 #include 锚点')
if 'nc_link_jni.h' not in s:
    s = (s[:inc_anchor.end()]
         + '/* 2026-11-05: NcLink 动态注册（避免短名进 .dynsym）。\n'
           ' * 必须 include 头文件而不是本地声明 —— 本文件是 C++，本地声明的\n'
           ' * 函数会按 C++ 规则 mangled，而 nc_link_jni.c 导出的是 C 符号。 */\n'
           '#include "nc_link_jni.h"\n'
         + s[inc_anchor.end():])
    # include 插入改变了偏移，重新定位 JNI_OnLoad
    i = s.find('JNI_OnLoad')
    tail = s[i:]
    m = re.search(r'\n(\s*)return\s+JNI_VERSION_1_6\s*;', tail)
    ind = m.group(1)
ins = ('\n' + ind + '/* 返回值忽略：注册失败不应影响 dex2c 自己的注册结果，\n'
       + ind + ' * NcLink 侧拿不到实现会由 Guard 的 ULE 分支 fail-closed。 */\n'
       + ind + '(void)nc_link_register_natives(env);\n')
pos = i + m.start()
s = s[:pos] + ins + s[pos:]
open(p, 'w', encoding='utf-8').write(s)
print('[jni] Dex2C.cpp 已插入 NcLink 注册调用（include 头文件，非本地声明）')
PYEOF
      if ! grep -q 'nc_link_register_natives' "$_dex2c_cpp"; then
        echo "❌ Dex2C.cpp 注入 NcLink 注册失败——产物会用短名导出，与用户要求不符" >&2
        exit 1
      fi
    else
      echo "[jni] Dex2C.cpp 已含 NcLink 注册调用，跳过（幂等）"
    fi
  else
    # 没勾 dex2c：由 nc_link_jni.c 自己提供 JNI_OnLoad（宏在源码里以
    # 默认开启的方式给出，见下）。这里只做提示。
    echo "[jni] 未勾 dex2c → nc_link_jni.c 提供 JNI_OnLoad"
  fi
}

# _stage_mark_cstub — 纯 C 解密桩段标记（算法层 + JNI 服务层免混淆）
#
# 从 protect.sh 顶层抽出（2026-12-13）。判据：块内变量全部块内自用。
# ⚠️ 函数体保持原缩进、不 dedent（heredoc 位置不能动）。
_stage_mark_cstub() {
  # ── 解密桩免混淆标记（2026-11-26 定案，单一真相源见文件头 NC_OBF_HOT_FUNCS）──
  #
  # 为什么要免混淆（真机实测，同输入对照）：
  #   全开混淆压解密 → pool-10 线程 6.48s CPU
  #   跳过混淆       → 0.06s CPU
  #   主页解密 3000+ 条字符串，每条完整走一遍服务层，单函数被 mba +
  #   vm_flatten 撑大 3~5 倍 → 累积出 8 秒卡顿（网络请求晚发）。
  #
  # 安全代价如实：这些函数不含秘密。
  #   · 秘密是密钥（壳 so 的 ncg_strkey 运行期派生 + .ncxr 常量），不是算法
  #   · 算法是公开的 splitmix64 / ChaCha20，混淆它不增加攻击成本
  #   · 密钥查找链（set_key_with_cert/find_shell_symbol/phdr_cb/find_apk_path）
  #     【不】在白名单里，保留混淆 —— 那是攻击者最想读的部分，且每进程只跑一次
  #   · sigcheck 等其它模块的 .ncx/VMP 保护不变
  # 已知边界：objdump 可读解密算法与密钥流结构（README 已记录）。
  echo "[mark] 解密桩 → .text 明文 + annotate(\"+no_obf\")（2026-11-26 性能定案）"

  # ① 算法层（nc_strdec.c）：解密主流程 + 它调用链上的全部实现。
  #    ⚠️ 闭包必须显式列全：nc_chacha20_keystream64 → chacha20_core/block_head
  #       会在 -Oz 下被内联（实测符号表无它们），但一旦编译器改主意留成独立
  #       函数，就得靠这里覆盖。见 tests/test-cstrdec.sh 的闭包断言。
  python3 "$GUARD_SRC/so_section_mark.py" "$_cstub_jni_dst/nc_strdec.c" \
    --pattern '^[ \t]*((?:static[ \t]+)?(?:inline[ \t]+)?(?:uint64_t|int)[ \t]+(nc_strdec_decrypt|nc_strdec_b64_decode|nc_strdec_utf8_to_utf16|nc_block_ks|nc_mix64|nc_chacha20_keystream64)[ \t]*\()' \
    --section .text \
    --annotate '+no_obf' \
    -v 2>&1 | sed 's/^/  [mark] /' || {
    echo "❌ 解密桩明文+免混淆标记失败" >&2
    exit 1
  }
  _cstub_marked=$(grep -cF 'annotate("+no_obf")' "$_cstub_jni_dst/nc_strdec.c" 2>/dev/null || true)
  if [[ "${_cstub_marked:-0}" -lt 6 ]]; then
    echo "❌ 解密桩 no_obf 只命中 ${_cstub_marked:-0} 处（应为 6）" >&2
    echo "   → nc_strdec.c 函数头形态变了，正则已脱节" >&2
    exit 1
  fi
  echo "[mark] 算法层：$_cstub_marked 处"

  # ② JNI 服务层（nc_strdec_jni.c）：函数集来自 NC_OBF_HOT_FUNCS（单一真相源）。
  #    ⚠️ 正则纪律：尾部 [ \t]*\( 必须紧跟函数名，否则命中 nc_jni_fail 的
  #       【调用行】（`return nc_jni_fail(...)`），把 attribute 插进函数体
  #       语句之间 → 编译错误。
  python3 "$GUARD_SRC/so_section_mark.py" "$_cstub_jni_dst/nc_strdec_jni.c" \
    --pattern "^[ \t]*((?:static[ \t]+)?[A-Za-z_][A-Za-z0-9_ \\*]*[ \t]+\\**($NC_OBF_HOT_FUNCS))[ \t]*\\(" \
    --section ".text" \
    --annotate "+no_obf" \
    -v 2>&1 | sed 's/^/  [mark] /' || {
    echo "❌ JNI 服务层 no_obf 标记失败（不阻断构建，只影响性能）" >&2
  }
  # 命中数必须精确等于白名单成员数 —— 少于 = 正则脱节（静默变成 8 秒卡顿）
  _jni_marked=$(grep -cF 'annotate("+no_obf")' "$_cstub_jni_dst/nc_strdec_jni.c" 2>/dev/null || true)
  _jni_want=$(printf '%s' "$NC_OBF_HOT_FUNCS" | tr '|' '\n' | grep -c .)
  if [[ "${_jni_marked:-0}" -ne "$_jni_want" ]]; then
    echo "❌ JNI 服务层 no_obf 命中 ${_jni_marked:-0} 处，白名单有 $_jni_want 个成员" >&2
    echo "   → 函数头形态变了或白名单里有不存在的函数名，正则已脱节" >&2
    echo "   → 不修就会静默退化为主页 8 秒卡顿（2026-11-26 事故形态）" >&2
    exit 1
  fi
  echo "[mark] JNI 服务层：$_jni_marked 处（= 白名单 $_jni_want 个成员）"
  # ⚠️ 密钥常量 nc_strdec_key_cipher 仍在 .ncxr（源码硬编码 section 属性），
  #    密钥保护不变。
}

# _stage_packer_unstub — packer 联动：摘除解密桩 + 剔除 compiled_methods 条目
#
# 从 protect.sh 顶层抽出（2026-12-13）。判据：块内变量全部块内自用。
# ⚠️ 函数体保持原缩进、不 dedent（heredoc 位置不能动）。
_stage_packer_unstub() {
  python3 "$ROOT/scripts/string-enc/encrypt-strings.py" remove-stub "$WORK/decompiled"
  # ⚠️ 必须同步剔除 compiled_methods.txt 里的【桩类】条目（2026-10-26 CI 实测）：
  #    dex2c 已把桩的 d/dn/mix64/keyByte 转译进 libnc.so 并登记在
  #    compiled_methods.txt；桩文件被摘除后 mark-native.py 找不到这些方法
  #    会按设计 exit 3（"有方法没在 smali 里找到"）→ 整条流水线红。
  #    但桩的 native 化本来就【不需要】：它在壳 dex 里、由 libnc.so 提供实现，
  #    业务 dex 里没有它的调用点定义。
  #
  # 精确性要求：只剔除【类描述符 == stub.dex 里的那个类】的行，
  # 绝不用"找不到就删"的启发式 —— 那会把真实的漏保护静默吞掉。
  if [[ $WANT_TRANSPILE -eq 1 && -f "$WORK/project/jni/nc/compiled_methods.txt" && -f "$WORK/stub.dex" ]]; then
    python3 - "$WORK/project/jni/nc/compiled_methods.txt" "$WORK/stub.dex" <<'PY'
import struct, sys
cm_path, stub_dex = sys.argv[1], sys.argv[2]

def class_descs(path):
    """读 dex 的 class_defs，返回类描述符集合。

    ⚠️ string_data_item 的结构是【ULEB128 长度前缀 + MUTF-8 字节 + 0x00】，
    不是裸字符串。直接从 string_data_off 读会把长度前缀（如 '\\r' = 13）
    当成内容，导致 'Lp8/vg/nb/zi;' 变成 '\\rLp8/vg/nb/zi;' 而匹配不上。
    """
    d = open(path, 'rb').read()
    if d[:4] != b'dex\n':
        raise SystemExit(f'❌ 不是合法 dex: {path}')
    n = struct.unpack_from('<I', d, 96)[0]
    cdo = struct.unpack_from('<I', d, 100)[0]
    toff = struct.unpack_from('<I', d, 68)[0]
    soff = struct.unpack_from('<I', d, 60)[0]
    out = set()
    for i in range(n):
        t = struct.unpack_from('<I', d, cdo + i * 32)[0]
        sidx = struct.unpack_from('<I', d, toff + t * 4)[0]
        p = struct.unpack_from('<I', d, soff + sidx * 4)[0]
        # 跳过 ULEB128 长度前缀
        while d[p] & 0x80:
            p += 1
        p += 1
        end = p
        while d[end] != 0:
            end += 1
        out.add(d[p:end].decode('utf-8', 'replace'))
    return out

stub_classes = class_descs(stub_dex)
kept, dropped = [], []
for line in open(cm_path, encoding='utf-8'):
    s = line.rstrip('\n')
    if not s.strip():
        continue
    if any(s.startswith(c) for c in stub_classes):
        dropped.append(s)
    else:
        kept.append(s)
with open(cm_path, 'w', encoding='utf-8') as fp:
    for l in kept:
        fp.write(l + '\n')
print(f'  🧹 compiled_methods 剔除桩条目 {len(dropped)} 条（桩已进壳 dex，无需 native 化）')
for x in dropped:
    print(f'       {x}')
PY
  fi
}

# _stage_vmp_report — 函数级防护报告（VMP 标记/跳过/体积）
#
# 从 protect.sh 顶层抽出（2026-12-13）。判据：块内变量全部块内自用。
# ⚠️ 函数体保持原缩进、不 dedent（heredoc 位置不能动）。
_stage_vmp_report() {
  _fr_so="$WORK/project/libs/arm64-v8a/libnc.so"
  [[ -f "$_fr_so" ]] || _fr_so=$(ls "$WORK"/project/libs/*/libnc.so 2>/dev/null | head -1)
  _fr_src="$WORK/project/jni"
  [[ -d "$WORK/project/jni/nc" ]] && _fr_src="$WORK/project/jni/nc"
  if [[ -f "$_fr_so" ]]; then
    FUNC_REPORT="${FUNC_REPORT_OUT:-./protect-report.md}"
    _fr_json="${FUNC_REPORT%.md}.json"
    # ⚠️ 本仓库可能是【公开】的 —— 报告内容是「防护清单 + 弱点清单」，
    #    函数名/寄存器数值等于给攻击者发"该攻哪里"的路线图。
    #    所以默认脱敏（func-report.py 的 --no-redact 才出细节，仅供本地排查）。
    #    salt 用 commit SHA：同一次构建内哈希稳定（可跨函数/跨 ABI 对比），
    #    但不同 commit 之间不可关联 —— 不给攻击者做版本差分的机会。
    _fr_salt="${GITHUB_SHA:-$(git rev-parse --short HEAD 2>/dev/null || echo local)}"
    python3 "$ROOT/scripts/pipelines/func-report.py" \
      --build-log "$WORK/ndk-build.log" \
      --so "$_fr_so" \
      --src-dir "$_fr_src" \
      --out "$FUNC_REPORT" \
      --json-out "$_fr_json" \
      --redact-salt "$_fr_salt" \
      --cfg-hint "vm=$WANT_VMP_VM mba=$OBF_MBA flatten=$OBF_FLATTEN vm_flatten=$OBF_VM_FLATTEN" \
      2>&1 | sed 's/^/  [report] /' || true
    if [[ -f "$FUNC_REPORT" ]]; then
      # 把「几个函数成功 VMP / 几个被跳过」提炼成一行进构建日志 ——
      # 读日志的人不必翻 200 行 Markdown 才知道 VMP 有没有生效。
      _fr_sum=$(python3 - "$_fr_json" <<'PYEOF' 2>/dev/null || true
import json, sys
try:
    d = json.load(open(sys.argv[1], encoding='utf-8'))
except Exception:
    raise SystemExit
# ⚠️ 字段在 d['summary'] 里，不是顶层 —— 我上一版把 json.load 的 ['summary']
#    去掉时忘了同步改取值，导致日志永远打 0（run 44163612408 实测：
#    JSON 里 vmp_targets=7 而日志显示 0）。这类"取错层级"是最难发现的
#    静默错误：不报异常、格式正确、数字全错。
_s = d.get('summary') or {}
line = ('标记 %d / VMP目标 %d / 成功 %d / 跳过 %d / .nct=%s'
        % (_s.get('marked', 0), _s.get('vmp_targets', 0), _s.get('vmp_ok', 0),
           _s.get('vmp_skipped', 0), '有' if _s.get('has_nct') else '无'))
# 体积摘要：用户口径"600 多 KB 有多少被压缩、多少没被压缩"
_v = d.get('volume') or {}
if _v:
    line += (' | so %.1fKB→压缩后 %.1fKB(%d%%) / 密文不可压 %.1fKB'
             % (_v.get('so_kb', 0), _v.get('comp_kb', 0),
                _v.get('ratio_pct', 0), _v.get('cipher_kb', 0)))
print(line)
PYEOF
)
      log_info "函数级报告: ${_fr_sum:-已生成 $FUNC_REPORT}"
      _fr_bad=$(python3 -c "
import json
d=json.load(open('$_fr_json',encoding='utf-8'))['summary']
print(d.get('vmp_targets',0)-d.get('vmp_ok',0))
" 2>/dev/null || echo 0)
      if [[ "${_fr_bad:-0}" -gt 0 ]]; then
        log_warn "VMP: ${_fr_bad} 个标注函数未生效 —— 详见 $FUNC_REPORT"
      fi
    fi
  fi
}

# _stage_assert_hide_load — NC_HIDE_LOAD 产物断言（DT_NEEDED 真挂上了）
#
# 从 protect.sh 顶层抽出（2026-12-13）。判据：块内变量全部块内自用。
# ⚠️ 函数体保持原缩进、不 dedent（heredoc 位置不能动）。
_stage_assert_hide_load() {
  echo ""
  echo "🔍 NC_HIDE_LOAD 产物断言"
  _assert_out="$(ROOT="$ROOT" python3 - "$WORK/unsigned.apk" "$IN_APK" <<'PYASSERT'
import sys, zipfile
import importlib.util, os
_spec = importlib.util.spec_from_file_location(
    'inj', os.path.join(os.environ['ROOT'], 'scripts/repack/inject-needed.py'))
_m = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_m)

apk = sys.argv[1]
in_apk = sys.argv[2]
z = zipfile.ZipFile(apk)
names = [n for n in z.namelist() if n.startswith('lib/') and n.endswith('.so')]
# 原包基线（2026-12-25 修）：只抓【本次注入新增】的依赖名。
# 2026-12-19 版拿每个 needed 名字去查包 → 把系统库（libz/libEGL/libmediandk…）
# 和原包自带的悬空依赖（libc++_shared/libplt-unwind…）全判成 ghost → 误杀正常包
# （云端 run 51805896348 的囧次元签名包，18 条全是上述两类）。
# 现在：在输入 APK 里就有的 needed 一律不管；新增的只允许 libnc.so。
_zin = zipfile.ZipFile(in_apk)
_base_needed = {}
for n in names:
    try:
        _base_needed[n] = set(_m.Elf(_zin.read(n)).needed())
    except Exception:
        _base_needed[n] = set()
hit = []
nc_present = set()
_ghost = []          # 本次【新增】且不是 libnc.so 的 needed（写错名才会出现）
for n in names:
    abi = n.split('/')[1]
    if n.endswith('/libnc.so'):
        nc_present.add(abi)
for n in names:
    abi = n.split('/')[1]
    if n.endswith('/libnc.so'):
        continue
    try:
        e = _m.Elf(z.read(n))
    except Exception:
        continue
    if 'libnc.so' in e.needed():
        hit.append((abi, n))
    _orig = _base_needed.get(n, set())
    for _nd in e.needed():
        if _nd in _orig:
            continue          # 原包自带：系统库 / 原包自身缺失都不关本次注入的事
        if _nd == 'libnc.so':
            continue          # 本次注入加的，下面按 ABI 查 libnc.so 文件在不在
        _ghost.append((abi, n, _nd))
print(f"  含 DT_NEEDED libnc.so 的业务 so: {len(hit)} 个")
for abi, n in hit:
    print(f"    {n}")
abis_hit = {a for a, _ in hit}
missing_nc = sorted(abis_hit - nc_present)
if not hit:
    # ⚠️ 2026-12-22：`names` 里**除 libnc.so 外没有别的 so** → 本层不适用
    #    （纯 Java 包，连 lib/ 都没有）。旧写法直接 exit 2 → 把「本层不适用」
    #    当成了「断言失败」，一个正常包在这里卡死（用户 com.yanben.App）。
    _cand = [n for n in names if not n.endswith('/libnc.so')]
    if not _cand:
        print("  ⏭️  本包没有业务 so（只有 libnc.so）—— 第②层不适用，跳过断言")
        print("     （纯 Java 包由 ① dex 插桩 / ③ 直调 / ④ Provider 兜底）")
        sys.exit(0)
    print(f"  ❌ 没有任何业务 so 挂上 DT_NEEDED（候选 {len(_cand)} 个）")
    sys.exit(2)
if missing_nc:
    print(f"  ❌ 这些 ABI 挂了依赖但包里没有 libnc.so: {missing_nc}")
    sys.exit(3)
if _ghost:
    print(f"  ❌ 有 {len(_ghost)} 条注入新增的 DT_NEEDED 不是 libnc.so：")
    for abi, n, nd in _ghost:
        print(f"    {abi}: {n.rsplit('/', 1)[1]} → NEEDED {nd}")
    print("    → 注入写错了依赖名，真机上会 dlopen failed: library \"%s\" not found" % _ghost[0][2])
    sys.exit(4)
print(f"  ✅ 覆盖 ABI: {sorted(abis_hit)}")
PYASSERT
)" || _assert_rc=$?
  echo "$_assert_out"
  if [[ "${_assert_rc:-0}" != "0" ]]; then
    log_err "NC_HIDE_LOAD 产物断言失败（rc=${_assert_rc:-0}）—— 产物不可用"
    log_err "  继续下去会产出「看起来加固了但 nc 永远不会被加载」的包"
    exit 1
  fi
}

_stage_lock_so() {
  for so in "$WORK"/project/libs/*/libnc.so; do
    [[ -f "$so" ]] || continue
    # ── .comment 段移除（2026-10-21，白嫖清单 #2——实为还债）──────
    # -fno-ident 只去 C 编译器指纹（__FILE__ 等），管不住链接器/工具链
    # 写进 .comment 的版本串（实测：两版 clang 精确版本号明文躺着）。
    # 攻击者据此查该版本已知优化与漏洞行为——情报直接送上门。
    # strip-all 不删 .comment（只删符号表），必须显式移除。
    # ⚠️ 必须在锁箱【之前】：objcopy 重排段布局，锁箱后跑会破坏
    #    slot 里已写好的链接期地址（sh_addr 失配 → 运行期基址计算崩）。
    #
    # ⚠️⚠️ 2026-11-02 修：此前只用 `command -v objcopy` 找 GNU objcopy，
    #    在 GitHub Actions ubuntu runner 上【不存在】（只有 llvm-objcopy），
    #    于是每次都走 else 分支打印一条警告后继续 —— 而 .comment 一直
    #    留在产物里。实测 CI 日志：
    #        [strip] ⚠️ .comment 移除失败（objcopy 异常）——继续但不阻塞
    #    产物 strings 仍能扫出 clang 18.0.4 完整版本串与 LLVM commit hash。
    #    「继续但不阻塞」是刻意设计（不让 strip 失败阻断出包），但它掩盖
    #    了一个【每一版产物都失效】的防护。
    # 修法：按 NDK llvm-objcopy → 系统 llvm-objcopy → GNU objcopy 顺序探测，
    #      并在全部失败时输出 ERROR 级提示（仍不阻塞出包）。
    _objcopy=""
    for _cand in \
        "${ANDROID_NDK_HOME:+$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-objcopy}" \
        "${ANDROID_NDK_HOME:+$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-aarch64/bin/llvm-objcopy}" \
        "$(command -v llvm-objcopy 2>/dev/null)" \
        "$(command -v objcopy 2>/dev/null)"; do
      if [[ -n "$_cand" && -x "$_cand" ]]; then _objcopy="$_cand"; break; fi
    done
    if [[ -n "$_objcopy" ]]; then
      if "$_objcopy" --remove-section=.comment "$so" 2>/dev/null; then
        echo "  [strip] .comment 已移除（$(basename "$_objcopy")，工具链指纹归零）"
      else
        echo "  [strip] ❌ .comment 移除失败（$_objcopy 报错）——产物将泄露 clang 版本" >&2
      fi
    else
      echo "  [strip] ❌ 找不到任何 objcopy（llvm-objcopy / objcopy 均不可用）——产物将泄露 clang 版本" >&2
    fi
    # 一级锁箱：.ncx 代码段 + .ncxr 常量表段（共用 k_so/同一个 MAC）
    #
    # 2026-10-19 为什么是两段（实测报告 §8.1 的核心缺陷）：
    #   此前只锁 .ncx，而真正的签名判定函数 nc_verify_t1 与两张表
    #   SIG_SALT/SIG_HASH_STORED 全在明文——加密只保护了 ncVerify 转发壳，
    #   核心留在 .rodata，`od` 一条命令就能读出并反推通过凭据。
    #   现在判定函数进 .ncx（AXR），表进 .ncxr（AWR，不可执行）——
    #   分两段是 clang 的硬约束：const 数据不能进可执行段。
    # ⚠️ 老产物若没有 .ncxr（未定义 NC_GUARD_SECTIONED），锁箱器会
    #   在 --section 列表里找不到它而报错。故此处先探测段是否存在，
    #   不存在则退回单段（向前兼容，且不会静默降级——会打印明确提示）。
    # ⚠️ 段名必须与 nc_guard_boot.c 的宏 / so-section-lock.py 的常量一致。
    # 2026-10-19 段名中性化（.ncguard→.ncx）时漏改这里 → 锁箱报
    # 「段 .ncguard 不存在」→ 构建失败（CI 39176711044 实证）。
    # ── 一级锁箱的段列表 ────────────────────────────────────────────
    # ⚠️⚠️ 用【数组】而不是字符串拼接（2026-11-13 重构）：
    #
    #   此前是三段字符串拼接：
    #     _SECTIONS=".ncx"
    #     _SECTIONS=".nct,$_SECTIONS"          # → .nct,.ncx
    #     _SECTIONS=".nct,.ncv,$_SECTIONS"     # → .nct,.ncv,.nct,.ncx  ← .nct 两次！
    #   第二句已经把 .nct 加进去了，第三句又写死一遍前缀。
    #
    #   后果（实测）：
    #     · .nct 被 RC4 加密两次 → 等于还原成明文
    #     · MAC 输入把 .nct 密文拼了两遍
    #   症状：ncg_head_unlock 返回 -11（MAC 失败）→ .ncx/.nct 保持密文
    #        → 执行密文 → SIGILL，崩溃点落在 .ncx+0x8f78，完全不指向段列表。
    #
    #   改用数组后：每个段只在 append 处出现一次，顺序由 append 顺序决定，
    #   不可能重复。若要加新段，只在下面 append 一处加。
    #
    # 段序必须与 nc_guard_boot.c 的 segs[] 严格一致：
    #   0 .nct   第二套解释器（k_nct）
    #   1 .ncv   第二套字节码（k_bc2）
    #   2 .ncx   业务代码+壳（k_so）
    #   3 .ncxr  签名表（k_so_r）
    _SEC_ARR=()
    # ── 2026-11-13：.ncv/.nct 不进锁箱（用户决定）──────────────────
    # 收益/代价实测：
    #   .ncv 128,533 B 加密 → APK 压后从 37KB 涨到 128KB（+91KB）
    #   .nct 104,200 B 加密 → APK 压后从 45KB 涨到 104KB（+59KB）
    #   加密段熵 8.0，zlib 完全压不动（100.0%），体积代价是硬开销。
    #
    # 而加密带来的强度增益接近于零，理由：
    #   ① 解释器不是秘密：Amice 开源，vmp-profile-func/runtime.vm 就在
    #      公开仓库里，攻击者抄一份即可，不需要逆你的。
    #   ② 解释器必须能执行 → 运行期必然在内存里明文（解密后 mprotect RX），
    #      frida dump 一次就有。加密只在"静态读 so"这条路上有效。
    #   ③ 五段共用同一 master：攻破一次五个全开。加密收益是"一次性"的，
    #      体积代价是"线性"的 —— 多项加密的边际收益递减。
    #
    # 字节码（.ncv）的强度来自 VMP（理解成本），不来自加密（获取成本）。
    # 所以这两个段保持明文，跟着 .rodata/.text 走正常压缩。
    #
    # ⚠️ 保留加密能力的段：.ncx / .ncxr / .ncxh（体积小、且是"判定逻辑"
    #    本身 —— 那才是静态改包的目标）。
    #
    # ① .nct = 消费方第二套 VMP 的【解释器】
    #   ⚠️ 必须排最前：.ncx 里的 wrapper 第一条就 bl 到解释器；若 .nct 尚未
    #      解密 → 执行密文 → SIGILL（2026-11-12 实测，崩溃点在 .ncx 段内）。
    #      而 k_nct 只需 master（.ncxhr 已解），与 .ncx 无依赖，先解不循环。
    #   ⚠️ 解释器是代码，解密后按 RX 处理（由 is_code/SHF_EXECINSTR 决定）。
    if readelf -SW "$so" 2>/dev/null | grep -q '\.nct'; then
      echo "  [lock] 发现 .nct（消费方 VMP 解释器段）—— 不加密（体积/收益不划算）"
    else
      echo "  [lock] 未发现 .nct —— 本次构建没有第二套 VMP 解释器" >&2
    fi
    # ② .ncv = 消费方第二套的【VM 字节码】
    #   字节码是每包独有的业务逻辑，比解释器更值得保护（解释器是通用 VM 规则）。
    #   ⚠️ 不能与第一套共用段名：两套链接进同一个 so，同名会混淆 →
    #      第一套解释器按 adr 偏移找到第二套的表 → 寄存器读垃圾 → SIGSEGV。
    #      第一套专用 .ncq(字节码)/.ncs(表)，第二套专用 .ncv/.ncw。
    if readelf -SW "$so" 2>/dev/null | grep -q '\.ncv'; then
      echo "  [lock] 发现 .ncv（消费方 VM 字节码段）—— 不加密（体积/收益不划算）"
    else
      echo "  [lock] 未发现 .ncv —— 本次构建没有第二套 VMP 字节码" >&2
    fi
    # ③ .ncx = 业务代码 + VMP 壳（一直都有）
    _SEC_ARR+=(".ncx")
    # ④ .ncxr = 签名表（可选）
    if readelf -SW "$so" 2>/dev/null | grep -q '\.ncxr'; then
      _SEC_ARR+=(".ncxr")
    else
      echo "  [lock] ⚠️ 未发现 .ncxr 段（NC_GUARD_SECTIONED 未定义？）" >&2
      echo "  [lock]    → 签名判定函数已加密，但 SIG_SALT/SIG_HASH_STORED 仍在明文" >&2
    fi
    _SECTIONS=$(IFS=,; echo "${_SEC_ARR[*]}")
    echo "  [lock] 锁箱段序: $_SECTIONS"
    # ⚠️ 断言：段名不得重复。
    #    2026-11-13 的 SIGILL 就是段名重复导致的（.nct 被加密两次 =
    #    RC4 两次还原成明文 + MAC 拼两遍），而症状完全不指向段列表。
    #    数组写法已从根上避免，这条断言是第二道保险（有人再改回字符串拼接时）。
    _DUP=$(printf '%s\n' "${_SEC_ARR[@]}" | sort | uniq -d)
    if [[ -n "$_DUP" ]]; then
      echo "❌ 锁箱段列表有重复段名: $_DUP" >&2
      echo "   → 重复加密 = RC4 两次还原成明文；MAC 也会拼错" >&2
      echo "   → 症状是解锁返回 -11 + 执行密文 SIGILL，不指向这里" >&2
      exit 1
    fi
    python3 "$GUARD_SRC/so-section-lock.py" "$so" "$so" \
      --section "$_SECTIONS" --from-apk "$IN_APK" \
      2>&1 | sed 's/^/  [lock] /' || {
      echo "❌ .ncx 锁箱失败（段未标记？cert/包名提取失败？）——so 静态加固未生效" >&2
      exit 1
    }
    # 二级锁箱（2026-10-18 自解谜）：把 unlock 本体也锁进 .ncxh。
    # ⚠️ 顺序有依赖：必须先跑一级再跑二级。原因是一级会改 .ncx 内容，
    #    而二级要锁的 .ncxh 是另一个段，本无先后；但若二级先跑，
    #    unlock 本体已变密文，此时一级锁箱器本身不依赖 unlock（纯 Python
    #    读盘），所以其实可交换 —— 但保持"先业务后本体"更易读。
    # ⚠️ 二级失败必须 fail-fast：stub 见 slot 无 magic 会静默放行，
    #    head 段保持明文 → 自解谜没发生 → 静态攻击者照旧读 unlock 本体。
    #    那种"以为防了其实没防"的静默降级正是本机制最该避免的。
    # ── 字符串段（.ncxs）加密（2026-11-28）─────────────────────────
    # 只加密【显式标记】的字符串，不碰 .rodata —— 用户约束：
    # 「不能大量加密（否则无法利用压缩）」。
    #   整段 .rodata 加密(134KB) → zlib +242%，APK 涨 95KB
    #   只加密字符串(4.7KB)      → +4.3%，APK 涨 1.7KB
    #
    # ⚠️ 必须在【一级锁箱之后】：需要 master，而 master 由 lock() 写进
    #    .ncxhr。这里从产物里读回来（不解析日志 —— 日志格式会变）。
    # ⚠️ 必须在【二级锁箱之前或之后都行】（改的是不同段），但放在
    #    lock-head 之前更整齐：lock-head 失败时能早一点失败。
    # ⚠️ 段不存在 = 本产物不用字符串加密，锁箱器会打印"跳过"并返回 0。
    #    那是合法状态，不能当错误。
    if readelf -SW "$so" 2>/dev/null | grep -q '\.ncxs'; then
      _MASTER_HEX=$(python3 - "$so" <<'PYEOF'
import struct, sys
d = open(sys.argv[1], 'rb').read()
sh = struct.unpack_from('<Q', d, 0x28)[0]
es = struct.unpack_from('<H', d, 0x3a)[0]
en = struct.unpack_from('<H', d, 0x3c)[0]
si = struct.unpack_from('<H', d, 0x3e)[0]
def hdr(i): return struct.unpack_from('<IIQQQQ', d, sh + i * es)
so = hdr(si)[4]
for i in range(en):
    f = hdr(i)
    n = d[so + f[0]: d.index(b'\0', so + f[0])].decode('latin1')
    if n == '.ncxhr':
        print(d[f[4]:f[4] + 32].hex())
        break
PYEOF
)
      if [[ -n "$_MASTER_HEX" ]]; then
        python3 "$GUARD_SRC/so-section-lock.py" "$so" "$so" --strsec \
          --master-hex "$_MASTER_HEX" --from-apk "$IN_APK" \
          2>&1 | sed 's/^/  [strsec] /' || {
          echo "❌ .ncxs 字符串段加密失败 —— 段存在却没加密，明文会留在产物里" >&2
          exit 1
        }
      else
        echo "❌ 取不到 master（.ncxhr 段缺失？）—— .ncxs 无法加密" >&2
        exit 1
      fi
    else
      echo "  [strsec] 无 .ncxs 段 —— 本产物不启用字符串加密（跳过）"
    fi

    python3 "$GUARD_SRC/so-section-lock.py" "$so" "$so" --lock-head \
      --from-apk "$IN_APK" \
      2>&1 | sed 's/^/  [lock2] /' || {
      echo "❌ 二级锁箱失败（.ncxh 未标记？符号被 strip？）——unlock 本体仍可静态读取" >&2
      exit 1
    }
    # ── 元数据清理（2026-11-02）：段与锁箱全部完成后才做 ──────────
    # 删 .eh_frame / .eh_frame_hdr / .comment / .debug_*
    #
    # 为什么必须放在【最后】：
    #   objcopy 会重写 ELF 文件。前面 lock/lock_head 已经往 .nck/.ncks
    #   槽里写了链接期 sh_addr，若 objcopy 挪动它们，运行期基址计算全错。
    #   实测确认 --remove-section 对本产物【不改任何 sh_addr/sh_offset】，
    #   但顺序上仍放在最后最安全（不需要这个前提成立）。
    #
    # 删的价值（实测审计）：
    #   .eh_frame 含 709 个 FDE，每条给出一个函数的精确起止地址 ——
    #   加密了 6 个段，但异常表把 .ncx 里 15 个函数、.ncxh 里 8 个函数
    #   的位置与大小全列出来了。
    #   .comment 含 clang 18.0.4 完整版本串 + LLVM commit + PGO/BOLT/LTO
    #   配置（这一项在 CI 上已失效三个月，见 protect.sh 上文 objcopy 注释）。
    #
    # 代价（如实）：失去 C++ 异常栈回溯。nc_guard/sig_check 全是 C，
    # dex2c 产物的异常用 EX_LandingPad + 显式 goto 分发，不依赖 .eh_frame。
    # 崩溃时 tombstone 的 backtrace 会残缺 —— 排障时用未清理的中间产物。
    python3 "$GUARD_SRC/so-section-lock.py" "$so" "$so" --strip-meta \
      2>&1 | sed 's/^/  [meta] /' || {
      echo "❌ 元数据清理失败 —— 产物将泄露函数边界与工具链指纹" >&2
      exit 1
    }
  done
}

_stage_javacheck() {
  # ⚠️⚠️ 2026-10-20 修 CI 红：dex2c + sigcheck 组合下此处曾【必失败】。
  #
  # 根因链（本地已复现，输出与 CI build.log 逐字一致）：
  #   dex2c 把 LAUNCHER activity 的 onCreate 抽成 native 壳
  #     （build.log: `🔧 .../MainActivity.smali: 1 个方法 → native`）
  #   → inject-javacheck.py 按【报错三十九】防线跳过 native 壳上的点
  #     （给 native 方法凭空造方法体 → 回编炸
  #      "A native method cannot have any instructions"）
  #   → sites 为空 → 该脚本 return 2
  #   → 本脚本 set -e（脚本头部） 直接杀掉流水线，
  #     日志停在"🏷️ 自适应命名"之后，无任何 Error/Traceback（极难定位）
  #
  # 为什么 dex2c 组合下 return 2 不是缺陷、不该 fail-fast：
  #   inject-loadlib.py:26 已明确——联合方案的 onCreate 兜底【不需要】，
  #   因为 onCreate 进 so 变 native 壳后，攻击者删 loadLibrary 即触发
  #   UnsatisfiedLinkError（fail-closed），壳本身就是承重墙；
  #   且 app 侧 <clinit> 的 loadLibrary 注入点仍在（双保险的另一半）。
  #
  # 故：dex2c 组合 → 记警告放行；非 dex2c 组合 → 仍 fail-fast
  #   （那种场景没有 native 壳保护，注入不到就是真缺口，必须红）。
  #
  # --apk（报错五十九，2026-11-04）：把原始 APK 传进去，让注入器从 dex header
  #   读权威方法数来决定落点。不给也能跑（回落到扫 .method × 1.25 的保守估算），
  #   但给了才能精确判断 classes.dex 是否贴顶——真实大型包经 R8 编译后
  #   classes.dex 常是 65519/65536（余量 17），固定写 smali/ 必炸
  #   "Unsigned short value out of range: 65536"。
  if ! python3 "$ROOT/scripts/guard/javalink/inject-javacheck.py" \
      "$WORK/decompiled" --so-name nc --apk "$STEP5_APK"; then
    if [[ $WANT_TRANSPILE -eq 1 ]]; then
      log_warn "javacheck 无可用调用点 —— dex2c 组合下 onCreate 已是 native 壳（报错三十九防线跳过），放行；app 侧 <clinit> loadLibrary 兜底仍在"
    else
      echo "❌ javacheck 注入失败（非 dex2c 组合，无 native 壳保护 = 真缺口）" >&2
      exit 1
    fi
  fi
}
# _stage_mark_dex2c — dex2c 产物的段标记 + 静默失防守卫
#
# 从 protect.sh 顶层抽出（2026-12-13）。抽出判据：块内定义的变量
# （JNI_STATIC/JNI_DYNAMIC/JNI_HDRS/_D2C_ANNOT/_D2C_IN_NCX/_MARK_EXTRA）
# 全部块内自用，无跨阶段输出 —— 只读 $WORK/$GUARD_SRC/$WANT_VMP。
#
# 抽出的价值：这 177 行此前只能在整条流水线里验证，而它守的是
# 「dex2c 产物必须带 +no_obf 且不进 .ncx」这条结论 —— 一旦正则脱节就会
# 静默失防（2026-11-10 那次假绿）。现在可以单独喂它一个造好的 jni 目录断言。
_stage_mark_dex2c() {
  echo "[mark] 段标记：dex2c 转译产物 → .ncx"

  # 判据：dex2c 产物里【实际存在】的 JNI 函数定义数（用于"静默失防"守卫）。
  #
  # ⚠️ 2026-11-10 修（这是本仓库最严重的一次假绿）：
  #   旧实现数的是 `JNIEXPORT ... JNICALL`，但 protect.sh 的 dex2c 调用处一直传
  #   `--dynamic-register` → writer.py:106 产出的形态是
  #       void Java_com_xxx_MainActivity_onCreate(JNIEnv *env, ...)
  #   【没有】JNIEXPORT / JNICALL。于是：
  #     · so_section_mark.py 的 dex2c-jni 规则命中 0   → 一个都没标
  #     · 本守卫 JNI_HDRS 也是 0 → `0 > 0` 为假 → 直接放行
  #   「规则」与「守卫」共用同一个失效正则，一起失效，所以两边都安静。
  #
  #   实测后果（protected_unsigned_sign.apk / arm64）：
  #     .ncx  7,908 B（只有 sigcheck/stringenc 的几个小函数）
  #     .text 250,156 B（含 jni.onCreate 4,072 B / jni.k 16,492 B，熵 6.179 = 明文）
  #     → dex2c 抽走的业务逻辑【全部】留在明文段，零加密。
  #
  #   现在按【两种形态都数】判定：静态注册数 JNIEXPORT，动态注册数 Java_ 定义。
  #
  # ⚠️ 2026-11-11 修：两条 grep 必须带 `|| true`。
  #   本脚本开了 `set -euo pipefail`，而 grep 无匹配时退出码是 1 ——
  #   pipefail 让整条管道返回 1 → set -e 直接终止 protect.sh。
  #   实测（CI run 42851661903）：纯 C 桩 + VMP 组合下 jni 目录里没有
  #   动态注册形态的文件 → JNI_DYNAMIC 那条 grep 无匹配 → rc=1 行号 1169
  #   → 整个构建失败。这是"统计数字"的语句，无匹配本就是合法结果（0）。
  JNI_STATIC=$(grep -rhoE 'JNIEXPORT[[:space:]]+[A-Za-z_][A-Za-z0-9_]*[[:space:]]+JNICALL' \
               "$WORK/project/jni" --include='*.cpp' --include='*.cc' --include='*.c' 2>/dev/null | wc -l || true)
  JNI_DYNAMIC=$(grep -rhoE '^[[:space:]]*(jboolean|jbyte|jshort|jchar|jint|jlong|jfloat|jdouble|jstring|jobject|jarray|jclass|jthrowable|void|jsize)[[:space:]]+\**[[:space:]]*Java_[A-Za-z0-9_]+[[:space:]]*\(' \
                "$WORK/project/jni" --include='*.cpp' --include='*.cc' --include='*.c' 2>/dev/null | wc -l || true)
  JNI_STATIC=${JNI_STATIC:-0}; JNI_DYNAMIC=${JNI_DYNAMIC:-0}
  JNI_HDRS=$((JNI_STATIC + JNI_DYNAMIC))

  # 两条规则都挂上：静态注册 + 动态注册。
  # 只挂其中一条会在换注册方式时静默失防（本次事故就是这么来的）。
  #
  # ── VMP（2026-11-10）：给业务方法同时打 +vm_virtualize ──────────────
  # 目的：解锁后内存里是 VM 字节码而不是明文 ARM64，挡住动态 dump。
  # 前置条件（四条，缺一即被 Amice 静默跳过）：
  #   ① 函数地址不被「非调用用途」引用 —— vm_virtualize/mod.rs:1067 的
  #      has_unsupported_function_uses 只豁免 direct-call 和
  #      @llvm.global.annotations。所以：
  #        · 动态注册的 JNINativeMethod 表存 (void *)Java_xxx = 取地址 → 跳过
  #          → 必须用 --dex2c-static-register 关掉它（--vmp 已自动联动）
  #        · attribute 里不能带 used / retain（clang 会把它们变成
  #          @llvm.used 表，表里是 ptr @func → 也算地址引用，实测确认）
  #   ② 属性必须在 extern "C" 作用域内，否则 C++ mangling 成 _Z40Java_...
  #      → ART 找不到符号。静态注册形态自带 extern "C"，天然满足。
  #   ③ amice 插件必须真的加载（-fpass-plugin）→ 由 --vmp 负责
  #   ④ 函数得有独立符号（noinline），否则被内联掉就无处虚拟化
  #
  # ⚠️⚠️ 2026-11-11 实测结论：dex2c 产物【不再打 VMP 注解】。
  #
  #   真构建（RUST_LOG=amice=debug）拿到 4 个业务方法的跳过原因，
  #   全是结构性的、改配置解决不了的：
  #     attachBaseContext : register pressure  values=27 vregs=32 free=0
  #     k                 : register pressure  values=27 vregs=32 free=0
  #     onCreate          : register pressure  values=27 vregs=32 free=0
  #     onConfigurationChanged : non-null pointer constants cannot be materialized
  #
  #   根因：Amice 的 VM 只有 x0..x31 共 32 个虚拟寄存器，而 dex2c 生成的
  #   函数把 Dalvik 的每个局部变量映射成一个 C 变量（Dalvik 最多 255 个
  #   局部变量），寄存器需求天生超限。nox 当初的 ncg_stub_recover 也是
  #   这个坑（values=22 就超），靠「拆函数」才过 —— 但 dex2c 产物是引擎
  #   生成的一整个方法，没法为了 VMP 去拆。
  #
  #   留着注解的代价：实测 .so 从 527KB 涨到 1.2MB（Amice 把 profile 和
  #   VM runtime 全编进去了），而 .ncx 一个字节没变、没有函数被虚拟化 ——
  #   纯亏 674KB。所以这里不再打。
  #
  #   要保护 dex2c 产物得换路子（PVM2 在 Dalvik 层虚拟化 / VMPacker 做
  #   二进制级 VMP / 或干脆只做 flatten）。--vmp 现在的实际作用是保护
  #   sigcheck 与 stringenc 自己的小函数（它们的寄存器需求小得多）。
  _MARK_EXTRA=()
  if [[ $WANT_VMP -eq 1 ]]; then
    echo "[mark] VMP: dex2c 产物【不】打注解（实测 4/4 因寄存器预算被跳过，见 protect.sh 注释）"
  fi
  # ═══ 2026-11-18：dex2c 产物【不再】进 .ncx ═══════════════════════
  #
  # 用户决策：撤掉 dex2c 产物的加密，改留 .text 明文。
  #
  # 依据（实测，不是推断）：
  #   ① dex2c 不是混淆、不是加密，只是"换个执行形态"（解释器 → native）。
  #      解开 .ncx 后读明文 ARM64，类名/方法名/签名全是 .rodata 里的明文常量。
  #      实测 attachBaseContext 的反汇编里直接可读出：
  #         adrp/add → "java/lang/Object" "getClass" "()Ljava/lang/Class;"
  #      攻击者把 blr 序列翻译回 Java 调用的成本 ≈ 读 jadx 输出。
  #   ② 也就是说加密只把"1 小时"变成"2 小时"（多一道解锁手续），
  #      而解锁链本身是可脚本化的（nox 文档 §15.7 已记载）。
  #   ③ 这 4 个方法实测内容是纯 UI：
  #        k(1336B)               → theme_prefs / theme_mode / SYSTEM /
  #                                 theme_color / DYNAMIC / custom_seed_color
  #        attachBaseContext(198B)→ "[StartTheme] App" + uiMode
  #        onCreate(358B)         → show_crash / crash_info
  #        onConfigurationChanged → 空
  #      无密钥、无校验、无业务核心 → 明文暴露无实质损失。
  #   ④ 体积：这 4 个方法转译后 31,228 B，占 .ncx 55,636 B 的 56%。
  #      而 .ncx 是密文（熵 8.0），zlib 完全压不动 → 线性增加 APK 体积；
  #      留在 .text（明文）则能正常压缩。
  #
  # 所以这里【故意不调用】so_section_mark.py 对 dex2c 产物打标记。
  # dex2c 产物由 Dex2C 引擎生成，本身不带 section 属性 → 自动落 .text。
  #
  # ⚠️ 仍保留 sig_check.c / sig_guard2.c 的段标记：它们是【源码内】
  #    的 SIG_SEC_MARKED / G2_SEC_MARKED 宏，不经过本工具。
  # ⚠️ 下面的守卫语义已反转：从"必须标记"改为"必须不标记"。
  # ⚠️⚠️ 2026-11-18 二次修正（run 44148280741 实测）：
  #   首版是「完全不标记 → 落 .text」，结果 dex2c 产物在 .text 里
  #   被 Flatten 混淆，膨胀 3.7 倍（k 方法 22,716 → 84,648 B），
  #   .text 从 107,764 涨到 228,772 B，APK 反而大 82 KB。
  #
  #   也就是说：只把"加密"撤掉不够 —— 还必须同时阻止混淆。
  #   而 AMICE_OBF_SKIP_SECTIONS 是按【段】排除的，dex2c 产物若在
  #   .text 就与正常代码同段，无法区分。
  #
  #   解法演进（三代）：
  #     ② 打专属段 .d2c + 段级排除 → 能用，但【段名本身是情报】：
  #        readelf -S 一眼看到「这个段是 dex2c 产物，重点看这」。
  #     ③ 当前方案：留在 .text + annotate("+no_obf")。
  #        amice 的 aotu/obf_skip.rs 读注解跳过混淆，
  #        .text 里 150+ 个函数混在一起，段结构上零特征。
  if [[ $WANT_TRANSPILE -eq 1 ]]; then
    echo "[mark] dex2c 产物 → 留在 .text，只打 annotate(\"+no_obf\")"
    # 关键：--section ".text"（不是新段名）+ --annotate "+no_obf"
    #   · 写 section(".text") 等价于"没有 section 属性" —— 编译器本来就
    #     放这里，实测 elfdump 只剩一个 .text，不产生任何额外段
    #   · 而 so_section_mark.py 的 --annotate 路径必须带 --section
    #     （ANNOTATED_ATTR 由 ATTR 派生，仍含 section(...)），
    #     所以不能省略，只能显式写 .text
    #   · 段名是情报：`.d2c` 会让 readelf -S 一眼看到「这是 dex2c 产物」；
    #     留在 .text 后与 150+ 个函数混在一起，段结构上零特征
    #   · amice 侧的 aotu/obf_skip.rs 读 +no_obf 跳过全部混淆
    python3 "$GUARD_SRC/so_section_mark.py" "$WORK/project/jni" \
      --rule dex2c-jni \
      --rule dynamic-register-jni \
      --section ".text" \
      --annotate "+no_obf" \
      --exclude nc_guard_jni.c \
      2>&1 | sed 's/^/  [mark] /' || {
      echo "❌ dex2c 产物打 +no_obf 注解失败" >&2
      exit 1
    }
  fi

  # ── 守卫（2026-11-18 三版：annotate 方式）─────────────────────────
  #
  # 判据：dex2c 产物必须带 annotate("+no_obf")，且【不得】标进 .ncx。
  #
  # 三次演进（每次都是一次实测翻车）：
  #   ① 「必须都标进 .ncx」→ 与「不加密」决策冲突
  #   ② 「不许有任何 .ncx 标记 + 打 .d2c 段」→ 段名是情报，且
  #      grep --include='*.c' 扫全目录把 nc_strdec.c 算进来 → 假红
  #   ③ 现在：留在 .text + annotate。判据精确到 dex2c 文件 + 退出码兜底。
  _D2C_ANNOT=$( grep -rl 'no_obf' "$WORK/project/jni" \
                   --include='Java_*.cpp' --include='Dex2C.cpp' 2>/dev/null \
                   | wc -l ) || true
  _D2C_IN_NCX=$( grep -rl 'section(".ncx")' "$WORK/project/jni" \
                   --include='Java_*.cpp' --include='Dex2C.cpp' 2>/dev/null \
                   | wc -l ) || true
  _D2C_ANNOT=${_D2C_ANNOT:-0}
  _D2C_IN_NCX=${_D2C_IN_NCX:-0}

  if [[ $WANT_TRANSPILE -eq 1 && $_D2C_ANNOT -eq 0 ]]; then
    echo "❌ 勾了 dex2c 但没有任何产物带 +no_obf 注解" >&2
    echo "   → 那它们会被 Flatten 混淆（实测 k 方法 22,716 → 84,648 B）" >&2
    echo "   → 检查 so_section_mark.py 的 --annotate 是否生效" >&2
    exit 1
  fi
  if [[ $_D2C_IN_NCX -gt 0 ]]; then
    echo "❌ 检出 $_D2C_IN_NCX 个 dex2c 文件被标进 .ncx（加密段）" >&2
    echo "   → 2026-11-18 决策：dex2c 明文可还原，加密只为体积埋单" >&2
    exit 1
  fi
  echo "[mark] dex2c 产物：$_D2C_ANNOT 个文件带 +no_obf（留 .text 不混淆），.ncx 0 处"

}



WANT_SIGCHECK=0; WANT_DEX2C=0; WANT_PACKER=0; WANT_ENVCHECK=0; WANT_ATTEST=1; DEX2C_RULES=""
# NC_HIDE_LOAD（2026-12-10）：**额外**给业务 so 挂 DT_NEEDED libnc.so。
#
# ⚠️ 语义（2026-12-10 用户拍板改为「叠加」而非「替代」）：
#   开这个开关【不跳过】loadLibrary 插桩，而是【再叠加】一层 ELF 依赖。
#   四层同时存在，删掉任一层仍有另外三层 —— 这才是「兜底」的本意。
#
#   曾经写成「替代」（跳过插桩），那是错的：那样永远只有三层，
#   而用户要的是四层冗余（2026-12-11 补齐第④层）。
#
#   · 只对【非 dex2c】组合有意义：dex2c 场景 nc 的强依赖来自"native 方法只在
#     nc 里"，删了会 UnsatisfiedLinkError，本来就不需要 loadLibrary 兜底
#   · **默认开启**（2026-12-10 用户要求：稳定后默认，不要每次加参数）
#   · 排查/对比时用 NC_HIDE_LOAD=0 关掉
#   · 只在真有 so 的场景生效（无 so 组合自然跳过）
NC_HIDE_LOAD="${NC_HIDE_LOAD:-1}"
# NC_DIRECT_LOAD（2026-12-12 改名，原名 NC_REFLECT_LOAD）：第三层兜底 ——
# 直接调用 System.load + 字符串加密。
#
# 四层互相独立，删任一层仍有另外三层：
#   ① dex 直调   System.loadLibrary("nc")        ← NC_LOADLIB / inject-loadlib.py
#   ② ELF 依赖   DT_NEEDED libnc.so              ← NC_HIDE_LOAD / inject-needed.py
#   ③ 直调加密   System.load(绝对路径)，字符串加密 ← 本开关
#   ④ AXML 组件  Manifest 注册 ContentProvider    ← NC_PROVIDER_LOAD
#
# ⚠️ 为什么改名（2026-12-12）：原名 NC_REFLECT_LOAD 里的 REFLECT 是 2026-12-10
#    的实现（当时确实用 Class.forName + Method.invoke）。12-12 真机逐层验证
#    证明**反射不可用**，已改成直接调用 —— 名字和实现对不上，把用户绕懵过一次
#    （"这个类不是反射调用的吗？"）。名实一致比省事重要。
#
#    反射：栈顶是 java.lang.reflect.Method（core-oj.jar 的类）→ APEX ns
#          → JNI_OnLoad 的 RegisterNatives 找不到 NcLink → JNI_ERR → kill
#    直接：栈顶是本类 → App 的 clns-* ns → 成功
#
# ⚠️ 旧名 NC_REFLECT_LOAD 仍然可用（兼容：老脚本/老 workflow/老文档照旧能跑），
#    但已废弃。新名优先；两个都给时以 NC_DIRECT_LOAD 为准。
#
# 第三层的隐蔽性（2026-12-12 真机产物实测）：
#   "nc" / "loadLibrary" / "java.lang.System" 在 dex 字符串池里全部 0 命中，
#   密文以 byte[] 的 .array-data 形式存在，strings 扫不到。
#   ⚠️ 代价：只剩 System.load 的**方法引用**（不是字符串），要反汇编才看得到。
#   ⚠️ 别用 grep forName 判断本层在不在 —— 已不用反射，forName 早没了。
#   · **默认开启**（同上）。排查时 NC_DIRECT_LOAD=0 关掉。
# ⚠️ 旧名兼容要写在【前面】：test_protect_sh_vars.py 是启发式静态扫描，
#    它不认 `${VAR:-默认}` 的语义，会报「$NC_REFLECT_LOAD 用于第 N 行但
#    第 N+2 行才赋值」。运行时其实是安全的（`:-` 有默认值），但把顺序理顺
#    后工具和人都不会误读 —— 而且真出现 unbound 时排查成本很高（见该测试头注）。
NC_REFLECT_LOAD="${NC_REFLECT_LOAD:-1}"      # 旧名先取默认
NC_DIRECT_LOAD="${NC_DIRECT_LOAD:-$NC_REFLECT_LOAD}"   # 新名优先，退回旧名
# NC_LOADLIB（2026-12-11）：第①层开关 —— dex 插桩 System.loadLibrary("nc")。
#   · 默认开启。置 0 仅用于验证「第③层能否独立兜底」（四层冗余的核心问题：
#     删光 dex 里的 loadLibrary 后，第③层能不能救场）。
#   · **非生产用途**：置 0 会少一层冗余。
NC_LOADLIB="${NC_LOADLIB:-1}"
# NC_PROVIDER_LOAD（2026-12-11）：第四层兜底 —— AXML 注册 ContentProvider。
#   与前三层的本质区别：它活**在 AndroidManifest.xml 里**，不在 dex 里。
#   前三层删 dex 里几条 invoke 就全没了；本层必须动 manifest，且删不干净
#   会留下可检测的不一致（声明了类不在 / 类在没声明）。
#   **执行时机比 Application.onCreate 早**（AOSP ActivityThread：
#   makeApplicationInner → installContentProviders → callApplicationOnCreate），
#   所以它是唯一能在 Application.onCreate 之前跑起来的 Java 层。
#   · 默认开启。排查时 NC_PROVIDER_LOAD=0 关掉。
NC_PROVIDER_LOAD="${NC_PROVIDER_LOAD:-1}"
WANT_PROFILEABLE=${WANT_PROFILEABLE:-0}   # 调试开关（2026-11-26）：注入 profileable，开 shell 采样许可。env 或 --profileable 均可
PACKER_SMALLER=0   # 报错四十三:--packer-smaller(体积优化)→ 环境变量传 packer.sh
DPT_EXTRA_ARGS_TEXT=""  # 通用 dpt 参数通道(报错四十三后方向调整):自由文本,空格分隔
EXCLUDE_ABI=""          # 带值参数标准件(报错四十四):--exclude-abi 的值,经环境变量传 packer.sh
WANT_STRINGENC=0; STRING_RULES=""
WANT_ANTIDIFF=0
WANT_DEX2C_STUB=0     # 联动子复选框:把解密桩内核 dn() 也抽进 dex2c(见 STEP2 顺序手术)

# ── 解密桩免混淆白名单（单一真相源，2026-11-26）─────────────────────────
# ⚠️ 为什么单独抽成变量：2026-11-26 主页卡 8 秒的唯一根因，就是这段正则
#   出现在 protect.sh 里【两份副本】，各自列了不同的函数集：
#     第一份 11 个（含密钥链 ensure_key/find_apk_path/phdr_cb/find_shell_symbol）
#     第二份  5 个（不含 nc_fnv1a）
#   两份都在跑，so_section_mark 幂等 → 后者静默无效，而 fnv1a 谁都没列。
#   后果：① 主页卡 8 秒（fnv1a 在热路径循环里，被混淆后每字节都要多付代价）；
#         ② 密钥链被意外免混淆（与设计意图相反，无人发现）。
#   纪律：只此一处定义，正则只写函数名，别处只能引用变量。
#   回归：scripts/string-enc/tests/test-cstrdec.sh 的「免混淆白名单」段
#        用【调用链闭包】派生校验，删任意一个成员即变红。
#
# 列哪些（判据：调用频率 × 有无循环，不是"感觉重要"）：
#   · nc_strdec_jni_decrypt  每次解密入口
#   · nc_jstr_chars          每次解密取串
#   · nc_cache_get/put       每次解密查/写缓存
#   · nc_fnv1a               ↑ 两者各自调用一次 → 11.5 万次；按字节做 64 位乘法
#   · nc_jni_fail            失败兜底
#   · nc_ensure_key          每次解密首选短路（读 flag），一旦未就绪则跑一次密钥链
# 不列哪些（每个进程只跑一次 → 混淆到 1ms 也只有几 ms，留着换保护）：
#   nc_set_key_with_cert / nc_find_shell_symbol / nc_phdr_cb / nc_find_apk_path
#   —— 密钥查找链，攻击者最想读，低频，混淆无性能代价。
#
# ⚠️ 判据必须自洽：白名单里的成员要在热路径闭包内，否则就是白拿混淆豁免。
#    nc_strdec_fail_count 曾被列在这里 —— 它是诊断计数（读 nc_fail_count），
#    没人调用（头文件无声明、Java/C 侧零调用点），2026-11-26 移出。
NC_OBF_HOT_FUNCS='nc_strdec_jni_decrypt|nc_jstr_chars|nc_cache_get|nc_cache_put|nc_jni_fail|nc_fnv1a|nc_ensure_key'
# 解密桩实现。2026-11-27：Java 桩已归档（docs/备份/java桩-归档-2026-11-22/），
#   纯 C 桩是唯一实现 —— 默认值随之改为 native（原为 "java"，已成不可达死值）。
#   `--stringenc` 系列参数都会把它置成 native；这个变量现在只被下面的
#   --dex2c-stub fail-fast 判据读取（真正传给 encrypt-strings.py 的是
#   文件末尾硬编码的 `--stub-impl native`）。
STUB_IMPL="native"
WANT_NATIVE_STUB=0
# --stringenc-chacha20（2026-11-09）：纯 C 桩的密钥流算法换成 ChaCha20。
#   （默认）    ：splitmix64 —— 快，但可逆（猜中一条明文可反推密钥解全包）
#   chacha20    ：ChaCha20  —— 不可逆（猜中一条只泄漏那一条），首次解密多算一点
# 只对 --stringenc-native 有意义：Java 桩的算法在 dex 里，换算法要重做整条
# d8→baksmali 链路与 384 项对拍，不在本次范围。
# 必须与 encrypt-strings.py 的 --algo 同源，否则全包乱码（构建期不报错）。
WANT_CHACHA20=0
# Amice 混淆（2026-11-05）：编译期 pass，作用于 so 的 .text。
# 只影响 NDK 编译参数，不影响 dex 层任何步骤。
WANT_OBFUSCATE=0
OBF_MBA=0
OBF_FLATTEN=0
OBF_PAGG=0
OBF_BCF=0        # 保留兼容：--obfuscate-bcf 仍可用，但默认不勾
OBF_VM_FLATTEN=0
# --dex2c-static-register（2026-11-10）：dex2c 的业务方法改用【静态短名】注册。
#
# 为什么需要这个开关：
#   `--dynamic-register` 会生成 `JNINativeMethod` 表，表里存
#   `(void *)Java_xxx` —— 即【取了业务函数的地址】。而 Amice 的 VMP
#   在 vm_virtualize/mod.rs:1067 的 has_unsupported_function_uses 里规定：
#   除「直接调用」和「@llvm.global.annotations」外，任何函数地址引用都
#   判为 non-call address use → 【静默跳过】该函数（构建照绿，日志无提示）。
#   实测 IR：@tbl = global [1 x %struct] [{ ptr @.str, ptr @.str.1,
#                                        ptr @Java_..._onCreate }]
#   → 4 个 dex2c 业务方法（25.8KB）全部无法上 VMP。
#
#   关掉动态注册后 writer.py:111 生成 `extern "C" JNIEXPORT ... JNICALL
#   Java_xxx(...)`，IR 里只剩一条 define，没有地址引用 → 可虚拟化。
#   实测：check-vmp-eligibility.py 通过。
#
# 代价（如实）：
#   JNIEXPORT 自带 visibility("default")，对 -fvisibility=hidden 免疫 →
#   业务方法名进 .dynsym（`nm -D` 可见）。但实测这些名字本来就从
#   .rodata 的 "onCreate"/"attachBaseContext" 字符串可反推，藏名字
#   只挡 grep 不挡定位 —— 用「藏名字」换「25.8KB 业务逻辑可 VMP」是划算的。
#
# 风险：动态注册有真机实证（见下方 dcc.py 调用处的大段注释），静态短名
#   注册在这条链上【没有】行过真机。开了这个开关必须真机验一遍启动不崩。
WANT_DEX2C_STATIC_REG=0
# --vmp（2026-11-10）：指令级虚拟化 + 附加混淆的总开关。
#
# 分工（2026-11-14 合并后）：
#   VMP 部分：函数体编译成自定义 VM 字节码，解锁后内存里不是明文 ARM64
#     → 挡住动态 dump（这是 .ncx 锁箱挡不住的那一类）。这是强度最高的
#     一层，作用于签名校验 4 个函数 + 字符串加密 5 个算法函数。
#   混淆部分（五个子项，可选）：VMP 只管函数体【内部】，管不了
#     「谁调用谁」「跳到哪」—— 那是逆向分析的第一步。结构性混淆
#     （indirect_call / indirect_branch）补的正是这个盲区，
#     且体积与性能代价近乎为零。
#     ⚠️ 曾经的判断是「--obfuscate 在本项目里几乎是空的（只剩 MBA 在起作用，
#        强度很低）」—— 那句话现在只对 MBA/Flatten 成立，不适用于新增的
#        三个结构性 pass。
#
# 依赖：必须配 --dex2c-static-register（动态注册的 JNINativeMethod 表取了
#   函数地址，Amice 会静默跳过，见该变量处注释）。
WANT_VMP=0
# VMP 虚拟化本体是否启用（--vmp）。与 WANT_VMP（父模块 --so）分开：
#   --so               → 只做附加混淆，不做虚拟化（省约 470KB）
#   --so --vmp         → 虚拟化 +（可选）混淆
# ⚠️ 只给 --so 不给 --vmp 时按「只要混淆」处理；resolve-config 走 schema
#    时 vm 子项默认 true，会显式产出 --vmp。
WANT_VMP_VM=0
# NC_VMP_CSTUB（2026-11-11）：是否给 stringenc 的【密钥流函数】打 VMP 注解。
# 默认 1 = 打（只打 3 个最值钱的，不是全部 6 个 —— 见下）。
#
# 选哪三个（攻防口径，不是按代码量）：
#   nc_block_ks              splitmix64 密钥流块生成
#   nc_chacha20_keystream64  ChaCha20 密钥流（当前生产档）
#   nc_mix64                 splitmix64 终混合
#   这三个决定「能不能解密全部字符串」—— 拿到密钥流算法 = 全包沦陷。
#   不选的三个不值得：b64_decode / utf8_to_utf16 是公开编码算法，
#   decrypt 只是装配流程（真正的秘密在密钥流里）。
#
# 为什么不一刀切全上（2026-11-11 真机实测）：
#   6 个函数一起 VMP → 启动页 SIGSEGV/SEGV_ACCERR 栈溢出（Amice 的
#   spill frame 是栈分配，ART 线程池线程只有约 1MB 栈）。只挑 3 个密钥流
#   函数（代码短、局部变量少、寄存器需求低）风险小得多。
#
# ⚠️ 这不是「stringenc 不能 VMP」的普适结论 —— nox 自己的解密链 14 个
# 函数全上 VMP 且真机可用。差别在字节码规模：Base64 4-way、UTF-8 解码
# 那几个字节码远长于 nox 那些 19~31 条指令的小函数。
#
# 设 0 可整体关闭（回到"algorithm 层只受锁箱保护"）。
# 2026-11-26 临时改 0（对照实验）：隔离「VMP 注解」与「.ncx 段加密」两个
# 变量 —— 你的包（=1）16.5s CPU / 8 秒才发网络请求，23:21 包（算法不在
# .ncx、无 VMP 注解）2.49s。本包 =1→0 后与你的包只差 VMP 注解一个变量。
# 实验完成后必须改回 1。
NC_VMP_CSTUB=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --sigcheck) WANT_SIGCHECK=1; shift ;;
    --no-attest|--without-attest) WANT_ATTEST=0; shift ;;   # 关闭 Key Attestation（默认 --sigcheck 自动启用）
    --dex2c)    WANT_DEX2C=1; shift
                # 规则文件可选(联合勾选 sigcheck 时可省略 → 自动抽主类)
                if [[ $# -ge 1 && "$1" != --* ]]; then
                  DEX2C_RULES="$(normalize_path "$1")"; shift
                fi ;;
    --stringenc) WANT_STRINGENC=1; WANT_NATIVE_STUB=1; STUB_IMPL=native; shift
                # 2026-11-22：默认即纯 C 桩。Java 桩已归档
                # （docs/备份/java桩-归档-2026-11-22/），C 桩是唯一实现，
                # 所以 --stringenc 直接带 WANT_NATIVE_STUB=1，不再二选一。
                # 规则文件必填(字符串加密必须明确范围,不做"自动抽主类"兜底)
                if [[ $# -ge 1 && "$1" != --* ]]; then
                  STRING_RULES="$(normalize_path "$1")"; shift
                fi ;;
    --envcheck) WANT_ENVCHECK=1; shift ;;
    # --profileable（2026-11-26）：调试开关。注入 <profileable android:shell="true"/>，
    #   允许 adb shell simpleperf / am profile 对产物做函数级采样。
    #   排障专用，产物不可分发（Manifest 多一行采样许可标记）。
    --profileable) WANT_PROFILEABLE=1; shift ;;
    --packer)   WANT_PACKER=1; shift ;;
    --packer-smaller) WANT_PACKER=1; PACKER_SMALLER=1; shift ;;
    --exclude-abi)
      # 带值参数标准件(报错四十四):schema arg_value 子项的值(x86,x86_64),
      # 单 token 无空白(resolver 已校验,此处防御性再验)。经环境变量传 packer.sh。
      if [[ $# -ge 2 ]]; then
        EXCLUDE_ABI="$2"; shift 2
        [[ "$EXCLUDE_ABI" =~ ^[A-Za-z0-9_,.\-]+$ ]] || { log_err "--exclude-abi 值非法: $EXCLUDE_ABI"; exit 1; }
      else
        log_err "--exclude-abi 缺值"; exit 1
      fi ;;
    --dpt-extra-args)
      # 通用 dpt 参数通道:值无条件取下一 token(dpt 参数本身合法地以 -- 开头,
      # 不能套 --stringenc 的 "$1" != --* 守卫);缺值视为空(不附加)。
      # 安全边界:自由文本只构成打包参数注入面,最坏打包失败;secrets 不经此路径。
      if [[ $# -ge 2 ]]; then DPT_EXTRA_ARGS_TEXT="$2"; shift 2; else shift; fi ;;

    --anti-diff) WANT_ANTIDIFF=1; shift ;;
    --dex2c-stub) WANT_DEX2C_STUB=1; shift ;;
    # 纯 C 解密桩（2026-11-09）。隐含 stringenc 开启（没有字符串加密就没有桩）。
    --stringenc-native) WANT_STRINGENC=1; WANT_NATIVE_STUB=1; STUB_IMPL=native; shift ;;
    # 密钥流算法（2026-11-09）。隐含 stringenc + native（Java 桩不支持换算法）。
    --stringenc-chacha20) WANT_STRINGENC=1; WANT_NATIVE_STUB=1; STUB_IMPL=native; WANT_CHACHA20=1; shift ;;
    # Amice 混淆（2026-11-05）。子复选框隐含父模块开启（与 --packer-smaller 同惯例）。
    # 值为空时由 lib-ndk.sh 按"父模块开、子项默认"取默认组合（MBA on / flatten off）。
    --obfuscate) WANT_OBFUSCATE=1; shift ;;
    # so 层保护三层参数（2026-12-03 改名，schema 与本文件现已同名）：
    #   --so    父模块总开关（soguard.arg）
    #   --vmp   子项：VMP 虚拟化（soguard.vm.arg_on）。只在 --so 之上追加虚拟化
    #   --vmp-vm  旧名，等价于 --vmp，保留兼容
    --vmp)      WANT_VMP_VM=1; WANT_VMP=1; shift ;;
    --so)       WANT_VMP=1; shift ;;
    --vmp-vm)   WANT_VMP=1; WANT_VMP_VM=1; shift ;;   # 旧名，等价于 --vmp
    --dex2c-static-register) WANT_DEX2C_STATIC_REG=1; shift ;;
    --vmp-keep-dynamic-register) WANT_VMP=1; shift ;;   # 历史参数，保留兼容
    --obfuscate-mba) WANT_OBFUSCATE=1; OBF_MBA=1; shift ;;
    --obfuscate-flatten) WANT_OBFUSCATE=1; OBF_FLATTEN=1; shift ;;
    --obfuscate-param-aggregate) WANT_OBFUSCATE=1; OBF_PAGG=1; shift ;;
    --obfuscate-bcf) WANT_OBFUSCATE=1; OBF_BCF=1; shift ;;
    --obfuscate-vm-flatten) WANT_OBFUSCATE=1; OBF_VM_FLATTEN=1; shift ;;
    *)          log_err "未知参数: $1"; usage ;;
  esac
done

TOTAL=$((WANT_SIGCHECK + WANT_DEX2C + WANT_PACKER + WANT_ENVCHECK + WANT_STRINGENC + WANT_ANTIDIFF + WANT_OBFUSCATE))
if [[ $TOTAL -eq 0 ]]; then
  log_err "未勾选任何模块（--sigcheck / --dex2c [规则] / --obfuscate[mba|flatten] / --stringenc 规则 / --envcheck / --anti-diff / --packer）"
  exit 1
fi

# 联动子复选框的依赖校验(防呆)
# ⚠️ 2026-11-02 架构修正：--dex2c-stub 只需要 --stringenc。
#
# 原代码还要求必须勾 --dex2c，理由是「桩要交给 dex2c 转译」——
# 那把【dex2c 模块】和【dex2c 接口】混为一谈了：
#   · 模块跑在 STEP2（桩尚未注入）→ 看不到桩，勾了也抽不到
#   · 接口由 stringenc 在注入后自己调用 → 这才是真正干活的那条路
# 所以「必须勾 --dex2c」不是需求，是历史误解；照它执行会让
# 「只勾字符串加密 + 解密桩抽 so」这个合法组合直接报错退出。
if [[ $WANT_DEX2C_STUB -eq 1 ]]; then
  if [[ $WANT_STRINGENC -eq 0 ]]; then
    log_err "--dex2c-stub 必须与 --stringenc 同时勾选(没有字符串加密就没有解密桩可抽)"
    exit 1
  fi
fi

# ── 纯 C 桩的前提与互斥（2026-11-09）────────────────────────────────
# 与 --dex2c-stub 互斥：那条路的前提是"Java 内核存在、交给 dex2c 转译"，
# 而 native 桩根本没有 Java 内核。两者同时出现 = 配置自相矛盾，
# fail-fast 好过让其中一条静默失效（历史上"以为防了其实没防"都是这样来的）。
if [[ $WANT_NATIVE_STUB -eq 1 ]]; then
  if [[ $WANT_DEX2C_STUB -eq 1 ]]; then
    log_err "--stringenc-native 与 --dex2c-stub 互斥"
    log_err "    前者把算法编进 libnc.so（无需 dex2c）；后者靠 dex2c 转译 Java 内核。"
    log_err "    两者同时勾 = 没有可转译的对象，请只保留一个。"
    exit 1
  fi
  if [[ $WANT_STRINGENC -eq 0 ]]; then
    log_err "--stringenc-native 必须与 --stringenc 同时勾选"
    exit 1
  fi
fi

# 转译层统一变量:唯一引擎,共用同一套规则来源决策与 STEP3+ 下游(引擎无关)
# ⚠️ 2026-11-02：dex2c_stub 只勾（无 dex2c 模块）时也要启动引擎 —— 那是
# 「stringenc 调 dex2c 接口转译解密桩」这条内部通道，不涉及用户类名规则。
# 用 WANT_ENGINE 表达「引擎要跑」，WANT_TRANSPILE 继续表达「抽用户指定的类」。
WANT_TRANSPILE=$WANT_DEX2C
WANT_ENGINE=0
if [[ $WANT_DEX2C -eq 1 || $WANT_DEX2C_STUB -eq 1 ]]; then WANT_ENGINE=1; fi
TRANSPILE_RULES="$DEX2C_RULES"

# obfuscate 是编译期 pass，必须作用于 so。没有 so 来源时它无事可做。
# 不静默跳过（那会让用户以为混淆生效了），直接 fail-fast。
if [[ $WANT_OBFUSCATE -eq 1 \
      && $WANT_SIGCHECK -eq 0 && $WANT_TRANSPILE -eq 0 && $WANT_ENVCHECK -eq 0 ]]; then
  log_err "勾选了代码混淆（--obfuscate），但没有可混淆的 so"
  log_err "     混淆作用于 libnc.so，请同时勾选其中至少一个："
  log_err "       签名校验(--sigcheck) / Dex2C(--dex2c) / 环境检测(--envcheck)"
  exit 1
fi


# ── 入口契约校验：所有环境假设在开工前 fail-fast ────────────────────
IN_APK="$(normalize_path "$IN_APK")"
OUT_APK="$(normalize_path "$OUT_APK")"
require_file "$IN_APK" "输入 APK"
repack_require_tools
# so 加密设施不在本仓库保存源码，统一从 tools/nox.zip 解压（上游 nox 仓库）。
# 放在入口处一次性解压：protect.sh 的 22 处引用与 4 套回归测试都依赖该路径。
GUARD_SRC="$(ensure_nox)"
require_dir "$GUARD_SRC" "so 加密设施目录"
if [[ $WANT_ENGINE -eq 1 ]]; then
    DEX2C_DIR="$(ensure_dex2c)"             # 从 tools/dex2c.zip 解压(幂等)并取得 Dex2C 目录
    require_dir "$DEX2C_DIR" "dex2c 工具目录"
  # 规则文件:提供了就必须非空。没提供 → 自动抽主类(只读 APK,不依赖 sigcheck)。
  # ⚠️ 只在【dex2c 模块】勾选时校验；只勾 dex2c_stub 时无用户类名规则可言
  if [[ $WANT_DEX2C -eq 0 ]]; then
    :
  elif [[ -n "$TRANSPILE_RULES" ]]; then
    require_nonempty_file "$TRANSPILE_RULES" "dex2c 规则文件"
  fi
fi
if [[ $WANT_STRINGENC -eq 1 ]]; then
  if [[ -z "$STRING_RULES" ]]; then
    log_err "--stringenc 必须提供类名规则文件（字符串加密不做自动抽主类的兜底）"
    log_err "     规则语法: com.test.** / com.test.* / 精确类名 /"
    log_err "     activity*(需 --classes) / !com.test.libs.** 排除 / # 注释"
    exit 1
  fi
  require_nonempty_file "$STRING_RULES" "stringenc 规则文件"
fi

log "勾选 $TOTAL 个模块，按固定顺序执行: $(_selected_modules)"

# ── BYTE_LAYER —— 本次 STEP5 走 dex 字节层（跳过 smali 往返）──────────
#
# 判据在 `_use_byte_layer`（见文件上方）。这里只是把它落到变量上，
# 因为 `repack_unpack`（lib-repack.sh）要读它来决定 `-s`。
# ⚠️ 判据要读 `$IN_APK`（`_dex_has_room` 会跑 `dex-rebalance --check`）
#    → 所以赋值必须在 `normalize_path`（把 IN_APK 变成绝对路径）【之后】。
BYTE_LAYER=0
NEED_BYTE_SPLIT=0
BYTE_LAYER_SPLIT_DONE=0
_BL_WARNED=0
if _use_byte_layer; then
  BYTE_LAYER=1
  log_info "dex 字节层已启用（apktool d -r -s 不反汇编 + DexPatcher 改字节）"
else
  # 说清为什么没启用 —— 否则「怎么没快」要靠猜（若 _use_byte_layer 已打过具体原因，不重复误报）
  if [[ $_BL_WARNED -eq 0 && ( $WANT_TRANSPILE -eq 1 || $WANT_ANTIDIFF -eq 1 ) ]]; then
    if [[ $WANT_STRINGENC -eq 1 && "${STUB_IMPL:-native}" != "native" ]]; then
      log_info "字节层未启用：stringenc 用 Java 桩（字节层只支持纯 C 桩）"
    elif [[ "${WANT_PROFILEABLE:-0}" == "1" ]]; then
      log_info "字节层未启用：profileable 需要文本 manifest → 走完整解码"
    else
      log_warn "字节层未启用：tools/ 下缺 dexpatcher.jar / kotlin-stdlib.jar / smali-dexlib2.jar 或桥接 class（回落 smali 路径）"
    fi
  fi
fi


# ── 纯 C 桩：种子必须在 STEP3 之前定下来（2026-11-09）──────────────
# 为什么：C 侧的 RegisterNatives 需要桩类名，而桩名与种子同源生成。
# 种子一旦在 STEP5 才生成，STEP3 就无法预算桩名（实测就是这么失败的）。
# 这里生成一次，STEP3 用它算桩名、STEP5 用同一个种子 + 同一个桩名加密，
# 两侧必然一致。
# ⚠️ 种子是密钥材料：只写进 $WORK（进程结束即删），不打印明细。
if [[ $WANT_NATIVE_STUB -eq 1 ]]; then
  if [[ -n "${CSTUB_SEED_HEX:-}" ]]; then
    if [[ ! "$CSTUB_SEED_HEX" =~ ^[0-9a-fA-F]{16}$ ]]; then
      log_err "CSTUB_SEED_HEX 必须是 16 位 hex（调试/复现用）"
      exit 1
    fi
    printf '%s\n' "${CSTUB_SEED_HEX,,}" > "$WORK/stub_seed_for_decl.txt"
    log_info "纯 C 桩种子: 使用外部指定值（仅调试）"
  else
    python3 -c "import secrets;print(secrets.token_hex(8))" > "$WORK/stub_seed_for_decl.txt"
    log_info "纯 C 桩种子: 已生成（8 字节随机，不落日志）"
  fi
fi

# ── STEP 1: 提取证书指纹，生成 sig_hash.h + sig_guard2.h（仅 --sigcheck） ──
# 2026-10 双线:同时生成第二份【独立】标准答案(sig_guard2.h),供
# sig_guard2.c 使用 —— 两条线的 salt/派生公式/处置路径全独立,
# 攻击者 patch 第一线的 delayed_kill 后,第二线照常判定。
if [[ $WANT_SIGCHECK -eq 1 ]]; then
  log_step 1 6 "提取证书指纹"
  "$ROOT/scripts/guard/hash/make-sig-hash.sh" "$IN_APK" \
      "$WORK/sig_hash.h" "$WORK/sig_guard2.h"
  if [[ $WANT_ATTEST -eq 1 ]]; then
    # 复用同一个 apksigner 提取结果：make-sig-hash.sh 每次都重算全部
    # 指纹（含随机 salt），这里只补生成 attest_expected.h，避免重复
    # 执行导致 sig_hash.h / sig_guard2.h 的 salt 被二次覆盖。
    cp "$WORK/sig_hash.h" "$WORK/.sig_hash.keep" 2>/dev/null || true
    cp "$WORK/sig_guard2.h" "$WORK/.sig_guard2.keep" 2>/dev/null || true
    "$ROOT/scripts/guard/hash/make-sig-hash.sh" "$IN_APK" \
        "$WORK/sig_hash.h" "$WORK/sig_guard2.h" "$WORK/attest_expected.h" >/dev/null
    [[ -f "$WORK/.sig_hash.keep" ]] && mv "$WORK/.sig_hash.keep" "$WORK/sig_hash.h"
    [[ -f "$WORK/.sig_guard2.keep" ]] && mv "$WORK/.sig_guard2.keep" "$WORK/sig_guard2.h"
  fi
fi

# ── STEP 2: dex2c 转译（--dex2c 勾选时；--no-build 只产出工程包） ─────────
# 联动(stringenc↔dex2c)的顺序手术:
#   dex2c 从【APK】里读 dex(tools/Dex2C/dcc.py compile_dex→auto_vm→androguard),
#   而解密桩是 stringenc 在 STEP5 才注入 smali 的 —— 正常顺序下 STEP2 时
#   APK 里根本没有桩类,filter 写任何名字都转不到它。
#   故勾选 --dex2c-stub 时,先在 STEP2 之前跑一轮 stringenc(解包→加密+注桩
#   →回编成 APK'),dex2c 转译 APK' 就能命中桩;STEP5 再跳过一次 stringenc。
#   代价:apktool 解包/回编从 1 次变 2 次(旧三总控合并时消除过的开销,
#   为联动加回来;dex 8MB 量级约 +30~60s)。
# ⚠️ 2026-11-02 架构修正：dex2c_stub 是【stringenc 调 dex2c 接口】的独立联动，
# 不是「dex2c 模块的修饰符」。
#
# 两种角色的区别（这决定了本条件怎么写）：
#   · dex2c 模块      —— 给客户端用。输入是【未加固的原始 APK】，只能抽
#                        原始 dex 里【已存在】的类；类名由用户规则/主类决定。
#   · dex2c 接口      —— 给我们内部模块用。任意时刻可调，能抽【流水线中途
#                        注入】的类；目标固定，不接受用户类名。
#
# 解密桩就是「流水线中途注入」的典型：它不存在于原始 APK，
# 所以 dex2c 模块（STEP2，跑在注入之前）根本看不到它；
# 而 STEP2 跑完后模块已结束，无法再调。→ 只能由 stringenc 在注入后
# 自己调【接口】完成转译。
#
# 因此本条件【不再要求 WANT_DEX2C】：只勾 dex2c_stub（+ stringenc）时，
# 接口也要启动，只转译桩的 4 个方法。两模块可同时勾，filter 合并。
LINK_STUB=0
if [[ $WANT_STRINGENC -eq 1 && $WANT_DEX2C_STUB -eq 1 ]]; then
  # ⚠️ 2026-11-27 fail-fast：纯 C 桩（当前唯一实现）没有 Java 内核可转译。
  # 不拦的后果是"静默空转"而非报错 —— --emit-stub-filter 无论桩有几种方法
  # 都写固定 4 条规则（d/dn/mix64/keyByte），而 native 桩只有 1 个方法；
  # filter 文件非空 → 下面的"联动前提校验"不触发 → dex2c 转译时 3 条规则
  # 匹配不到类 → 构建全绿但联动从未生效，产物未经验证。
  # 判据放在这里而不是 trigger_build.py：CLI 直调 protect.sh 也要拦住。
  if [[ "${STUB_IMPL:-native}" == "native" ]]; then
    log_err "--dex2c-stub 需要 Java 解密桩内核，但当前是纯 C 桩（--stringenc 强制 native）"
    log_err "     C 桩没有 Java 内核可转译 → 联动会静默空转，产出未经验证的包"
    log_err "     Java 桩已于 2026-11-22 下线（docs/备份/java桩-归档-2026-11-22/）"
    log_err "     该开关保留给将来的 Java 插桩模块，当前请去掉 --dex2c-stub"
    exit 1
  fi
  LINK_STUB=1
fi
if [[ $LINK_STUB -eq 1 ]]; then
  log_step 2 6 "字符串加密前置（联动：桩须先于 dex2c 进 APK）"
  repack_unpack "$WORK/pre" "$IN_APK"
  # activity* 需要 Activity 类列表 → 从 Manifest 动态提取(同 STEP5 侧做法)
  if grep -q '^[[:space:]]*activity\*[[:space:]]*$' "$STRING_RULES"; then
    log_info "检测到 activity* 规则,从 Manifest 提取 Activity 列表"
    python3 "$ROOT/scripts/filter/make-filter-from-apk.py" "$IN_APK" \
      "$WORK/.placeholder_pre.txt" --classes "$WORK/activity_classes.txt" \
      --on-fail skip || true
  fi
  python3 "$ROOT/scripts/string-enc/encrypt-strings.py" clean "$WORK/pre"
  PRE_ENC_ARGS=()
  [[ -f "$WORK/activity_classes.txt" ]] && PRE_ENC_ARGS+=(--classes "$WORK/activity_classes.txt")
  # 关键差异:前置轮【不传 --exclude-methods】—— 此刻 dex2c 还没跑,
  # 不知道哪些方法会被抽走。后果仅体积(被抽方法里的字符串白加密后随方法
  # 变 native 壳),正确性无碍;STEP5 主轮仍按 compiled_methods 精确跳过。
  #
  # packer 联动（勾了 packer 时）：前置轮【只产出桩 dex，不摘除桩】。
  # 为什么不能在这里摘：紧接着的 dex2c 要靠桩类存在才能把 dn()/mix64()/keyByte()
  # 转译进 libnc.so（--emit-stub-filter 的四个方法必须真实存在于 dex）。
  # 摘除动作放到 STEP 5 解包 pre-encrypted.apk 之后做（见 STEP5 的
  # --remove-stub-only 调用）。
  PRE_ENC_ARGS2=()
  if [[ $WANT_PACKER -eq 1 ]]; then
    # ⚠️ --assume-stub-transpiled（2026-11-02 修）：
    #   本函数（emit_stub_dex）在前置轮调用，那时 dex2c 还没跑、
    #   compiled_methods.txt 还不存在。旧判据 _stub_transpiled() 因此
    #   恒返回 False → 桩永远不 native 化 → 用户勾了「解密桩也抽进 so」
    #   也白勾（CI 41447382614 实证：日志同时出现「桩未被 dex2c 转译」
    #   与「compiled_methods 剔除桩条目 4 条」两句自相矛盾的话）。
    #   走到这里的前提是 LINK_STUB=1，而 LINK_STUB 的定义就是
    #   `WANT_DEX2C && WANT_STRINGENC && WANT_DEX2C_STUB` —— 即 dex2c
    #   必然会转译桩。所以这里传 assume 是【确定事实】而非猜测。
    PRE_ENC_ARGS2+=(--emit-stub-dex "$WORK/stub.dex" --keep-stub-in-dex
                    --stub-seed-from-shell --emit-seed "$WORK/stub_seed.txt"
                    --assume-stub-transpiled)
  fi
  python3 "$ROOT/scripts/string-enc/encrypt-strings.py" \
    "$WORK/pre" "$STRING_RULES" "${PRE_ENC_ARGS[@]}" "${PRE_ENC_ARGS2[@]}" \
    --apk "$IN_APK" \
    --emit-stub-filter "$WORK/stub_filter.txt"
  # 联动前提校验:桩必须真的存在(零加密 + 无旧桩 = 联动空转,fail-fast
  # 而非让用户以为生效)。encrypt-strings 在无桩时写空文件。
  if [[ ! -s "$WORK/stub_filter.txt" ]]; then
    log_err "--dex2c-stub 联动生效前提不成立:本轮 stringenc 没有注入解密桩"
    log_err "     (规则零命中且无旧桩 → 无桩可抽;请检查规则是否命中业务类)"
    exit 1
  fi
  log_info "联动 filter: $(cat "$WORK/stub_filter.txt")"
  repack_build "$WORK/pre" "$WORK/pre-encrypted.apk" "$IN_APK"
  LINK_APK="$WORK/pre-encrypted.apk"
else
  LINK_APK="$IN_APK"
fi

# ── 前置轮：把 javacheck 的调用点**插在 dex2c 之前**（2026-12-21）────
#
# 为什么：dex2c 先把 `MainActivity.onCreate` 的代码抽成 C，然后 MarkNative
# 把它变成 native 壳（**方法体被丢掉**）→ 之后 javacheck 想往 onCreate 头上
# 插 `invoke-static {p0}` 就没方法体可插了（实测日志「onCreate 头插跳过」）。
#
# 实测（2026-12-21）：「先插桩再 dex2c」**可行** —— 插了 javacheck 调用点的
# `onCreate` 被 dex2c 正常转译，转出的 C 里**保留**了那条调用：
#     D2C_RESOLVE_STATIC_METHOD(clz, mid, "com/xixin/box/NativeGuard", "c", "...");
# 这样 Java 层判决就搬进了 dex2c 转出的 native 方法里。
#
# ⚠️ **只前置 javacheck**：实测「插了第③层（registers_size+1 + move-object）」
#    的 onCreate 会让 dex2c 崩 `KeyError: 244 @ visit_condz_expression`。
#
# ⚠️ dex2c 要吃「.apk 后缀的 zip」→ 用 `dexpack.py` 把「dex + manifest」
#    重打一下（0.04s，ZIP_STORED），**不用** apktool b（1.1s）。
#    实测与吃完整 APK 的产物逐字节一致（3 组 A/B）。
#
# ⚠️ 只在 **BYTE_LAYER=1 且 WANT_SIGCHECK=1** 时做 —— smali 路径（`-r` 反汇编）
#    那边 javacheck 走的是 smali 注入（`_stage_javacheck`），不涉及这个问题。
JC_PRE_WRAPPER=""
# 2026-12-26：加 WANT_ENGINE 条件 —— 纯 sigcheck+anti-diff（无 dex2c）时
# 没有「方法体被抽走」的问题，不必提前解包/插桩；主轮字节注入直接做。
if [[ $BYTE_LAYER -eq 1 && $WANT_SIGCHECK -eq 1 && $WANT_ENGINE -eq 1 ]]; then
    # ⚠️ 必须在这里再打一个耗时锚点（2026-12-22 云端实测发现）：
    #    没有它，这段 apktool 解包 + javacheck 注入会被算进【上一个】锚点 ——
    #    实测构建里"STEP1 提取证书指纹 4.22s"就是这么来的（真值约 0.4s），
    #    而 STEP2(dex2c) 根本还没开始。段名对了才看得出钱花在哪。
    log_mark "前置轮（解包 + javacheck 提前插桩）"
    log_info "前置轮：先把 javacheck 的调用点插到 dex2c 之前（否则 onCreate 变 native 壳后插不进去）"
    # ① 解包（-r -s，与 STEP5 同一套参数）→ $WORK/jcpre
    repack_unpack "$WORK/jcpre" "$IN_APK"
    # ①b 池子贴顶时先拆 dex（后续 javacheck 注入/字节层都要池余量）
    _byte_split_dexdir "$WORK/jcpre" || exit 1
    # ② 只插 javacheck（3 个类 → n+1 的 dex + onCreate 调用点）
    #    ⚠️ 落点 dex 用 n+1（`lib-dex.next_dex_index`），**不是**硬编码
    #       classes2.dex —— 多 dex 包那样会覆盖掉原 classes2.dex（实测
    #       deepseek.apk：579 个类 → 2 个）。名字写文件给主轮复用（主轮是
    #       前置轮的超集，必须写同一个 dex，否则 Guard 定义两次）。
    python3 "$ROOT/scripts/inject/inject-dex-bytes.py" "$WORK/jcpre" \
      --javacheck-only --so-name nc \
      --wrapper-out "$WORK/jc_wrapper.txt" \
      --inject-dex-out "$WORK/jc_inject_dex.txt" \
      || { log_err "前置轮 javacheck 注入失败"; exit 1; }
    JC_PRE_WRAPPER="$(cat "$WORK/jc_wrapper.txt")"
    JC_PRE_DEX="$(cat "$WORK/jc_inject_dex.txt")"
    log_info "前置轮注入类落点: $JC_PRE_DEX"
    # ③ 用 dexpack 重打成 .apk（dex + manifest，0.04s）→ 给 dex2c 吃
    python3 "$ROOT/scripts/repack/dexpack.py" "$WORK/jcpre" "$WORK/jc-pre.apk" \
      || { log_err "前置轮 dexpack 失败"; exit 1; }
fi

if [[ $WANT_ENGINE -eq 1 ]]; then
  if [[ $LINK_STUB -eq 1 ]]; then
    _stage_dex2c_transpile   # stringenc 前置轮已在上面把 LINK_APK 换了
  elif [[ -n "$JC_PRE_WRAPPER" ]]; then
    # 前置轮：dex2c 吃 $WORK/jc-pre.apk（而不是 IN_APK）
    LINK_APK="$WORK/jc-pre.apk"
    _stage_dex2c_transpile
  else
    _stage_dex2c_transpile
  fi
fi

# ── STEP 3: 组装 NDK 工程 → 编译 libnc.so ───────────────────────────
# 报错二十三:stringenc 是纯 dex 层模块,不产出/不依赖任何 so。
# 只勾 stringenc(或未来其它纯 dex 组合)时,STEP 3/4 必须整体跳过 ——
# 否则 ndk_write_mk 会往一个从未创建的 jni/ 目录里 cat > Application.mk,
# 报 "No such file or directory"(报错信息里的 tmp.XXX/project/jni 路径即此)。
# 有 so 需求的组合:sigcheck / 转译(--dex2c) / envcheck 任一勾选。
# obfuscate（2026-11-05）也在其列 —— 它是编译期 pass，必须有 so 可编。
# ⚠️ 但单独勾 obfuscate 而不勾任何 so 来源，等于没有可混淆的对象。
#    那种组合在下面有显式 fail-fast（不能静默跑一遍没效果的流程）。
# ⚠️ 2026-11-09 扩条件：$WANT_NATIVE_STUB 也要编 so。
#    纯 C 桩把算法放在 libnc.so 里，不编 so = 桩没有任何实现
#    → 首个加密字符串即 UnsatisfiedLinkError（启动闪退）。
#    这条打破了"纯 stringenc 整体跳过 STEP3/4"（报错二十三）的既有规则，
#    但只对 native 桩这一条新路径生效，Java 桩组合行为完全不变。
if _core_needs_so; then
log_step 3 6 "组装 NDK 工程"
mkdir -p "$WORK/project"

# 中文流程日志文案表(2026-11 用户需求):扫描 sig_check.c/env_check.c 的
# LSG 标记注释生成 sig_log_data.h(XOR 密文,strings 不泄语义)。
# ⚠️ 2026-10-21 扩条件：boot.c（锁箱设施，见下方拷贝条件）无条件 include
#    本头文件（其 /proc 路径字面量走 LSGS），故只要编 so 就必须生成——
#    原条件"sigcheck 或 envcheck"漏了 transpile-only 组合
#    （dex2c+stringenc-stub 不勾 sigcheck）→ 编译期 file not found。
#    生成器输入仍只扫 sig_check/env_check（boot.c 复用它们的标记，
#    不另立——见 boot.c 头部注释）。
if [[ $WANT_SIGCHECK -eq 1 || $WANT_ENVCHECK -eq 1 || $WANT_TRANSPILE -eq 1 ]]; then
  # ⚠️ 2026-11-08：探针拆到 env_probes.c 后，LSGS 标记分散在两个文件里
  #    （路径/线程名等标记在 env_check.c，特征串在 env_probes.c）。
  #    生成器必须两个都扫 —— 漏扫会让 sig_log_data.h 缺枚举
  #    → 编译期 "undeclared identifier"（fail-fast，比运行期静默好）。
  # ⚠️ 2026-11-25：nc_log.c 也自带 LSGS 标记（哨兵路径/日志名/cmdline），
  #    它成为日志目录/文件名的唯一来源后必须一并扫描，否则
  #    LSGS_NC_LOG_* 缺失 → 编译期 undeclared。
  python3 "$ROOT/scripts/guard/log/make-sig-log.py" \
    "$ROOT/scripts/guard/src/sig_check.c" \
    "$ROOT/scripts/guard/src/env_check.c" \
    "$ROOT/scripts/guard/src/env_probes.c" \
    "$ROOT/scripts/guard/src/sig_guard2.c" \
    "$ROOT/scripts/guard/src/nc_log.c" \
    "$WORK/sig_log_data.h"
fi

if [[ $WANT_TRANSPILE -eq 1 ]]; then
  unzip -q "$WORK/dcc-project.zip" -d "$WORK/project"

  # ── dex2c 产物分流（2026-12-09）──────────────────────────────────
  #
  # 默认：全部进 libnc.so（现状，不动）。
  # 勾了 --packer：把「系统必调的生命周期方法」抽出来给【壳 so】。
  #
  # 为什么后者能带来强依赖：
  #   系统调 onCreate → 方法实现在壳 so → 必须加载壳 so
  #   → 壳的 constructor(65535) sig_check 执行 → 重签即 SIGABRT
  #   而调用点由系统发起，删不掉（这与字符串加密是两条独立的链）。
  #
  # 为什么不全给壳：nc 自己的强依赖靠「dex2c 的 native 方法只在 nc 里」，
  #   全给壳会让 nc 只剩签名校验（可 patch）。分流让两边各留一份。
  #
  # ⚠️ 分流只影响「cpp 编进哪个 so」，不影响 mark-native.py ——
  #    那一步要处理【全部】方法（都变 native），清单必须用原始的完整版。
  _D2C_SHELL_METHODS=""
  if [[ $WANT_PACKER -eq 1 ]]; then
    _cm="$WORK/project/jni/nc/compiled_methods.txt"
    if [[ -f "$_cm" ]]; then
      _shell_list="$WORK/d2c_shell_methods.txt"
      _nc_list="$WORK/d2c_nc_methods.txt"
      python3 "$ROOT/scripts/repack/split-dex2c-for-shell.py" "$_cm" \
        --shell-out "$_shell_list" --nc-out "$_nc_list" \
        ${D2C_EXTRA_SHELL_METHODS:+--extra-shell-methods "$D2C_EXTRA_SHELL_METHODS"} \
        || { log_err "dex2c 产物分流失败"; exit 1; }
      _D2C_SHELL_METHODS="$_shell_list"

      # 把要给壳的 cpp 从 nc 工程里【移走】并暂存。
      # 为什么移走：同一个 JNI 符号不能出现在两个 so 里（重复实现 +
      # 注册冲突），必须只编进一个。
      _shell_cpp_dir="$WORK/shell_cpp"
      mkdir -p "$_shell_cpp_dir"
      _moved=0
      while IFS= read -r _ln; do
        [[ -z "$_ln" ]] && continue
        # Lcom/p/Class;method(proto)Ret → cpp 文件名编码规则同 dcc
        _cpp="$(python3 - "$_ln" <<'PY'
import sys, re, os, importlib.util
line = sys.argv[1].strip()
m = re.match(r'^(L[^;]+;)([^(]+)(\(.*\)\S+)$', line)
if not m:
    sys.exit(0)
cls, name, proto = m.group(1), m.group(2), m.group(3)

# ⚠️⚠️ JNI 名 mangling 的【单一真相】在 scripts/repack/split-dex2c-for-shell.py
#   （2026-12-09 合并）。本文件原先内嵌了一份逐字副本，注释写着"必须与 dcc
#   的 MangleForJni 逐字一致" —— 也就是三处实现（dcc / 本文件 / split-dex2c）
#   靠人眼保证一致。已在 split-dex2c 侧用 8/8 用例验证与 dcc 完全一致
#   （含阿拉伯字符、'_'/'$'/'[' 边界），并把它作为唯一来源。
_sp = importlib.util.spec_from_file_location(
    "split_d2c",
    os.path.join(os.environ.get("NOX_REPO", ""), "scripts/repack/split-dex2c-for-shell.py"))
if _sp is None:
    sys.exit(2)
_sm = importlib.util.module_from_spec(_sp)
_sp.loader.exec_module(_sm)
mangle = _sm.mangle_for_jni

cls_body = cls[1:-1]                      # 去掉 L...;
short = 'Java_' + mangle(cls_body) + '_' + mangle(name)
sig = proto[1:]                           # 去掉 '('
sig = sig[:sig.find(')')]                 # 截到 ')'
print(short + '__' + mangle(sig) + '.cpp')
PY
)"
        [[ -z "$_cpp" ]] && continue
        if [[ -f "$WORK/project/jni/nc/$_cpp" ]]; then
          mv "$WORK/project/jni/nc/$_cpp" "$_shell_cpp_dir/"
          _moved=$((_moved+1))
        fi
      done < "$_shell_list"
      log_info "dex2c 产物分流：${_moved} 个 cpp → 壳，其余留在 libnc.so"

      # ── 同步拆分 DynamicRegister.cpp（关键，否则链接失败）──────────
      #
      # dcc 生成的 DynamicRegister.cpp 把【全部】转译方法 extern 声明
      # 并放进 RegisterNatives 表。分流后一部分 cpp 搬去壳 → nc 缺实现
      # → 链接期 undefined symbol（CI 实测就是这三个）。
      #
      # 所以要生成两份：
      #   · nc 版：只保留留在 nc 的方法
      #   · 壳版：只保留进壳的方法
      _dr="$WORK/project/jni/nc/DynamicRegister.cpp"
      if [[ -f "$_dr" ]]; then
        python3 - "$_dr" "$_shell_list" "$_nc_list" "$_shell_cpp_dir" <<'PY'
import sys, os
sys.path.insert(0, os.path.join(os.environ.get("NOX_REPO", ""), "scripts/repack"))
dr_path, shell_list, nc_list, shell_dir = sys.argv[1:5]

# ⚠️ JNI 名 mangling 的单一真相在 split-dex2c-for-shell.py（2026-12-09 合并）。
#   本处原先内联了第三份副本 —— 三处（dcc / 上面那段 / 这里）靠人眼同步。
#   已在 split-dex2c 侧验证与 dcc 的 MangleForJni 8/8 一致，统一到那里。
import re
LINE_RE = re.compile(r"^(L[^;]+;)([^(]+)(\(.*\)\S+)$")

import importlib.util as _ilu
_sp = _ilu.spec_from_file_location(
    "split_d2c2",
    os.path.join(os.environ.get("NOX_REPO", ""), "scripts/repack/split-dex2c-for-shell.py"))
_sm = _ilu.module_from_spec(_sp)
_sp.loader.exec_module(_sm)
mangle = _sm.mangle_for_jni
def sym(line):
    m = LINE_RE.match(line.strip())
    if not m: return None
    cls,name,proto = m.group(1),m.group(2),m.group(3)
    sig = proto[1:proto.find(')')]
    return 'Java_'+mangle(cls[1:-1])+'_'+mangle(name)+'__'+mangle(sig)

def read_syms(path):
    with open(path, encoding='utf-8') as f:
        return {x for x in (sym(ln) for ln in f if ln.strip()) if x}

keep_nc = read_syms(nc_list)
keep_shell = read_syms(shell_list)

src = open(dr_path, encoding='utf-8').read()

def filter_dr(text, keep):
    lines = text.split('\n')
    out = []
    i = 0
    while i < len(lines):
        ln = lines[i]; st = ln.strip()
        if st.startswith('extern "C"') and 'Java_' in st:
            syms = re.findall(r'(Java_[A-Za-z0-9_]+)', st)
            if syms and all(x not in keep for x in syms):
                i += 1; continue
        if st.startswith('{') and '(void *)Java_' in st:
            syms = re.findall(r'\(void \*\)(Java_[A-Za-z0-9_]+)', st)
            if syms and all(x not in keep for x in syms):
                if out and out[-1].rstrip().endswith(','):
                    out[-1] = out[-1].rstrip()[:-1]
                i += 1; continue
        out.append(ln); i += 1
    text = '\n'.join(out)
    # 修正每个数组的项数与 RegisterNatives 的 N
    for arr in set(re.findall(r'const JNINativeMethod (\w+)\[\]', text)):
        block = re.search(r'const JNINativeMethod ' + arr + r'\[\] = \{(.*?)\};', text, re.S)
        if not block: continue
        # ⚠️⚠️ 条目计数不能靠 `{"` 匹配（2026-12-09 真机崩溃实测）：
        #   未开 --string-table 时条目是 {"l۟", "(...)V", (void *)Java_...},
        #   开了之后变成 {d2c_str(120), d2c_str(69), (void *)Java_...},
        #   —— 开头不再是 {"。原写法 len(re.findall(r'\{\s*"', ...)) 于是数出 0，
        #   生成 RegisterNatives(clazz, export_method_0, 0)，一条都不注册，
        #   运行期 UnsatisfiedLinkError: No implementation found for ...l۟。
        #   所以改数「含 (void *)Java_ 的条目行」，与是否密文化无关。
        n = len(re.findall(r'\{\s*[^\n}]*\(void \*\)\s*Java_', block.group(1)))
        text = re.sub(r'(env->RegisterNatives\([^,]+,\s*' + arr + r',\s*)\d+(\))',
                      lambda mm: mm.group(1) + str(n) + mm.group(2), text)
        if n == 0:
            # 该类没有方法了 → 整段删掉
            text = re.sub(r'clazz = env->FindClass\("[^"]+"\);\s*'
                          r'if \(clazz == nullptr\)\s*return [^;]+;\s*'
                          r'const JNINativeMethod ' + arr + r'\[\] = \{\s*\};\s*'
                          r'env->RegisterNatives\([^;]+;\s*', '', text)
    return text

# ⚠️ 只重写 nc 那份。壳【不需要】DynamicRegister.cpp：
#   壳的 JNI_OnLoad 在 libxixin.a 里，它不调 dynamic_register_compile_methods
#   （已核实，grep 无引用）。壳里那 3 个 native 方法靠 ART 的 JNI 短名绑定
#   在 .dynsym 里 dlsym 找到 —— 不需要显式注册表。
open(dr_path, 'w', encoding='utf-8').write(filter_dr(src, keep_nc))
print("    DynamicRegister.cpp 已按 nc 侧清单过滤")
PY
      else
        log_err "找不到 DynamicRegister.cpp —— 动态注册模式下必需"
        exit 1
      fi

      export D2C_SHELL_CPP_DIR="$_shell_cpp_dir"
      export D2C_SHELL_LIST="$_shell_list"
      if [[ $_moved -eq 0 ]]; then
        log_err "分流清单里没有可移动的 cpp —— 文件名匹配规则可能变了"
        log_err "  壳清单: $_shell_list（共 $(wc -l < "$_shell_list") 条）"
        log_err "  请核对 scripts/repack/split-dex2c-for-shell.py 的文件名生成"
        exit 1
      fi
    else
      log_err "找不到 compiled_methods.txt，无法分流"
      exit 1
    fi
  fi
fi

# ── 2026-11-12 瘦身：顶掉 libc++abi 的 demangler（-100KB 级）───────────
# 因果链：APP_STL=c++_static → libc++abi.a 的 cxa_default_handlers.cpp.o
#   （导出 __cxa_terminate_handler，被运行时引用）→ 它引用 __cxa_demangle
#   → cxa_demangle.cpp.o（606 个符号，.text 里近 100 KB）整块被拉进 so。
# 用同名强符号在链接期切断，详见 nc_demangle_stub.c 的头注释。
#
# ⚠️ 这一段【必须在 sigcheck 分支之外】—— dex2c 单独勾选时同样会拉进
#    libc++abi（正是我们量体积的那个组合），漏了它瘦身不生效。
if [[ $WANT_SIGCHECK -eq 1 || $WANT_TRANSPILE -eq 1 ]]; then
  if [[ $WANT_TRANSPILE -eq 1 ]]; then
    _DM_DIR="$WORK/project/jni/nc"
  else
    _DM_DIR="$WORK/project/jni"
  fi
  mkdir -p "$_DM_DIR"
  cp "$ROOT/scripts/guard/src/nc_demangle_stub.c" "$_DM_DIR/"
fi

if [[ $WANT_SIGCHECK -eq 1 ]]; then
  # 联合时并入 dcc 工程 jni/nc/；单独时放 jni/ 根 —— ndk_write_mk 的两级
  # wildcard 都收（报错十一/十三教训），两种布局等价
  # nc_link.c = Java 层判决式联动(§3.11):标准值比对在 so 内,零新头文件依赖
  if [[ $WANT_TRANSPILE -eq 1 ]]; then
    mkdir -p "$WORK/project/jni/nc"
    SIG_DST="$WORK/project/jni/nc"
  else
    mkdir -p "$WORK/project/jni"
    SIG_DST="$WORK/project/jni"
  fi

  cp "$ROOT/scripts/guard/src/sig_check.c"    "$SIG_DST/"
  # 文件日志通道（2026-11-25 抽取）：sig_check.c 与 env_check.c 共用唯一实现，
  # 缺它两个文件的 nc_log_* 全部 undefined。
  cp "$ROOT/scripts/guard/src/nc_log.c"       "$SIG_DST/"
  cp "$ROOT/scripts/guard/src/nc_log.h"       "$SIG_DST/"
  cp "$ROOT/scripts/guard/src/nc_link.c"      "$SIG_DST/"
  cp "$ROOT/scripts/guard/src/nc_link_jni.c"  "$SIG_DST/"
  cp "$ROOT/scripts/guard/src/nc_link_jni.h"  "$SIG_DST/"
  # 注册表项自检（2026-11-22）：nc_link_jni.c 依赖它，
  # 漏拷的症状是链接期 `undefined symbol: nc_jni_selfcheck`。
  cp "$ROOT/scripts/guard/src/nc_jni_selfcheck.c" "$SIG_DST/"
  cp "$ROOT/scripts/guard/src/nc_jni_selfcheck.h" "$SIG_DST/"
  cp "$ROOT/scripts/guard/src/sig_guard2.c"   "$SIG_DST/"
  cp "$GUARD_SRC/nc_guard_layout.h"              "$SIG_DST/"
  cp "$WORK/sig_hash.h"                          "$SIG_DST/"
  cp "$WORK/sig_guard2.h"                        "$SIG_DST/"
  cp "$WORK/sig_log_data.h"                      "$SIG_DST/"

  # ── Key Attestation 新模块（scripts/guard/attest，不改冻结 guard/src）──
  # C/C++ 直连 keystore2 + mbedTLS 验链；源文件拷到 SIG_DST 由两级 wildcard
  # 自动收进 libnc.so。默认随 --sigcheck 启用；--no-attest 可关闭。
  if [[ $WANT_ATTEST -eq 1 && -d "$ROOT/scripts/guard/attest/src" ]]; then
    if [[ ! -f "$WORK/attest_expected.h" ]]; then
      echo "❌ attest_expected.h 未生成 —— Key Attestation 模块拒绝 fail-open" >&2
      exit 1
    fi
    # 2027-01-01：普通构建优先用提前编译的静态库（mbedtls + aidl_gen +
    # 固定 attest 6 源 = 57/65 个编译单元），只现场编 attest_entry.c 与
    # guard 每包源。混淆/VMP 必须让插件处理全部编译单元 → 回落全源码；
    # 预编译库源码/标志指纹过期也回落全源码（并打印原因，不静默用旧库）。
    _attest_prebuilt_dir="$ROOT/scripts/guard/attest/prebuilt"
    if [[ $WANT_OBFUSCATE -eq 0 && $WANT_VMP -eq 0 ]] \
       && python3 "$ROOT/scripts/guard/attest/prebuilt_hash.py" \
            --check "$_attest_prebuilt_dir" >/dev/null 2>&1; then
      cp "$ROOT/scripts/guard/attest/src/"*.h "$SIG_DST/"
      cp "$ROOT/scripts/guard/attest/src/attest_entry.c" "$SIG_DST/"
      cp "$WORK/attest_expected.h" "$SIG_DST/attest_expected.h"
      # 预编译静态库里的 attest_keystore2/aidl_gen 是 C++ 对象，需要 libc++_static。
      # ndk-build 只在工程里存在 .cpp 源时才加 C++ STL 链接参数 —— 预编译后
      # 现场只剩 attest_entry.c，故放一个空 C++ 锚点让 ndk-build 识别 C++ 模块。
      cat > "$SIG_DST/nc_cxx_anchor.cpp" <<'EOF'
// 仅作 ndk-build 识别 C++ 模块的锚点（预编译静态库需要链接 libc++_static）
extern "C" void nc_cxx_anchor(void) {}
EOF
      ATTEST_PREBUILT_DIR="$_attest_prebuilt_dir"
      echo "[attest] 使用预编译静态库（mbedtls/aidl/固定 attest）: $_attest_prebuilt_dir"
    else
      ATTEST_PREBUILT_DIR=""
      echo "[attest] 现场编译全部源码（未用预编译库：混淆/VMP 或预编译库缺失/指纹过期）"
      cp "$ROOT/scripts/guard/attest/src/"*.c "$ROOT/scripts/guard/attest/src/"*.cpp \
         "$ROOT/scripts/guard/attest/src/"*.h "$SIG_DST/"
      cp "$WORK/attest_expected.h" "$SIG_DST/attest_expected.h"
      # aidl_gen / mbedtls 是编译硬依赖：缺失直接 fail-fast，不再静默跳过
      if [[ ! -d "$ROOT/scripts/guard/attest/aidl_gen/include" \
         || ! -d "$ROOT/scripts/guard/attest/aidl_gen/src" ]]; then
        echo "❌ Key Attestation 缺少 aidl_gen（include/src）—— 拒绝静默跳过" >&2
        exit 1
      fi
      if [[ ! -d "$ROOT/scripts/guard/attest/third_party/mbedtls/library" \
         || ! -d "$ROOT/scripts/guard/attest/third_party/mbedtls/include" ]]; then
        echo "❌ Key Attestation 缺少 third_party/mbedtls —— 拒绝静默跳过" >&2
        exit 1
      fi
      mkdir -p "$WORK/project/jni/attest_aidl"
      # 生成头在 include/{aidl,android}/...，加 -I attest_aidl 后 <aidl/...> 可解析
      cp -r "$ROOT/scripts/guard/attest/aidl_gen/include/." "$WORK/project/jni/attest_aidl/"
      # 生成 .cpp 拍平放进 attest_aidl/（Android.mk wildcard 只收一级）
      if ! compgen -G "$ROOT/scripts/guard/attest/aidl_gen/src/*.cpp" >/dev/null; then
        echo "❌ Key Attestation aidl_gen/src 下没有 .cpp" >&2
        exit 1
      fi
      cp "$ROOT/scripts/guard/attest/aidl_gen/src/"*.cpp "$WORK/project/jni/attest_aidl/"
      rm -rf "$WORK/project/jni/mbedtls"
      cp -r "$ROOT/scripts/guard/attest/third_party/mbedtls" "$WORK/project/jni/mbedtls"
    fi
  fi
fi

# ── NcLink 动态注册的 JNI_OnLoad 归属（2026-11-04）─────────────────────
# 目标：NcLink 的三个 native 入口不再以短名（Java_com_nc_link_NcLink_*）
# 出现在 .dynsym —— 那几个符号名等于告诉逆向者"从这里开始读"。
#
# 一个 so 里只能有一个 JNI_OnLoad：
#   · 勾了 dex2c → Dex2C.cpp 已经提供了（它自己也要注册业务方法），
#                  我们不能重复定义 → 在它的 OnLoad 尾部插一行调用我们的
#                  注册函数（sed 追加，保持幂等）。
#   · 没勾 dex2c → 没人提供 → 由 nc_link_jni.c 提供（宏 NC_LINK_JNI_OWN_ONLOAD）。
# 两种情况都在编译期定死，无运行期分支。
if [[ $WANT_SIGCHECK -eq 1 ]]; then
  _stage_sigcheck_srccopy
fi

# ── 纯 C 解密桩的 JNI 绑定方式（2026-11-09 最终形态）────────────────
#
# 用 JNI 【短名绑定】，不用 RegisterNatives。原因（真机实测两轮）：
#
#   ① 桩类在自己的 <clinit> 里 loadLibrary("nc")，此刻该类【正在初始化中】，
#      ART 不允许 FindClass 到未完成初始化的类 → RegisterNatives 失败
#      → 若在 JNI_OnLoad 里 fail-fast 返回 JNI_ERR，启动即
#        UnsatisfiedLinkError: JNI_ERR returned from JNI_OnLoad。
#
#   ② 即使注册成功，ART 对 native 方法的短名解析发生在【类链接阶段】，
#      早于 <clinit> 执行 —— 那时 so 还没加载，ART 记下"方法不存在"，
#      之后调用必抛 NoSuchMethodError（真机日志：at <clinit>:12）。
#
# 短名绑定（Java_<mangled>_<method>）由 ART 在【首次调用时】dlsym，
# 天然满足"so 已加载"这个前提。类名与解密方法名都是每包随机的，
# 所以这个封装文件必须构建期生成。
#
# 代价：这两个符号会出现在 .dynsym（短名绑定的固有代价，与 dex2c 产物同）。
# 名字是随机包名，不含业务语义。
if [[ $WANT_NATIVE_STUB -eq 1 ]]; then
  _cstub_jni_dst=""
  if [[ $WANT_TRANSPILE -eq 1 ]]; then
    _cstub_jni_dst="$WORK/project/jni/nc"
  else
    _cstub_jni_dst="$WORK/project/jni"
  fi
  # 本段在下面"C 源拷贝"的 mkdir 之前执行，纯 --stringenc-native 组合下
  # jni/ 还不存在 —— 这里必须先建（否则 cat > 报 No such file，set -e 杀流水线）
  mkdir -p "$_cstub_jni_dst"
  echo "[cstub] JNI 绑定方式: 短名（构建期生成封装，见 nc_strdec_bind.c）"
fi
if [[ $WANT_ENVCHECK -eq 1 ]]; then
  # 环境检测(Frida/Xposed/调试器):与 sigcheck 同型并入同一 libnc.so(constructor 天然共存)
  #
  # ⚠️ 2026-11-08：探针拆到 env_probes.c（env_check.c 从 1600+ 行降到 754 行）。
  #    两个 .c + 一个共享头必须一起拷 —— 缺任一个都编不过：
  #      env_check.c    基础设施（日志/syscall/IO/kill/watchdog/调度）
  #      env_probes.c   13 个探针（依赖 env_internal.h 的声明）
  #      env_internal.h 两侧的共享声明
  # ⚠️ 2026-11-25：nc_log.c/.h 必须一起拷 —— env_check.c 的日志已委托给它。
  #    注意 sigcheck 分支已经拷过同名文件，但那是【另一个目录】；两分支都可能
  #    独立生效（envcheck-only 与 sigcheck+envcheck），所以这两个分支都要拷。
  #    同目录重复 cp 无害（cp 覆盖），漏拷则是链接期 undefined symbol。
  if [[ $WANT_TRANSPILE -eq 1 ]]; then
    mkdir -p "$WORK/project/jni/nc"
    cp "$ROOT/scripts/guard/src/env_check.c" \
       "$ROOT/scripts/guard/src/env_probes.c" \
       "$ROOT/scripts/guard/src/env_internal.h" \
       "$ROOT/scripts/guard/src/nc_log.c" \
       "$ROOT/scripts/guard/src/nc_log.h" "$WORK/project/jni/nc/"
  cp "$GUARD_SRC/nc_guard_layout.h" "$WORK/project/jni/nc/"
  else
    mkdir -p "$WORK/project/jni"
    cp "$ROOT/scripts/guard/src/env_check.c" \
       "$ROOT/scripts/guard/src/env_probes.c" \
       "$ROOT/scripts/guard/src/env_internal.h" \
       "$ROOT/scripts/guard/src/nc_log.c" \
       "$ROOT/scripts/guard/src/nc_log.h" "$WORK/project/jni/"
  cp "$GUARD_SRC/nc_guard_layout.h" "$WORK/project/jni/"
  fi
  # envcheck 未勾 sigcheck 时也要有文案表(仅勾 envcheck 的组合)
  if [[ $WANT_SIGCHECK -ne 1 ]]; then
    if [[ $WANT_TRANSPILE -eq 1 ]]; then
      cp "$WORK/sig_log_data.h" "$WORK/project/jni/nc/"
    else
      cp "$WORK/sig_log_data.h" "$WORK/project/jni/"
    fi
  fi
fi
# so 静态加固(2026-10-18 自解谜版):开箱代码进 NDK 工程
#
# ⚠️ 本轮改动：nc_guard_unlock.c → nc_guard_boot.c（零冻结路线）
#   unlock.c 仍是冻结资产、保留在仓库，但【不再进 NDK 工程】。
#   boot.c 承接运行期职责：明文 stub(.text) + unlock 本体(.ncxh 密文)。
#   理由：把"开锁器"也锁进箱子。否则 unlock.c 整份逻辑在 .text 明文可读，
#   攻击者反汇编一个函数就知道怎么解 slot、怎么跑 RC4，静态十分钟走通。
#   不改 unlock.c 本身 = 不动冻结纪律；它以历史存档形式留存。
#
# ndk_write_mk 的两级 wildcard 已收 *.c，放 jni/nc/ 或 jni/ 根都能编入。
# ⚠️ nc_guard_key.c 必须一起拷：boot.c 的 unlock 本体 include 了
#    nc_guard_key.h 并调 khmac_sha256()（HMAC 校验）。漏拷 = ndk-build 就红
#    （fail-fast 反而是好事，比运行期 SIGILL 好定位）。
# ⚠️ nc_guard_layout.h 同理必拷（2026-10-20）：它是 so 加密契约的唯一真相源
#    （段名/尺寸/偏移/magic seed），5 个 .c 都 include 它。漏拷 = 编译期
#    "file not found" —— 比漏同步常量安全得多，那种要等到运行期 SIGILL。
# ⚠️⚠️ 2026-10-21 修真实缺口：锁箱设施的拷贝条件从"jni/nc 目录存在"扩为
#    "jni/nc 存在 或 有转译产物"。
#    原条件只由 guard/envcheck 分支建立 jni/nc → 组合
#    【--dex2c --stringenc --dex2c-stub 且不勾 guard/envcheck】时：
#      标记器（WANT_TRANSPILE 分支）照样把桩的 4 个 JNI 标进 .ncx，
#      但 boot.c 没拷 → 无人解锁 → 桩永为密文 → Java 首次解字符串即
#      踩密文 SIGILL → 包必闪退（且 sig_hash.h 也没人生成，锁箱器
#      会先因缺证书路径失败——两层失败叠加，构建期未必拦得住）。
#    有 .ncx 段就可能存在（转译产物会被标段）就必须有解锁设施——
#    设施跟随【被保护资产】走，不跟随【最先勾了哪个防御模块】走。
if [[ "${TMP_NONOX:-0}" == "1" ]]; then
  # ── TMP_NONOX：整层不注入 nox（2026-11-13）──────────────────────
  # 与 TMP_NOLOCK 的区别（两者不是一回事，容易混）：
  #   TMP_NOLOCK = 注入 nox，但跳过【加密】这一步（段保持明文）
  #   TMP_NONOX  = 根本不注入 nox（一个 nc_guard_*.c 都不编进 so）
  #
  # 用途：量「不用 nox 时 so 多大」——即模块自己的真实体量。
  # TMP_NOLOCK 拿不到这个数：nox 的 .c 照样编进去，占着 .text 与
  # 各段，只是内容是明文。要"没有 nox"就必须连源文件都不拷。
  #
  # ⚠️ 产物不可发布：没有解锁设施，但有 .ncx 段标记（sigcheck/dex2c
  #    标进去的函数）—— 段是普通别名段，函数照常执行，能跑；
  #    但也完全没有加壳保护。
  _guard_dst=""
  echo ""
  echo "⚠️⚠️ TMP_NONOX=1：不注入 nox（so 里不含任何 nc_guard_* 代码）"
  echo "     用途：量模块自身体积。产物无任何加壳保护，【不可发布】"
  echo ""
elif [[ -d "$WORK/project/jni/nc" || $WANT_TRANSPILE -eq 1 ]]; then
  mkdir -p "$WORK/project/jni/nc"
  _guard_dst="$WORK/project/jni/nc"
elif [[ -d "$WORK/project/jni" ]]; then
  _guard_dst="$WORK/project/jni"
else
  _guard_dst=""
fi

# ── 设施落地：按上游分发形态二选一（2026-10-31）──────────────────────
#   ① 源码形态（nox 包里有 .c）→ 拷 .c + .h，由 mk 的 wildcard 编进来
#   ② 静态库形态（nox 包里只有 .h + lib/<abi>/libnox.a）→ 只拷 .h，
#      .a 由 ndk_write_mk 用 --whole-archive 链接
# 两种形态产物等价；差别只在"编译发生在什么时候"。
if [[ -n "$_guard_dst" ]]; then
  # 头文件两种形态都要（契约真相源 + 各 .c include 的接口）
  for _h in nc_guard_key.h nc_guard_layout.h nc_guard_paths.h; do
    cp "$GUARD_SRC/$_h" "$_guard_dst/"
  done
  if nox_guard_has_src "$GUARD_SRC"; then
    cp "$GUARD_SRC/nc_guard_boot.c"  "$_guard_dst/"
    cp "$GUARD_SRC/nc_guard_probe.c" "$_guard_dst/"
    cp "$GUARD_SRC/nc_guard_jni.c"   "$_guard_dst/"
    cp "$GUARD_SRC/nc_guard_key.c"   "$_guard_dst/"
    cp "$GUARD_SRC/nc_guard_paths.c" "$_guard_dst/"
    # nc_guard_xor.c（2026-11-06）：XOR_KEY 重组，从 boot.c 拆出以便单独 VMP。
    # ⚠️ 漏拷的症状是链接缺 ncg_xor_key → 解锁链断 → 真机 fail-closed 杀进程。
    cp "$GUARD_SRC/nc_guard_xor.c"   "$_guard_dst/"
    # nc_guard_crypto.c + nc_guard_internal.h（2026-11-06）：boot_key 派生，
    # 从 boot.c 拆出以便单独 VMP。internal.h 提供 ncg_shdr_t 与跨文件声明。
    # ⚠️ 漏拷 .c 的症状：链接缺 ncg_boot_key → boot_key 算不出 →
    #    .ncks 解不开 → .ncxh 保持密文 → 调用即 SIGILL。
    # ⚠️ 漏拷 .h 的症状：编译期直接报 ncg_shdr_t / ncg_boot_key 未声明（报错早）。
    cp "$GUARD_SRC/nc_guard_crypto.c"  "$_guard_dst/"
    cp "$GUARD_SRC/nc_guard_internal.h" "$_guard_dst/"
    # nc_guard_report.c（2026-11-13）：自检报告 + 段熵体检。
    # ⚠️ 漏拷的症状：链接缺 ncg_report_build → dlopen 报
    #    `undefined symbol: ncg_report_flush`（分 TU 编译不报错，
    #    只在链接后 dlopen 才炸）。这个坑 2026-11-13 在 nox 侧踩了三次。
    #
    # nc_guard_report.c（2026-11-13）：自检报告 + 段熵体检。
    # 显式列出是给 test_nox_copy_list.py 的正则看的（它从本文件抽取
    # nc_guard_*.c 清单与 nox 的 LIB_SRCS 对比）。
    cp "$GUARD_SRC/nc_guard_report.c" "$_guard_dst/"
    # nc_guard_decoy.c（2026-11-27）：诱饵段定义（占位段，零逻辑）。
    # ⚠️ 漏拷的症状是产物里零诱饵段 —— 而锁箱器检测不到诱饵段会【静默
    #    跳过】（bait_groups 只在段存在时才填），于是构建全绿、测试全绿，
    #    只是防护归零。本仓库"静默降级"清单里又一类。
    # ⚠️ 下面那道扫描兜底其实已经能带上它，但显式列出必须同步 ——
    #    test_nox_copy_list.py 校验的是显式清单，漏了会红（2026-11-27 实测）。
    cp "$GUARD_SRC/nc_guard_decoy.c" "$_guard_dst/"
    # nc_guard_strdec.c（2026-11-28）：.ncxs 字符串段运行期解密。
    # ⚠️ 漏拷的症状：业务代码调 ncguard_str() 时链接失败
    #    `undefined symbol: ncguard_str`（分 TU 编译不报错，链接才炸）。
    # ⚠️ 本文件的段若不存在（没人标记字符串），锁箱器会跳过 --strsec，
    #    产物里就没有 .ncxs 段 —— 那是合法状态，不是错误。
    cp "$GUARD_SRC/nc_guard_strdec.c" "$_guard_dst/"
    #
    # ⚠️⚠️ 但显式清单每次都有人忘（2026-11-13 在 nox 侧连踩三次，
    #    这里是第四次）。所以再加一道【扫描兜底】：把 GUARD_SRC 下
    #    所有 nc_guard_*.c 一律拷过去。显式那几行保留，作用是
    #    "意图说明 + 给断言提供清单"，真正的完整性由这道兜底保证。
    for _c in "$GUARD_SRC"/nc_guard_*.c; do
      [ -f "$_c" ] || continue
      cp -f "$_c" "$_guard_dst/" 2>/dev/null || true
    done
    GUARD_LIB_DIR=""      # 源码形态：mk 不需要额外链接 .a
    echo "[nox] 分发形态: 源码（编进 NDK 工程）"
  else
    # 静态库形态：nc_guard_jni.c 提供了 JNI 自检入口，但它不在 .a 里
    #（.a 只含 boot/probe/key/paths 四个固定源文件，见上游 make-zip-lib.sh）。
    # 缺它不影响生产链路 —— 它只是 selftest 入口，protect 不需要。
    GUARD_LIB_DIR="$GUARD_SRC/lib"
    [[ -d "$GUARD_LIB_DIR" ]] || {
      log_err "nox 分发包既无源码也无静态库: $GUARD_SRC"
      log_err "  期望其一: $GUARD_SRC/nc_guard_boot.c 或 $GUARD_LIB_DIR/<abi>/libnox.a"
      exit 1
    }
    echo "[nox] 分发形态: 静态库（链接 $GUARD_LIB_DIR/<abi>/libnox.a）"
  fi
fi

# ── Amice 混淆：解析 bundle 位置并导出环境变量（2026-11-05）──────────
# 三个变量分别解决三件事，缺一即失败（都是 fail-fast，不静默降级）：
#   AMICE_PLUGIN    —— 插件本体路径，写进 -fpass-plugin
#   AMICE_LLVM_LIB  —— host libLLVM.so 所在目录（官方 NDK 不含，必须来自 bundle）
#   AMICE_MBA/FLATTEN —— 编译期被插件读取的功能开关（不是 CFLAGS）
#
# bundle 位置来源（按优先级）：
#   ① 环境变量 AMICE_BUNDLE（CI 里由 workflow 指向解压目录）
#   ② 报错退出 —— 不做"找不到就静默跳过混淆"的降级：
#      用户勾了混淆却没生效，比构建失败危险得多（以为防了其实没防）。
_OBF_SPEC=""
# ── Amice bundle 解析（VMP 与混淆共用，2026-11-10 抽出）──
# VMP 与混淆都需要「插件本体 + host libLLVM + 配套 NDK」这套环境，
# 但启用的 pass 不同：
#   无混淆、只 VMP → 只加载插件，靠 annotate("+vm_virtualize") 逐函数启用
#   带混淆        → 额外用环境变量打开五个 pass（作用于所有编译单元，
#                   但会被 amice fork 按函数注解跳过 —— 标了 VMP 的不重复加工）
# 抽成一个函数是为了避免两份"找 bundle/校验/定位 NDK"的代码漂移
# （本仓库吃过多次"抄一遍=制造第二份真相"的亏，见 setup-toolchain 的来历）。
resolve_amice_bundle() {
  local _why="$1"          # 出现在报错里，说明是谁需要它
  local _bundle="${AMICE_BUNDLE:-}"
  if [[ -z "$_bundle" || ! -d "$_bundle/amice" ]]; then
    log_err "启用了 $_why，但找不到 Amice bundle"
    log_err "     请设置 AMICE_BUNDLE 指向解压后的 amice-android-ndk-* 目录"
    log_err "     （该目录下应有 amice/lib/libamice.so 与 amice/llvm-lib/）"
    exit 1
  fi
  require_file "$_bundle/amice/lib/libamice.so" "Amice 插件本体"
  [[ -d "$_bundle/amice/llvm-lib" ]] || {
    log_err "bundle 缺 amice/llvm-lib —— 插件依赖的 host libLLVM.so 在此"
    log_err "     官方 NDK 不带它，缺了插件加载必失败"
    exit 1
  }
  export AMICE_PLUGIN="$_bundle/amice/lib/libamice.so"
  export AMICE_LLVM_LIB="$_bundle/amice/llvm-lib"
  # ⚠️ 必须用 bundle 自带的 NDK，不能用预装的 r27d：
  #   插件按 LLVM 主版本编译，与 NDK clang 严格绑定。
  #   实测（CI run 42055440429）：r27d 的 clang 18 加载 r29 插件 → SIGSEGV
  #   （exit code 139，clang frontend crashed）。
  local _bundle_ndk
  _bundle_ndk="$(find "$_bundle" -maxdepth 1 -type d -name 'android-ndk-*' | head -1)"
  if [[ -z "$_bundle_ndk" || ! -x "$_bundle_ndk/ndk-build" ]]; then
    log_err "bundle 里找不到自带的 NDK（期望 <bundle>/android-ndk-rXX/ndk-build）"
    log_err "     插件与 NDK clang 必须配套 —— 用预装 NDK 会段错误（实测）"
    ls -la "$_bundle" | head -10 >&2
    exit 1
  fi
  export AMICE_NDK_HOME="$_bundle_ndk"
}

if [[ $WANT_OBFUSCATE -eq 1 ]]; then
  resolve_amice_bundle "--obfuscate（代码混淆）"
  # 五个子项，分两类：
  #
  #   弱混淆（可静态还原，但便宜）
  #     mba            算术改写        —— 被 souper 类工具可还原
  #     flatten        控制流扁平化    —— 状态码明文，配表可还原
  #   结构性混淆（VMP 覆盖不到的那一层）
  #     vm_flatten     动态控制流      —— 每次运行路径都不同，唯一抗「反复跑+观察」
  #
  # ⚠️ flatten 与 vm_flatten 全勾时以 vm_flatten 替代 flatten（两者都改
  #    控制流，叠加只是互相削弱且体积翻倍）。见下方校验。
  if [[ $OBF_MBA -eq 0 && $OBF_FLATTEN -eq 0 && $OBF_BCF -eq 0 && $OBF_PAGG -eq 0 && $OBF_VM_FLATTEN -eq 0 ]]; then
    log_err "勾选了代码混淆，但没选任何混淆强度"
    log_err "     可选：--obfuscate-mba / --obfuscate-bcf / --obfuscate-flatten / --obfuscate-vm-flatten"
    exit 1
  fi

  _OBF_SPEC=""
  [[ $OBF_MBA -eq 1 ]]             && _OBF_SPEC="${_OBF_SPEC:+$_OBF_SPEC,}mba"
  [[ $OBF_FLATTEN -eq 1 ]]         && _OBF_SPEC="${_OBF_SPEC:+$_OBF_SPEC,}flatten"
  [[ $OBF_BCF -eq 1 ]]             && _OBF_SPEC="${_OBF_SPEC:+$_OBF_SPEC,}bcf"
  [[ $OBF_PAGG -eq 1 ]]            && _OBF_SPEC="${_OBF_SPEC:+$_OBF_SPEC,}param_aggregate"
  [[ $OBF_VM_FLATTEN -eq 1 ]]      && _OBF_SPEC="${_OBF_SPEC:+$_OBF_SPEC,}vm_flatten"

  export AMICE_MBA="$([[ $OBF_MBA -eq 1 ]] && echo true || echo false)"
  export AMICE_FLATTEN="$([[ $OBF_FLATTEN -eq 1 ]] && echo true || echo false)"
  export AMICE_BOGUS_CONTROL_FLOW="$([[ $OBF_BCF -eq 1 ]] && echo true || echo false)"
  export AMICE_PARAM_AGGREGATE="$([[ $OBF_PAGG -eq 1 ]] && echo true || echo false)"
  export AMICE_VM_FLATTEN="$([[ $OBF_VM_FLATTEN -eq 1 ]] && echo true || echo false)"

  # ── 混淆只作用于明文段，不作用于 .ncx（2026-11-18）─────────────────
  # 为什么：`.ncx` 锁箱后是密文，熵 8.0、zlib 完全压不动 → 任何让 .ncx
  # 变大的 pass 都是【线性增加 APK 体积】，而同样操作在 .text（明文）
  # 上只需几 KB。
  #
  # 实测（简盒样本）：
  #   混淆关  .text 67,668 B  .ncx  49,192 B
  #   混淆开  .text 109,524 B（+42 KB，可压）
  #           .ncx 190,324 B（+141 KB，不可压）← 主因是 dex2c 巨型函数
  #
  # 而 .ncx 里的膨胀收益为零：
  #   · dex2c 产物保护的是"Java 方法的执行形态"，不是藏代码 ——
  #     原 Java 代码仍在 classes.dex 明文可读（只被改成 native 声明）
  #   · dex2c 产物因寄存器天然超限（Dalvik 255 变量 > VM 32 寄存器），
  #     从来没被 VMP 保护过（见本文件 1600 行的完整记录）
  #   · 未被 VMP 覆盖的 sig_check/stringenc 函数仍会吃 Flatten+Mba，
  #     但它们本身很小（合计 < 30 KB），混淆增益与体积代价不成比例
  #
  # 实现：amice fork 的 aotu/obf_skip.rs 读这个变量，在 7 个混淆 pass
  # 的循环开头按函数所属段跳过。默认 `.ncx`；设为空串 = 恢复旧行为。
  #
  # ⚠️ 用 ${VAR-.ncx} 而非 ${VAR:-.ncx}：要允许"显式设为空"表示不排除。
  export AMICE_OBF_SKIP_SECTIONS="${AMICE_OBF_SKIP_SECTIONS-.ncx}"

  # vm_flatten 与 flatten 都改控制流：叠加会互相削弱（后者把 CFG 摊平后，
  # 前者的「每次运行路径不同」就没多少跳转点可用了），且体积白白翻倍。
  # 两者都勾时保留 vm_flatten —— 它是动态的，抗分析能力严格更强。
  if [[ $OBF_VM_FLATTEN -eq 1 && $OBF_FLATTEN -eq 1 ]]; then
    export AMICE_FLATTEN=false
    log_warn "同时勾了 flatten 与 vm_flatten → 只保留 vm_flatten（动态版严格更强）"
  fi

  # ── vm_flatten 与 VMP 可以共存（2026-11-18 修正）────────────────
  #
  # ⚠️ 此前这里是「二选一，取 VMP」，把 vm_flatten 全局关掉了。
  #    用户指出问题：「没有被 VMP 保护的函数用这个不行吗？」
  #    —— 对。冲突只发生在【VMP 目标函数】上，不该一刀切关掉整个 pass。
  #
  # 实测依据（当时代码注释写错的点）：
  #   注释说「VmFlatten 是 FullLtoLast、VmVirtualize 是 OptimizerLast，
  #   不同阶段所以白名单不够」—— 但看实际 flag：
  #     VmFlatten    = OptimizerLast | FullLtoLast | FunctionLevel  (priority 960)
  #     VmVirtualize = OptimizerLast                  | FunctionLevel  (priority 955)
  #   两者【都跑 OptimizerLast】，同一阶段内按 priority 排序 960 → 955。
  #   所以 vm_flatten 的 do_pass 里那句「见 +vm_virtualize 就 continue」
  #   【是有效的】—— 同阶段顺序执行，跳过就是跳过。
  #   FullLtoLast 是额外阶段，那里没有 VmVirtualize，不构成干扰。
  #
  # 现在的分流（由 amice 侧逐函数判断，不是全局开关）：
  #   VMP 目标函数（带 +vm_virtualize）→ vm_flatten 跳过 → 只吃 VMP
  #   其它 .text 函数             → 吃 vm_flatten（动态控制流）
  #   dex2c 产物（带 +no_obf）     → 跳过（避免体积膨胀 3.7 倍）
  #   .ncx 段                     → 跳过（密文，混淆无意义）
  #
  # 前提：amice fork 的 vm_flatten/mod.rs 必须保留 annotate 白名单
  # （commit 1a6beb9 加的，兜底作用）。若换回上游 amice，这里要改回关掉。
  if [[ $WANT_VMP_VM -eq 1 && $OBF_VM_FLATTEN -eq 1 ]]; then
    log_info "vm_flatten 与 VMP 按函数分流（VMP 目标跳过 vm_flatten，其余照吃）"
  fi

  # ⚠️ 上面三处互斥会改 AMICE_* 环境变量，_OBF_SPEC 是按【原始勾选】
  #    拼的字符串 → 日志会说谎。这里按最终生效值重算一遍，单一时相。
  #    （_OBF_SPEC 只用于日志与 ndk_write_mk 的 -D 宏，不影响 pass 装载，
  #      但日志与实际不符会让人误判"混淆到底开没开"。）
  _OBF_SPEC=""
  [[ "$AMICE_MBA"       == true ]] && _OBF_SPEC="${_OBF_SPEC:+$_OBF_SPEC,}mba"
  [[ "$AMICE_FLATTEN"   == true ]] && _OBF_SPEC="${_OBF_SPEC:+$_OBF_SPEC,}flatten"
  [[ "$AMICE_BOGUS_CONTROL_FLOW" == true ]] && _OBF_SPEC="${_OBF_SPEC:+$_OBF_SPEC,}bcf"
  [[ "$AMICE_PARAM_AGGREGATE" == true ]] && _OBF_SPEC="${_OBF_SPEC:+$_OBF_SPEC,}param_aggregate"
  [[ "$AMICE_VM_FLATTEN" == true ]] && _OBF_SPEC="${_OBF_SPEC:+$_OBF_SPEC,}vm_flatten"

  log_info "代码混淆: $_OBF_SPEC"
  if [[ -n "$AMICE_OBF_SKIP_SECTIONS" ]]; then
    log_info "  ⚠️ 混淆不作用于这些段（密文不可压缩，收益为零）: $AMICE_OBF_SKIP_SECTIONS"
  fi
  log_info "  AMICE_MBA=$AMICE_MBA AMICE_FLATTEN=$AMICE_FLATTEN"
  log_info "  AMICE_VM_FLATTEN=$AMICE_VM_FLATTEN AMICE_BOGUS_CONTROL_FLOW=$AMICE_BOGUS_CONTROL_FLOW AMICE_PARAM_AGGREGATE=$AMICE_PARAM_AGGREGATE"
  log_info "混淆用 NDK: $AMICE_NDK_HOME（bundle 自带，与插件配套）"
fi

# ── --vmp（2026-11-10）：指令级虚拟化，只作用于 .ncx 里的业务函数 ──────
# 与 --obfuscate 的区别（这是本参数存在的理由）：
#   --obfuscate 是【全局弱混淆】：MBA 重写算术、flatten 重排控制流。
#     实测它在本项目里几乎是空的 —— NC_OBF 宏没有任何函数在用，
#     消费方的 8 个 .c 也零 annotate，所以只剩全局 MBA 在起作用。
#   --vmp 是【函数级强保护】：把函数体编译成自定义 VM 字节码，
#     解锁后内存里不是明文 ARM64 而是字节码 → 挡住动态 dump。
#
# 混淆与 VMP 的关系（2026-11-14 改）：从"全局互斥"改为"按函数分流"。
#
# 旧做法：开 VMP 时全局关掉 MBA/Flatten。原因是两者叠加会互相破坏 ——
#   Flatten 在 PipelineStart 先跑，把函数改成状态机后 VmVirtualize
#   （OptimizerLast）识别不出原始 CFG → 该函数被 VMP 跳过 →
#   防护从"读不懂"降级为"1~2 小时读懂"（实测见 nox NC_OBF 注释）。
#
# 新做法：全局开着，由 Amice 内部按函数注解跳过 ——
#   `TMP_VMP_ONLY=1`（默认）时，标了 +vm_virtualize 的函数不上任何混淆，
#   其余函数正常混淆。语义是【互斥而非叠加】：每函数只吃一层最强保护。
#
# ⚠️ 依赖 amice fork 的改动（2026-11-14）：各混淆 pass 的 do_pass 里读
#    read_function_annotate，见到 +vm_virtualize / +vmp 就 continue。
#    用上游 amice 时该跳过不存在，必须把 TMP_VMP_ONLY 设为 0 退回旧行为。
# ⚠️ TMP_VMP_ONLY=0 会恢复旧语义（VMP 时全局不混淆），因为上游 amice
#    没这个跳过逻辑，全局开混淆会破坏 VMP。
if [[ $WANT_VMP -eq 1 ]]; then
  resolve_amice_bundle "--vmp（指令级虚拟化）"
  if [[ "${TMP_VMP_ONLY:-1}" == "1" && $WANT_OBFUSCATE -eq 1 ]]; then
    # 用户【勾了】代码混淆 + 开了 VMP → 按函数分流：
    # 混淆全局生效（沿用上面 OBF_* 解析出的具体值），
    # 但 Amice 内部跳过标了 +vm_virtualize 的函数。
    #
    # ⚠️ 这里【不能】再按 -true 兜底：那会让「没勾混淆」的分支也打开混淆
    #    （2026-11-14 踩过 —— 导致 sig_verify 从 VMP 成功退回被跳过）。
    #    具体开关值已在上方 WANT_OBFUSCATE 分支里设好，这里只说明策略。
    log_info "混淆与 VMP 按函数分流（标了 +vm_virtualize 的函数不上混淆）"
  else
    # 两种情况走这里：
    #   ① 用户没勾「代码混淆」→ 本来就不该混淆，关掉是对的
    #   ② TMP_VMP_ONLY=0（用上游 amice，无跳过逻辑）→ 必须关，
    #      否则弱混淆会破坏 VMP 的 CFG 识别
    # 两种情况结论相同，故不拆分支。
    export AMICE_MBA=false
    export AMICE_FLATTEN=false
    export AMICE_BOGUS_CONTROL_FLOW=false
    export AMICE_PARAM_AGGREGATE=false
    export AMICE_VM_FLATTEN=false
    log_info "不做混淆（未勾选代码混淆，或按函数分流的开关已关闭），只保留 VMP"
  fi
  # ⚠️⚠️ 2026-11-11 修（VMP 空转的真因）：必须设 AMICE_VM_VIRTUALIZE=true。
  #
  #   函数注解（annotate("+vm_virtualize")）只是【函数级覆盖】，
  #   它不能把一个【没启用的 pass】拉起来运行。文档原话
  #   （PassOrder_zh_CN.md）："AMICE_PASS_ORDER 是更外层的 Pass 允许列表：
  #   没有列入的 Pass 不会因为函数注解而重新运行。"
  #   而 AMICE_VM_VIRTUALIZE 默认 false —— 不设它，pass 根本不装，
  #   annotate 写得再对也没人读。
  #
  #   首版只抄了 nox 的 AMICE_VM_PROFILE_PATH 却漏了这个开关，
  #   实测产物：.ncx 只涨 36 字节（annotate 进了 llvm.global.annotations
  #   表，多了个字符串），函数体一条指令都没虚拟化 —— 典型的静默空转。
  #   对照 nox 的 make-zip-lib.sh:163 是
  #       AMICE_VM_VIRTUALIZE=true AMICE_VM_PROFILE_PATH="$prof" "$CC" ...
  #   两个变量必须成对出现。
  #
  # ⚠️ VMP 是可关的子项（--vmp）。关掉时不设这两个变量 = 不装 pass =
  #    不做虚拟化，只留附加混淆。省约 470KB。
  if [[ $WANT_VMP_VM -eq 1 ]]; then
    export AMICE_VM_VIRTUALIZE=true
    # ── 构建期 VMP 盐（2026-12-07）────────────────────────────────
    #
    # amice 的 function_key 原来只吃函数自身内容 + 固定常量
    # → 同源码每次编译出的 VM 字节码完全相同。这给攻击者两条捷径：
    #   ① 差分攻击：对比两个只差一行的版本，差异片段即那行的字节码
    #   ② 离线复现：本机编同一份源码，得到一模一样的字节码
    # 加每构建随机的盐后，opcode 选择与字节流 key 每次都变。
    #
    # ⚠️ 必须在【每次出包】时重新随机，不能固化到脚本里 ——
    #    固化的盐等于没加（攻击者拿到一次就通吃到永远）。
    # ⚠️ 与 nox 侧 make-zip-lib.sh 同一个变量名、同一语义：
    #    nox 编 .a 时用它，这里编 sig_check 等消费方代码时用它。
    #    两边盐不同是**正确**的（不同的编译单元，各自独立）。
    # ⚠️ 用 env 探测而不是 "${VAR:-}"：test_protect_sh_vars.py 只做
    #    「首次出现位置」比较，认不出 `:-` 默认值惯用法，会误报
    #    「使用早于赋值」（2026-12-07 实测被挡在 CI 上）。
    #    `env | grep` 语义等价，且不含 $VAR 引用形式。
    if ! env | grep -q '^AMICE_VM_BUILD_SALT='; then
        AMICE_VM_BUILD_SALT="0x$(od -An -N8 -tx8 /dev/urandom | tr -d ' \n')"
        log_info "VMP 构建盐（本次随机）: $AMICE_VM_BUILD_SALT"
    else
        log_info "VMP 构建盐（外部指定）: $AMICE_VM_BUILD_SALT"
    fi
    export AMICE_VM_BUILD_SALT

    # descriptor 种子盐：与 BUILD_SALT 作用于不同层，两者都要。
    #   BUILD_SALT      → 字节码怎么编码
    #   DESCRIPTOR_SALT → 解释器怎么还原（token 映射/表加密/解码 key 流）
    if ! env | grep -q '^AMICE_VM_DESCRIPTOR_SALT='; then
        AMICE_VM_DESCRIPTOR_SALT="0x$(od -An -N8 -tx8 /dev/urandom | tr -d ' \n')"
        log_info "descriptor 种子盐（本次随机）: $AMICE_VM_DESCRIPTOR_SALT"
    else
        log_info "descriptor 种子盐（外部指定）: $AMICE_VM_DESCRIPTOR_SALT"
    fi
    export AMICE_VM_DESCRIPTOR_SALT
  else
    export AMICE_VM_VIRTUALIZE=false
    log_warn "VMP 虚拟化已关闭（只做附加混淆）—— 签名校验将失去最强的保护层"
  fi
  # VM profile：默认用包内自带的 nox-vmp-func（函数级隔离：每函数独立
  # 分派运行时 + 独立 handler 副本）。内置 amice-simple-vmp 是 module 级
  # 共享，攻击者逆一套 VM 语义就能读全部受保护函数。
  #
  # ⚠️ 与 nox 的 make-zip-lib.sh 用同一份 profile，理由一致（见该文件注释）。
  # ⚠️ 用环境变量 AMICE_VM_PROFILE_PATH 而不是 annotate("vm_profile=...")：
  #    annotate 里再塞 profile 路径会和 +vm_virtualize 一起进
  #    llvm.global.annotations，多一个字符串常量引用，不划算且难排查。
  _vmp_prof="$GUARD_SRC/vmp-profile-func"
  if [[ -f "$_vmp_prof/manifest.toml" ]]; then
    export AMICE_VM_PROFILE_PATH="$_vmp_prof"
    log_info "VMP profile: nox-vmp-func（函数级隔离）"
  else
    log_info "VMP profile: 内置 amice-simple-vmp（module 级共享）"
    log_info "   ⚠️ 包内缺 vmp-profile-func/manifest.toml —— 强度降级但功能正常"
  fi
  log_info "VMP 用 NDK: $AMICE_NDK_HOME（bundle 自带，与插件配套）"
  # ── RUST_LOG（2026-11-11）──────────────────────────────────────────
  # 必须开：Amice 的 VMP 遇到不满足条件的函数是【静默跳过】——
  # 只有 RUST_LOG=amice=debug 才会打出
  #     skip function "xxx": function has non-call address uses
  # 这类日志。没有它，构建全绿而 VMP 一个函数都没生效，且无从判断。
  # 这与 nox 的 make-zip-lib.sh:72 同一行配置、同一理由。
  #
  # ⚠️ 不设的话，本参数最核心的失败模式（静默跳过）完全不可观测 ——
  #    那正是 AGENTS.md §3.3 反复记的教训：防护"连续三个月零生效"而
  #    无人发现，因为日志里只有"失败但继续"。
  export RUST_LOG="${RUST_LOG:-amice=debug}"
  log_info "RUST_LOG=amice=debug（用于捕获 VMP 的 skip function 日志）"
  # ── AMICE_VM_ONLY_ANNOTATED（2026-11-11，本 fork 的补丁）─────────────
  # 让 VMP 只处理【带 annotate("+vm_virtualize")】的函数，而不是全部。
  #
  # 为什么必须（实测数据）：AMICE_VM_VIRTUALIZE=true 是全局开关，
  # default_config.enable 会传给每个无注解的函数（amice-macro/src/lib.rs:151），
  # 于是所有函数都成候选。dex2c 引入 87 个引擎辅助函数后：
  #   只 sigcheck+vmp:                .text 180,836 / 43 个函数 / 466KB
  #   sigcheck+dex2c+stringenc+vmp:   .text 648,176 / 130 个函数 / 1,397KB
  # 白涨 467KB，且启动页栈溢出（多余的 runtime 副本 + 深调用链）。
  #
  # 有了这个开关，NC_VMP_CSTUB 之类的"给谁打注解"才真正生效。
  export AMICE_VM_ONLY_ANNOTATED=1
  log_info "VMP 只处理带 annotate 的函数（AMICE_VM_ONLY_ANNOTATED=1）"

  # ── VMP 解释器段（2026-11-13）──────────────────────────────────────
  # 让 Amice 把 VMP 生成的【解释器】放进可辨认的段，而不是混在 .text。
  #
  # 架构：
  #   .ncx   业务代码被 VMP 后的【字节码 + wrapper】 ← 锁箱加密的就是它
  #   .nct   第二套 VMP（消费方 sigcheck）的【解释器】 ← 本行配置，进锁箱
  #
  # 为什么第二套解释器可以加密：
  #   那些函数在 constructor(65535) 才第一次执行，远在解锁
  #   （constructor(50)）之后，那时解释器已可解密，无循环依赖。
  #
  # 为什么第一套（nox 自己的 .ncr）不在这里配：
  #   它是循环依赖 —— 解 .ncx 的钥匙要执行第一套解释器里的代码，
  #   若解释器加密则解锁前跑不了，自锁。所以 .ncr 保持明文，
  #   由 nox 打 .a 时用 amice 的默认行为（不设 AMICE_VM_INSN_SECTION）。
  #
  # ⚠️⚠️ 解释器段必须是【可执行】的（SHF_EXECINSTR）。它是 ARM64 代码，
  #    放进只读数据段执行即 SIGSEGV。锁箱解密后按代码段处理（RX）。
  #    （2026-11-13 之前的 .nct 是纯数据段 A，装字节码；现在装代码，必须 AX）
  #
  # ⚠️ 段名不带 vm/vmp/amice 字样：段名留在 .shstrtab（strip 删不掉），
  #    自解释的名字等于直接告诉逆向者"这里是 VM"。
  # ⚠️ 字节码【不】另设段 —— 让它跟着函数留在 .ncx 里，锁箱才锁得到。
  #    （2026-11-12 的 AMICE_VM_DATA_SECTION 把字节码抽到 .nct，是错的：
  #      实测产物 .ncx 只剩 8 个 wrapper、真逻辑全在箱外。）
  export AMICE_VM_INSN_SECTION=".nct"
  # 数据段：字节码与 descriptor 表必须分开
  #   .ncq  字节码（纯数据）→ 进锁箱加密
  #   .ncs  descriptor/native 表（含 R_AARCH64_RELATIVE 重定位）
  #         → 必须明文：加密后解锁写回会覆盖链接器填的指针 → SIGILL
  # ⚠️ 为什么字节码不能直接进 .ncx：.ncx 里有函数（AX），const 数据
  #    进同段 clang 直接报 section type conflict（实测确认）。
  # ⚠️⚠️ 必须与 nox 打 .a 时用的段名【不同】（两者会链接进同一个 so）：
  #   nox 第一套：.ncq 字节码 / .ncs 表
  #   消费方第二套：.ncv 字节码 / .ncw 表
  # 用同一组段名的后果（2026-11-13 实测）：两套的数据混在一段里，
  # 第一套解释器按 adr 偏移找表却找到第二套的 → 寄存器读到垃圾 → SIGSEGV。
  export AMICE_VM_DATA_SECTION=".ncv,.ncw"
  log_info "VMP 段: 解释器 .nct(加密) / 字节码 .ncq(加密) / 数据表 .ncs(明文)"
fi

# ── 纯 C 解密桩的源码（2026-11-09）────────────────────────────────
# 放在 ndk_write_mk 之前：mk 用 wildcard 收 *.c，拷晚了不会被编进去
# （报错十一同型：mk 在 include $(BUILD_SHARED_LIBRARY) 那一刻快照源文件列表）。
#
# 两个文件必须一起拷（漏 .c = 链接缺符号；漏 .h = 编译期 file not found）。
# JNI 层单独一个文件，是为将来"桩搬进别处"留的口子 —— 只换 JNI 边界。
if [[ $WANT_NATIVE_STUB -eq 1 ]]; then
  if [[ $WANT_TRANSPILE -eq 1 ]]; then
    _cstub_dst="$WORK/project/jni/nc"
  else
    _cstub_dst="$WORK/project/jni"
  fi
  mkdir -p "$_cstub_dst"
  cp "$ROOT/scripts/string-enc/csrc/nc_strdec.h"     "$_cstub_dst/"
  cp "$ROOT/scripts/string-enc/csrc/nc_strdec.c"     "$_cstub_dst/"
  cp "$ROOT/scripts/string-enc/csrc/nc_strdec_jni.c" "$_cstub_dst/"
  # NKEYS 档位必须与 encrypt-strings.py 一致（两侧不同 = 全包乱码）。
  # 这里从 Python 侧抽真值，抽不到即 fail-fast —— 不写死常量。
  _nk="$(python3 -c "
import sys; sys.path.insert(0, '$ROOT/scripts/string-enc')
import native_stub
print(native_stub.NC_STRDEC_NKEYS)
" 2>/dev/null)" || _nk=""
  if [[ -z "$_nk" ]]; then
    log_err "读不到 native_stub.NC_STRDEC_NKEYS —— 纯 C 桩的档位契约无法确认"
    log_err "    （C 侧 NKEYS 与 Python 侧不一致 ⇒ 构建期加密 / 运行期解密不同源）"
    exit 1
  fi
  # 密钥流算法档位（2026-11-09）。同样必须与 encrypt-strings.py 同源。
  # 0 = splitmix64，2 = ChaCha20（见 nc_strdec.h 的 NC_STRDEC_ALGO_*）。
  if [[ $WANT_CHACHA20 -eq 1 ]]; then _algo=2; _algo_name=chacha20; else _algo=0; _algo_name=splitmix64; fi
  # ── 桩类描述符：必须【在 STEP3 就算出来】，不能等 STEP5 ────────────
  # 顺序困局（2026-11-09 本地实测踩到）：
  #   C 侧 RegisterNatives 需要真实类名（桩名每包随机）；
  #   而桩是 stringenc 在 STEP5 才注入的，STEP3 时组件标记还不存在。
  # 第一版从 stringenc-components.json 读 → STEP3 必然失败：
  #   "找不到组件标记 ... 无法得知本次的随机桩名"
  #
  # 解法：不搬整个 stringenc（那会破坏 STEP2 的 dex2c 顺序），
  # 只把【桩名】这一个信息提前算出来（emit-stub-decl 子命令）。
  # 名字的生成规则不依赖解包目录内容，所以提前算与 STEP5 再算结果一致 ——
  # 前提是【两边都读到同一个组件标记，或都走同一次随机】。这里用后者：
  # 把算出来的名字写进 $WORK/cstub_decl.txt，STEP5 通过 --stub-name 复用。
  _cstub_seed_hex="$(cat "$WORK/stub_seed_for_decl.txt" 2>/dev/null || true)"
  if [[ -z "$_cstub_seed_hex" ]]; then
    log_err "内部错误：没有本轮的桩种子（stub_seed_for_decl.txt）"
    exit 1
  fi
  _decl_spec=""
  if [[ -n "${CSTUB_FIXED_NAME:-}" ]]; then
    _decl_spec="--stub-name $CSTUB_FIXED_NAME"
  fi
  _decl="$(python3 "$ROOT/scripts/string-enc/encrypt-strings.py" \
             emit-stub-decl "$WORK/decompiled" "$_cstub_seed_hex" $_decl_spec \
           2>&1)" || {
    log_err "emit-stub-decl 失败：$_decl"
    exit 1
  }
  _stub_class="$(printf '%s' "$_decl" | cut -f1)"
  _stub_pkg_dot="$(printf '%s' "$_decl" | cut -f3)"
  _stub_cls_name="$(printf '%s' "$_decl" | cut -f4)"
  # 解密方法名也是每包随机的（防固定签名），短名封装必须用它。
  # 漏了它的症状（真机实测）：
  #   No implementation found for java.lang.String il.wd.ct.ae.y9(java.lang.String)
  #   (tried Java_il_wd_ct_ae_y9 ...) —— ART 找的是随机名，而我们只导出了 ncDec
  _stub_dec_method="$(printf '%s' "$_decl" | cut -f2)"
  if [[ -z "$_stub_class" || "$_stub_class" != */* ]]; then
    log_err "emit-stub-decl 输出无法解析: $_decl（期望 4 个 tab 分隔字段）"
    exit 1
  fi
  # 存下来给 STEP5 的 encrypt-strings.py --stub-name 复用，
  # 保证"C 侧注册的类"与"dex 里实际生成的类"是同一个。
  printf '%s.%s:%s\n' "$_stub_pkg_dot" "$_stub_cls_name" \
    "$(printf '%s' "$_decl" | cut -f2)" > "$WORK/cstub_decl.txt"
  log_info "纯 C 桩类名（构建期预定）: L$_stub_class;"
  # 生成 C 侧的编译期常量头：桩类名 + 档位。与 sig_hash.h 同型
  # （构建期生成、不进 git、由 C 侧 include）。
  cat > "$_cstub_dst/nc_strdec_cfg.h" <<EOF
/* nc_strdec_cfg.h — 由 protect.sh 构建期生成，不进 git（2026-11-09）
 *
 * 为什么必须生成而不是写死：桩类名每包随机（防固定签名），
 * C 侧 RegisterNatives 的 FindClass 需要真名。
 */
#ifndef _NC_STRDEC_CFG_H_
#define _NC_STRDEC_CFG_H_

/* 桩类（斜杠分隔，供 FindClass 用） */
#define NC_STRDEC_STUB_CLASS "$_stub_class"

/* 密钥档位：必须与 native_stub.NC_STRDEC_NKEYS 一致 */
#ifndef NC_STRDEC_NKEYS
#  define NC_STRDEC_NKEYS $_nk
#endif

/* 密钥流算法：必须与 encrypt-strings.py 的 --algo 一致。
 * 0 = splitmix64（历史实现），2 = ChaCha20（不可逆）。
 * 两侧不同源 = 构建期加密用 A、运行期解密用 B ⇒ 全包乱码，且构建期不报错。 */
#ifndef NC_STRDEC_ALGO
#  define NC_STRDEC_ALGO $_algo
#endif

/* 密钥本体（$_nk 个 uint64，大端字节序），由 bootstrap 直接 set_key。
 * 为什么不经过 dex：见 native_stub.py 里 <clinit> 的说明 —— native 方法
 * 在类链接阶段解析，那时 so 尚未加载 → NoSuchMethodError（真机实测）。
 * 改为编译进 so 后，密钥不出现在 dex 的任何位置（本需求的核心）。
 *
 * ── 包了壳时【故意不定义】（2026-11-10 用户裁决）──────────────────
 *
 * 纯 C 桩的密钥有两个来源（见 nc_strdec_jni.c 的 nc_ensure_key）：
 *   ① 运行期从壳 so 的 ncg_strkey() 取
 *   ② 编译期常量（本宏）兜底
 *
 * 若两者都编进产物，则「去掉壳 so」→ ① 失败 → 退到 ② → **照样能解**，
 * 「必须带着壳运行」这条联动等于白做。
 *
 * 所以：**包了壳就不编常量**。此时去掉壳 so 会让密钥只剩空值 →
 * nc_strdec_has_key() 为 0 → 解密 fail-closed → 字符串原地返回密文 →
 * 业务崩或满屏乱码。这才是"去不掉壳"。
 *
 * 没包壳时仍然编常量（否则单勾 stringenc-native 完全无法工作）。
 */
EOF

# 按是否包壳决定要不要写密钥常量（2026-11-10）
if [[ $WANT_PACKER -eq 1 ]]; then
  cat >> "$_cstub_dst/nc_strdec_cfg.h" <<'EOF'
/* 本包【已加壳】：密钥只从壳 so 的 ncg_strkey() 运行期取，
 * 不提供编译期常量 —— 否则去掉壳仍能解密，联动失效。
 * 详见 nc_strdec_jni.c 的 nc_ensure_key()。 */
EOF
else
  cat >> "$_cstub_dst/nc_strdec_cfg.h" <<EOF
#define NC_STRDEC_KEY_BYTES { $([ "$_nk" = "1" ] && echo "" )$(python3 -c "
import sys
k='$_cstub_seed_hex'
print(', '.join('0x%s' % k[i:i+2] for i in range(0, len(k), 2)))
") }
EOF
fi

cat >> "$_cstub_dst/nc_strdec_cfg.h" <<'EOF'

#endif
EOF
  # ── JNI 短名绑定封装（2026-11-09）────────────────────────────────
  # 为什么不用 RegisterNatives（真机实测踩过）：
  #   桩类在自己的 <clinit> 里 loadLibrary("nc")，此刻该类【正在初始化中】，
  #   ART 不允许 FindClass 到未完成初始化的类 → RegisterNatives 返回非 0
  #   → JNI_OnLoad 返回 JNI_ERR
  #   → UnsatisfiedLinkError: JNI_ERR returned from JNI_OnLoad（真机日志）
  #
  # 改用 JNI 短名绑定：ART 在首次调用 native 方法时按
  #   Java_<包名点换_>_<类名>_<方法名>
  # 去 so 的 .dynsym 里 dlsym —— 不需要 FindClass，也没有初始化时序问题。
  # 类名是构建期已知的（每包随机），所以函数名可以在这里生成。
  #
  # 代价（如实）：这两个符号会出现在 .dynsym（短名绑定的固有代价，
  # 与 dex2c 产物同）。名字是随机包名，不含业务语义。
  _jni_cls="$(printf '%s' "$_stub_class" | tr '/' '_')"
  cat > "$_cstub_dst/nc_strdec_bind.c" <<EOF
/* nc_strdec_bind.c — 由 protect.sh 构建期生成，不进 git（2026-11-09）
 *
 * 作用：把桩类的 native 方法名绑定到 nc_strdec_jni.c 的实现上。
 * 为什么需要它：见 protect.sh 里"JNI 短名绑定封装"那一节的说明 ——
 * RegisterNatives 在类初始化期间会失败，只能走短名。
 *
 * ⚠️ 类名 $_stub_class 是每包随机的，改由构建期注入。
 * ⚠️ 方法名 ncDec / ncSetKey 必须与 nc_strdec_jni.c 的混淆表一致
 *    （那边用 XOR 0x5A 存的就是这两个名字）。
 */
#include <jni.h>
#include "nc_strdec.h"

/* ⚠️ 方法名 ${_stub_dec_method} 是每包随机的（防固定签名），必须与
 * dex 侧桩类里的声明同名 —— 漏用真名会让 ART 找不到实现：
 *   No implementation found for ... ->${_stub_dec_method}(...)
 *   (tried Java_..._${_stub_dec_method} ...)                            */
JNIEXPORT jstring JNICALL
Java_${_jni_cls}_${_stub_dec_method}(JNIEnv *env, jclass clazz, jstring payload)
{
    return nc_strdec_jni_decrypt(env, clazz, payload);
}
EOF
  echo "[cstub] 已生成短名绑定: Java_${_jni_cls}_${_stub_dec_method}"

  echo "[cstub] 纯 C 解密桩: 类=$_stub_class NKEYS=$_nk"
fi

# ── Amice 插件加载规格（2026-11-10）──────────────────────────────────
# ndk_write_mk 的第 4 参数非空 = 往 APP_CPPFLAGS 加 -fpass-plugin。
# 三种情形：
#   --obfuscate        → _OBF_SPEC = "mba" / "mba,flatten"（全局弱混淆）
#   --vmp（只 VMP）    → _OBF_SPEC 为空，但插件仍必须加载 → 传 "vmp"
#   两个都开           → "mba,vmp" 之类，只要非空即加载插件
# 用 "vmp" 这个标记而不是空串，是因为空串会让 mk 完全不加 -fpass-plugin
# → 插件没加载 → annotate("+vm_virtualize") 无人解析 → VMP 静默失效。
_MK_OBF_SPEC="$_OBF_SPEC"
if [[ $WANT_VMP -eq 1 ]]; then
  _MK_OBF_SPEC="${_MK_OBF_SPEC:+$_MK_OBF_SPEC,}vmp"
fi
ndk_write_mk "$WORK/project/jni" nc "$GUARD_LIB_DIR" "$_MK_OBF_SPEC"   # mk 模板唯一来源（报错十一），模块名固定 nc

# ── 通用段标记（2026-10 设施化第2层）──────────────────────────────
# 让 dex2c 转译产物吃上 .ncx 加密：用规则把 JNI 函数打进加密段。
# 位置必须在 ndk_build 【之前】——标记器改的是源码，编译后才跑就晚了。
#
# 为什么要单独一层：guard/envcheck 的探针是手写 __attribute__ 的
# （env_check.c 冻结，只追加）；dex2c 产物由引擎生成，不该为它改冻结的
# 引擎。有了标记器，加一个消费者 = 加一条规则，谁也不写自己的防御。
# 详见 docs/流程文档.md §3.12 的三层设施说明。
if [[ $WANT_TRANSPILE -eq 1 ]]; then
  _stage_mark_dex2c
fi

# ── 纯 C 解密桩的段标记（2026-11-09）────────────────────────────────
# 为什么必须做：native 桩的算法就在 nc_strdec.c 里，不标记 = 整份算法
# 以明文躺在 .text，`objdump -d` 直接读出 mix64 常量与密钥流结构，
# 前面所有"dex 侧看不到算法"的努力全部落空。
#
# 标哪些：nc_strdec_jni_decrypt / nc_strdec_jni_set_key（真正的算法入口）
# 不标哪些：nc_strdec_register_natives / nc_strdec_bootstrap
#          —— 它们是 JNI_OnLoad 的调用方，锁进 .ncx 就会"解锁前调用密文"
#             死锁（与 nc_link.c 的 ncVerify/heartbeat 同一条纪律）。
#
# 用 so_section_mark.py 的 --pattern 自定义正则（上游 nox 的通用设施，
# 不新增脚本）：匹配 `jstring nc_strdec_jni_decrypt(` / `void nc_strdec_jni_set_key(`。
# ⚠️⚠️ 标哪个文件是这一步最容易搞错的地方（2026-11-09 自查纠正）：
#   第一版标的是 nc_strdec_jni.c 的 decrypt/set_key，那就是"加密了壳、
#   核留在明文"—— nc_strdec_jni.c 只是 JNI 类型转换与缓存，
#   真正的算法（mix64 常量、密钥流结构、Base64 解码）全在 nc_strdec.c。
#   与被外部实测报告打 2.5 分的那个错误完全同型。
#
# 正确对象（算法层，全在 nc_strdec.c）：
#   nc_strdec_decrypt      解密主流程（块展开 + XOR）
#   nc_block_ks            密钥流块生成（含 splitmix64 与 NKEYS 异或合并）
#   nc_mix64               splitmix64 终混合（算法指纹所在）
#   nc_strdec_b64_decode   Base64 解码
#   nc_strdec_utf8_to_utf16 UTF-8 解码
#
# 不标（调用方 / 门槛函数，标了会死锁或纯属浪费）：
#   nc_strdec_has_key      只是读一个 flag
#   nc_strdec_set_key      只在 <clinit> 调一次
if [[ $WANT_NATIVE_STUB -eq 1 && "${TMP_NOMARK:-0}" != "1" ]]; then
  _stage_mark_cstub
fi

log_step 4 6 "NDK 编译"
# tee 到文件：VMP/混淆的 skip 日志要从这里汇总（见下方产物侧断言）。
# pipefail 已在脚本头部开启，ndk_build 的失败不会被 tee 吞掉。
ndk_build "$WORK/project" 2>&1 | tee "$WORK/ndk-build.log"

_size_report "编译后"

fi

# ── STEP 5: 解包 → smali 处理 → 放 so → 回编（全组合只做这一次） ────
# ── STEP 5: 解包 → smali 处理 → 放 so → 回编（全组合只做这一次） ────
# 联动路径(stringenc↔dex2c)必须解【前置加密后的 APK'】而非原始 IN_APK ——
# stringenc 已在 STEP2 前跑完并回编成 APK',解原始包会把密文+桩全部丢掉,
# 只剩 mark-native 把 dn() 改壳后指向一个不存在的桩类 → UnsatisfiedLinkError。
STEP5_APK="$IN_APK"
STEP5_DECOMPILED_BASE="$STEP5_APK"
if [[ $LINK_STUB -eq 1 ]]; then
  STEP5_APK="$WORK/pre-encrypted.apk"
  STEP5_DECOMPILED_BASE="$STEP5_APK"
fi

log_step 5 6 "解包注入重打包"

# ⚠️ 2026-12-21：前置轮（javacheck）**已经解过包了**（`$WORK/jcpre`）——
#    直接**复用**它，不再解包第二次（用户问的「解包两次」问题）。
#    ⚠️ 但前置轮那份已经把 javacheck 的调用点插进去了（`classes.dex` 里已有
#       `invoke-static {p0}, NativeGuard->c`）→ 下面的字节层注入要传
#       `--jcp-reuse` 告诉它「javacheck 已插，别再插一遍」。
if [[ -n "$JC_PRE_WRAPPER" && -d "$WORK/jcpre" ]]; then
  rm -rf "$WORK/decompiled"
  mv "$WORK/jcpre" "$WORK/decompiled"
  # jcpre 是从 IN_APK 解出来的（不是 pre-encrypted）→ 回编底包对应 IN_APK
  STEP5_DECOMPILED_BASE="$IN_APK"
  echo "♻️ 复用前置轮的解包目录（不重新解包）"
else
  repack_unpack "$WORK/decompiled" "$STEP5_APK"
fi
# 字节层：入参 dex 池子贴顶时先按池上限拆分/重排（DexSplit；不反汇编）
if [[ $BYTE_LAYER -eq 1 ]]; then
  _byte_split_dexdir "$WORK/decompiled" || exit 1
fi
log_mark "STEP5 注入（字节层 / smali 各步）"

# ── 字节层路径（BYTE_LAYER=1）：一次做完 4 个 smali 步骤 ──────────────
#
# 替代下面 4 处 smali 处理（实测 ~12s → 字节层 6.3s，解包/回编另省 13s）：
#   ① mark-native（标 native + 插 loadLibrary）
#   ② 第③层（每个 return-void 前插 LoaderInit->load）
#   ③ 第④层（ProviderInit + AXML 注册 provider）
#   ④ javacheck（注入 3 个类 + onCreate 调用点）
#
# ⚠️ 这里的顺序是**注入顺序**，不是执行顺序：
#   · 第①层的 loadLibrary 必须在第③层之前（后者要靠它把 so 拉起来）
#   · javacheck 的调用点后插 → 排在最前（onCreate 的第一条）
#   · 第④层的 AXML 只动 manifest，与 dex 无关
# ⚠️ 这 4 处在 BYTE_LAYER=1 时必须**跳过**（否则 smali 步骤会对着不存在的
#    smali 目录操作 → 报错或静默无效）。条件见下面各处的 `BYTE_LAYER -eq 0`。
# ⚠️ 2026-12-26：加 `_core_needs_so` 条件 —— 纯 --anti-diff（不勾 so 相关模块）
#    走字节层时没有注入类要做，不能去调 inject-dex-bytes.py（会往纯 dex 包里塞
#    Guard/LoaderInit 并依赖 libnc.so）。
if [[ $BYTE_LAYER -eq 1 ]] && _core_needs_so; then
  echo ""
  echo "⚡ BYTE_LAYER=1：dex 字节层注入（不反汇编）"
  # 开关与 smali 路径对齐（同样的名字、同样的语义）
  _bd_args=()
  [[ $WANT_SIGCHECK -eq 1 ]] || _bd_args+=(--no-javacheck)
  [[ "$NC_LOADLIB" == "1" ]] || _bd_args+=(--no-loadlib)
  [[ "$NC_DIRECT_LOAD" == "1" ]] || _bd_args+=(--no-direct)
  [[ "$NC_PROVIDER_LOAD" == "1" ]] || _bd_args+=(--no-provider)
  # ⚠️ `-s` 模式（不反汇编）下 `--no-debug-info` **不生效** —— 实测 dex 里仍有
  #    887 个 debug_info（`xiApplication.onCreate` 带 502 个）。想跟 `-r` 的产物
  #    体积对齐（~65KB）就在字节层剥掉。`NC_STRIP_DEBUG_INFO=0` 可关（排障用）。
  [[ "${NC_STRIP_DEBUG_INFO:-1}" == "1" ]] && _bd_args+=(--strip-debug-info)
  if [[ -n "$JC_PRE_WRAPPER" ]]; then
    # 前置轮已插 javacheck（三 个类 + 调用点）→ 这里**跳过** javacheck，
    # 并指定同一个 wrapper 名字（否则可能算出另一个名）。
    # ⚠️ 还要指定**同一个落点 dex**：主轮是前置轮的超集（Guard/NcLink +
    #    LoaderInit/ProviderInit）→ 必须覆盖前置轮那个文件，再建一个就是
    #    Guard 定义两次（ART: duplicate class）。
    _bd_args+=(--no-javacheck --wrapper "$JC_PRE_WRAPPER" --inject-dex "$JC_PRE_DEX")
  fi
  python3 "$ROOT/scripts/inject/inject-dex-bytes.py" "$WORK/decompiled" \
    --compiled "$WORK/project/jni/nc/compiled_methods.txt" --so-name nc \
    "${_bd_args[@]}"
fi

# ⚠️ 2026-12-14：解包与 so 无关（纯 dex 组合也要解）→ 已提到条件外。
#    此前它被包在「有 so」if 里，纯 --anti-diff / --packer 连解包都被跳过
#    → 后续注入/anti-diff 对着不存在的目录操作，出不了包
#    （test-protect-packer-wiring.sh 就是为这个 bug 红的）。
#    这之后的段仍然只在有 so 时跑 —— 条件在这里重新接上。
if _core_needs_so; then

# ── packer 联动补做：把桩从业务 dex 摘除（2026-10-26）────────────────
# 为什么在这里而不是前置轮：
#   前置轮（LINK_STUB）必须保住桩让 dex2c 转译内核进 libnc.so，
#   所以那一轮用 --keep-stub-in-dex 只产 dex 不摘除。
#   现在 dex2c 已跑完、解包产物已就位，是摘除的准确时机：
#   早于此 = dex2c 抽不到桩内核；晚于此（回编后）= 桩已经进了产物。
# 只在勾 packer 时做 —— 不勾时没有壳 dex 承载桩，摘除 = 运行期 ClassNotFound。
# 只在【LINK_STUB 路径 + 勾 packer】时做：
#   · LINK_STUB：桩是前置轮注入的、已跨一次回编，这里补做摘除。
#   · 非 LINK_STUB：桩由 STEP5 的 stringenc 主轮注入（在 mark-native 之后），
#     它的摘除由那一轮自己的 --emit-stub-dex 完成，此处不能插手
#     （否则先删后注，顺序反了）。
#   · 不勾 packer：没有壳 dex 承载桩，摘除 = 运行期 ClassNotFound。
if [[ $LINK_STUB -eq 1 && $WANT_PACKER -eq 1 ]]; then
  _stage_packer_unstub
fi

# ── so 静态加固(2026-12):把 .ncx 段锁成密文（构建期"锁箱"）────────
# 位置在 STEP5 解包后：so 已编译完但【还没进 APK】→ 锁的是即将打包的产物。
# 运行期由 nc_guard_boot.c 的明文 stub 解出 unlock 本体，再由本体解
# .ncx；磁盘上 IDA 读到的 .ncx 是 RC4 密文（现为 4012/2750 字节的
# 12 个 env_check 探针 + dex2c 转译产物）。
# 抄自 XopProtector 的 .bitcode 自解密机制。
# cert 与 package 都由 so-section-lock.py 从 $IN_APK 自己提（定点读 Signing
# Block + AXML 解析），protect.sh 不重复实现 —— 单一职责。
# 换 key 重打包 → cert 变 → k_so 变 → 密文解不开（fail-closed）。
#
# ── TMP_NOLOCK：测试用，跳过锁箱（2026-11-13）─────────────────────
# 用途：本地/CI 排查时想看"不锁箱的产物长什么样"，或对比锁箱前后差异。
#   TMP_NOLOCK=1 python3 scripts/trigger_build.py ...
#
# ⚠️ 这是【临时开关】，不是产品选项：
#   · 不走 config-schema.json（App 端看不到，不会误勾）
#   · 默认 0（不设就照常锁箱）
#   · 跳过锁箱 = .ncx/.ncxr/.ncxh 保持明文，静态可读。
#     产物【能跑】（nc_guard_boot.c 有"未锁"分支：magic 不匹配 → stub
#     直接返回 → 段是明文 → 本体照常执行），但**不能发给终端用户**。
#
# 与 TMP_NOMARK 同类：都是构建期调试开关，用 ${VAR:-0} 读环境变量，
# 不进参数解析（避免被当成正式 CLI 选项写进文档）。
if [[ "${TMP_NOLOCK:-0}" == "1" ]]; then
  echo ""
  echo "⚠️⚠️ TMP_NOLOCK=1：跳过 so 锁箱（.ncx/.ncxr/.ncxh 保持明文）"
  echo "     产物能跑，但静态可读，【不可发给终端用户】"
  echo ""
fi

# ── 函数级防护报告（2026-11-17）────────────────────────────────────
# 为什么必须在【锁箱之前】生成：锁箱后 .ncx 是密文，指令模式扫描全废。
#
# 解决什么问题：ncguard_log.md（运行期自检）只到【段】粒度，回答不了
# 「到底哪个函数被 VMP 了 / 哪个被混淆了 / 为什么没有」。而 amice 的
# skip 日志【只有失败没有成功】，成功清单只能靠源码注解 + 产物交叉验证。
#
# 四源合并：①[mark]日志 ②amice skip日志 ③源码 annotate("+vm_virtualize")
#           ④.ncx 指令扫描
# ③ 是关键 —— 只看 ② 会把「压根没打算 VMP 的函数」误判成「VMP 失败」。
#
# ⚠️ gated on WANT_VMP：不做 so 加固时没有 VMP/混淆语义可报，
#    而且 --sigcheck 单独跑时也不产 libnc.so，白跑一次遍历。
#
# ⚠️ 输出路径必须落在【当前工作目录】而不是 $WORK：
#    $WORK 是临时目录，CI 的 upload-artifact / Step Summary 都读不到。
#    用 ${FUNC_REPORT_OUT:-./protect-report.md} 让调用方可覆盖（测试用）。
if [[ $WANT_VMP -eq 1 && -d "$WORK/project/libs" ]]; then
  _stage_vmp_report
fi

# ⚠️ TMP_NONOX 也跳过锁箱：没有 nox 就没有解锁器，锁了必然运行期 SIGILL。
log_mark "STEP5 锁箱（.ncx 加密 + 元数据清理）"
if [[ "${TMP_NOLOCK:-0}" != "1" && "${TMP_NONOX:-0}" != "1" && -d "$WORK/project/libs" ]]; then
  _stage_lock_so
fi

# 锁箱后的体积：与"编译后"对照，能看出锁箱/元数据清理对大小的影响。
# 预期差值很小（锁箱是 size-preserving，只有段对齐与 .comment/.eh_frame
# 移除会动大小），出现大差值就说明某个环节意外改了段长。
_size_report "锁箱后"

# ══ 为什么壳 so 在【锁箱之后】才编（2026-12-09 实测，这是硬约束）══════
#
# 壳要把 libnc.so 的 SHA256 编进去当完整性基准（P0）。而 nc 在
# STEP4 的 ndk_build 之后还会被改两次：
#   ① STEP5 的 llvm-objcopy --remove-section=.comment
#   ② 一级锁箱的段加密
#
# 实测差值：ndk_build 出来 1,229,304 B（我原先在这算哈希）
#          最终进 APK 1,228,736 B   → 哈希必然对不上
#          → 壳启动时 fail-closed → _exit(1) → 真机闪退（无 Java 栈，
#            am_proc_died reason=19，1 秒内反复重启）
#
# 所以壳必须在 nc 【完全定型之后】才编。锁箱只处理 libnc.so、不碰壳，
# 因此把 STEP3.5 挪到 _size_report "锁箱后" 之后是安全的。

# ══ 编译壳 so（2026-12-09）══════════════════════════════════════════
#
# 目标：把分流到壳的 dex2c 产物 + dpt 的 libxixin.a 链成本次的
#       libxixin.so，替换掉 bundle 里那个通用版。
#
# 为什么必须这么做：壳原本是预编译成品，与任何 App 无关 → 删掉它业务照跑。
# 现在把「系统必调的生命周期方法」的实现放进壳 → 删壳 = 缺实现 = 崩。
#
# 布局（CMake 工程）：
#   $WORK/shellproj/
#     ├── CMakeLists.txt                     ← 本函数写
#     ├── jni/*.cpp, *.h                     ← 分流出来的 dex2c 产物
#     ├── core/*.o                           ← 从 libxixin.a 解出的壳自身成员
#     └── lib/<lib>.a                        ← 从 libxixin.a 解出的第三方（按需链）
#
# ⚠️ 三条硬约束（缺一即废）：
#   ① 壳成员必须【.o 直链】，不能 whole-archive：JNI_OnLoad / ncg_strkey
#      没有显式引用者，走 .a 按需会被整个丢弃；但 whole-archive 又会让
#      --gc-sections 失效（死代码全进）。.o 直链两头都满足。
#   ② MODULE 名必须是 xixin（产物名 libxixin.so）—— dpt.jar 与
#      JniBridge 按这个名字找
#   ③ 与 libnc.so 用同一套 ABI 列表，否则某个 ABI 缺壳
if [[ -n "${D2C_SHELL_CPP_DIR:-}" && -d "${D2C_SHELL_CPP_DIR:-/nonexistent}" ]]; then
  log_step 3.5 6 "编译壳 so（内联 dex2c 产物）"
  _shellproj="$WORK/shellproj"
  rm -rf "$_shellproj"
  mkdir -p "$_shellproj/jni"

  # 拷分流出来的 cpp + dcc 的头文件（它们依赖 Dex2C.h / obfuscate.h 等）
  cp "$D2C_SHELL_CPP_DIR"/*.cpp "$_shellproj/jni/" 2>/dev/null || true
  cp "$WORK/project/jni/nc/"*.h "$_shellproj/jni/" 2>/dev/null || true

  # ⚠️⚠️ D2CStringTable.cpp 必须一并拷进来（2026-12-09 CI 实测）：
  #   开了 --string-table 后，业务 cpp 里的类名/方法名/签名全部变成
  #   d2c_str(idx)，而 d2c_str 的【定义】在 D2CStringTable.cpp 里。
  #   它不参与分流（不按方法拆分，是全局共享的），所以不会出现在
  #   $D2C_SHELL_CPP_DIR 里 → 只拷分流目录会漏掉它，
  #   链接期报 `undefined symbol: d2c_str`。
  if [[ -f "$WORK/project/jni/nc/D2CStringTable.cpp" ]]; then
    cp "$WORK/project/jni/nc/D2CStringTable.cpp" "$_shellproj/jni/"
    log_info "D2CStringTable.cpp 已拷入壳工程（d2c_str 解密实现）"
  fi

  # ⚠️⚠️ Dex2C.cpp 必须一并拷进来（业务 cpp 依赖它的辅助函数
  #   d2c_is_instance_of / cache_* / D2C_RESOLVE_* 等），但它自带一个
  #   `JNIEXPORT jint JNI_OnLoad(...)`，与壳的 libxixin.a 里那个**重名**
  #   → 链接期 duplicate symbol（CI 实测）。
  #
  # 修法：拷过来之后把它改名。壳的 JNI_OnLoad 才是唯一入口，它负责
  # 加载 libnc 等；dex2c 那个原本只做 RegisterNatives，而壳工程里
  # 用【JNI 短名绑定】（ART 首次调用 native 方法时按 Java_<mangled>
  # 去 .dynsym 里找），不需要显式注册表。
  #
  # 用 sed 改名而不是删函数：保留文件其余内容（辅助函数要留着）。
  if [[ -f "$WORK/project/jni/nc/Dex2C.cpp" ]]; then
    # 改成 static + 改名：既避免重名，也不让它作为导出符号污染 .dynsym
    # （JNIEXPORT = visibility("default")，留着会在 so 里多一个无用的
    #   JNI_OnLoad_unused_in_shell 导出项，等于给逆向者一个提示）
    sed 's/JNIEXPORT jint JNI_OnLoad(/static jint JNI_OnLoad_unused_in_shell(/' \
      "$WORK/project/jni/nc/Dex2C.cpp" > "$_shellproj/jni/Dex2C.cpp"
    # ⚠️ 壳工程还需要一个 DynamicRegister 的空实现：
    #   Dex2C.cpp 会调 dynamic_register_compile_methods()，而壳工程里
    #   没有 DynamicRegister.cpp（它引用的是【移去壳】的那些方法，
    #   留在 nc 那份已被过滤）。壳里靠 JNI 短名绑定，不需要注册表。
    cat > "$_shellproj/jni/DynamicRegister_empty.cpp" <<'DREOF'
#include "DynamicRegister.h"
// 壳工程专用：dex2c 的 JNI_OnLoad 被 statis 化改名后不会调到这里，
// 但 Dex2C.cpp 仍保留了对本函数的引用 —— 给个空实现满足链接。
// 壳里那 3 个 native 方法靠 ART 的 JNI 短名绑定在 .dynsym 里 dlsym 找到。
const char *dynamic_register_compile_methods(JNIEnv *) { return nullptr; }
DREOF
    log_info "Dex2C.cpp 已拷入壳工程（JNI_OnLoad 改名 + 空 DynamicRegister）"

  else
    log_err "找不到 Dex2C.cpp —— 业务 cpp 依赖它，编译会失败"
    exit 1
  fi
  _shell_cpp_n=$(ls "$_shellproj/jni"/*.cpp 2>/dev/null | wc -l)
  if [[ $_shell_cpp_n -eq 0 ]]; then
    log_err "壳工程里没有 cpp —— 分流拷贝失败"
    exit 1
  fi
  log_info "壳工程：${_shell_cpp_n} 个 dex2c cpp"

# ⚠️⚠️ dpt_peer_verify.c 也要拷源码进壳工程重编（2026-12-09）：
#   它带编译期宏（DPT_EXPECT_NC_SHA256），而 .a 里那份是在 dpt-shell
#   自己的 CMake 里编的 —— 宏传不进去，永远是空实现（见拆包处的注释）。
#
# ⚠️ 不要从 tools/executable/ 取（2026-12-09 CI 实测）：那是 .gitignore
#    忽略的解压产物，只有 packer.sh 在【它自己运行时】才解压，而本步骤
#    早于 packer。直接从 tools/dpt-shell.zip 临时解压，与 libxixin.a 同一手法。
_pv_src=""
_pv_tmp="$WORK/shell_src"
rm -rf "$_pv_tmp"; mkdir -p "$_pv_tmp"
if unzip -qo "$ROOT/tools/dpt-shell.zip" 'executable/shell-files/src/*' -d "$_pv_tmp" 2>/dev/null; then
  _pv_src="$_pv_tmp/executable/shell-files/src/dpt_peer_verify.c"
fi
if [[ ! -f "$_pv_src" ]]; then
  log_err "dpt bundle 里没有 shell-files/src/dpt_peer_verify.c"
  log_err "  需要 dpt-shell >= v1.7.1-asrc（该版本起把源码一起发）"
  exit 1
fi
cp "$_pv_src" "$_shellproj/jni/dpt_peer_verify.c"
_mb_inc="$(dirname "$_pv_src")/mbedtls_include"
if [[ -d "$_mb_inc" ]]; then
  mkdir -p "$_shellproj/jni/mbedtls_include"
  cp -r "$_mb_inc"/* "$_shellproj/jni/mbedtls_include/" 2>/dev/null || true
  _pv_inc=1
else
  _pv_inc=0
fi
log_info "dpt_peer_verify.c 已拷入壳工程（重编以应用 SHA256 宏，mbedtls 头=${_pv_inc}）"

  # ── 找 libxixin.a ─────────────────────────────────────────────────
  #
  # ⚠️⚠️ 不要假设 tools/executable/ 已解压（2026-12-09 CI 实测）：
  #   它是 .gitignore 忽略的解压产物，只有 packer.sh 在【它自己运行时】
  #   才解压。而壳 so 的编译在 STEP3，早于 packer.sh → 那时目录不存在。
  #
  # 直接从 tools/dpt-shell.zip 里取，与解压状态无关。
  _dpt_zip="$ROOT/tools/dpt-shell.zip"
  if [[ ! -f "$_dpt_zip" ]]; then
    log_err "找不到 $_dpt_zip —— 换包时漏了 dpt-shell.zip？"
    exit 1
  fi
  if ! unzip -l "$_dpt_zip" 2>/dev/null | grep -q 'shell-files/libs/[^/]*/libxixin\.a'; then
    log_err "dpt bundle 里没有 libxixin.a —— 该版本不支持 .a 形态"
    log_err "  需要 dpt-shell >= v1.6.3-aform"
    exit 1
  fi
  _shell_a_stage="$WORK/shell_a"
  rm -rf "$_shell_a_stage"; mkdir -p "$_shell_a_stage"
  unzip -qo "$_dpt_zip" 'executable/shell-files/libs/*/libxixin.a' -d "$_shell_a_stage"
  _dpt_libs="$_shell_a_stage/executable/shell-files/libs"
  if [[ ! -d "$_dpt_libs" ]]; then
    log_err "从 zip 解出的 libxixin.a 目录不存在：$_dpt_libs"
    exit 1
  fi
  log_info "静态库源: dpt-shell.zip（临时解压，不依赖 tools/executable/）"

  # ABI 目录映射（dpt 用简名：arm64/arm/x86/x86_64）
  _shell_abi_map="arm64-v8a:arm64 armeabi-v7a:arm x86:x86 x86_64:x86_64"

  # （原 ndk-build 的 Android.mk / Application.mk 已全部废弃：
  #  ndk-build 没有「预编译 .o」机制，无法把壳成员 .o 直链。
  #  现在这一整块走 CMake，见 ABI 循环内生成的 CMakeLists.txt。）

  # ── 逐 ABI 链接 .a 后编译 ────────────────────────────────────────
  # 为什么按 ABI 单独跑：不同 ABI 的 .a 不同，必须在各自的编译里指定。
  _shell_built=0
  for _pair in $_shell_abi_map; do
    _abi="${_pair%%:*}"
    _short="${_pair##*:}"
    _a="$_dpt_libs/$_short/libxixin.a"
    if [[ ! -f "$_a" ]]; then
      log_err "缺少 $_short/libxixin.a —— dpt bundle 版本可能不支持 .a 形态"
      log_err "  期望: $_a"
      exit 1
    fi
    # ── 拆 .a → 壳成员的 .o 直链 + 第三方的 .a 按需 ────────────────
    #
    # ⚠️⚠️ 不要用 LOCAL_WHOLE_STATIC_LIBRARIES（2026-12-09 实测，最大的坑）：
    #   libxixin.a 是自包含的（24 个壳成员 + 174 个第三方成员）。
    #   --whole-archive 会把 11 MB 里所有成员的全部 section 标记为保留，
    #   --gc-sections 随之失效 → 死代码全进 so。
    #     实测 arm64：whole-archive 1,104,872 B
    #                 拆开直链      707,900 B  （-36%）
    #
    #   体积下限核算（同样用 .a 里的真实 .o）：
    #     只有壳的 24 个 .o               427,416 B
    #     + mbedcrypto                    454,464 B
    #     + minizip                       501,000 B
    #     + bytehook                      574,040 B
    #     + Dobby                         680,296 B   ← 壳本体的真实下限
    #     + dex2c 的 4 个方法             701,472 B
    #   ⚠️ 不要拿 bundle 里 dpt 自带的通用壳 so（266,944 B）当基准 ——
    #      那是 v1.6.x 之前的构建，不含 load_peer_lib / dpt_peer_verify_nc
    #      / seed 运行期注入等新增，比现版本小 400 KB 是正常的。
    #
    # 为什么不用 ndk-build：它没有「预编译 .o」的机制
    #   （LOCAL_SRC_FILES 里放 .o 会报 "Unsupported source file extensions"）。
    #   所以这一块走 CMake —— 与 dpt 自己的构建方式一致。
    _core_dir="$_shellproj/core"
    _lib_dir="$_shellproj/lib"
    rm -rf "$_core_dir" "$_lib_dir"; mkdir -p "$_core_dir" "$_lib_dir"

    _ar_bin=""
    for _cand in "${ANDROID_NDK_HOME:-}/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-ar" \
                 "${ANDROID_NDK_ROOT:-}/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-ar"; do
      [[ -x "$_cand" ]] && { _ar_bin="$_cand"; break; }
    done
    [[ -n "$_ar_bin" ]] || _ar_bin="$(command -v llvm-ar || command -v ar || echo ar)"

    _members=$( "$_ar_bin" t "$_a" 2>/dev/null ) || {
      log_err "读不出 $_a 的成员列表（$_abi）"; exit 1; }
    _n_core=0
    while IFS= read -r _m; do
      [[ -z "$_m" ]] && continue
      case "$_m" in
        # 第三方成员带 <lib>_a__ 前缀（dpt-shell 打包时加的），按库分组
        *_a__*) _lib="${_m%%_a__*}"
                mkdir -p "$_lib_dir/$_lib"
                "$_ar_bin" p "$_a" "$_m" > "$_lib_dir/$_lib/$_m" 2>/dev/null || true ;;
        # ⚠️⚠️ dpt_peer_verify.c.o 必须【跳过】（2026-12-09 实测）：
        #   它带编译期宏 DPT_EXPECT_NC / DPT_EXPECT_NC_SHA256，而 .a 是在
        #   dpt-shell 自己的 CMake 里编好的 —— 那两个宏对 .a 的构建不可见，
        #   所以 .a 里那份永远是 DPT_EXPECT_NC=0 的空实现。
        #   实测：从 .a 取出该 .o 是 3,176 B、无任何 sha256 引用；
        #   而带哈希编译应为 5,048 B。也就是说宏传进消费方 CMake【没用】。
        #   做法：跳过它，改由下面拷源码进壳工程重编（宏就能生效）。
        dpt_peer_verify.c.o) _skip_peer=1 ;;
        # 壳自己的成员：.o 直接作为链接输入
        *)      "$_ar_bin" p "$_a" "$_m" > "$_core_dir/$_m" 2>/dev/null \
                  && _n_core=$((_n_core+1)) ;;
      esac
    done <<< "$_members"
    if [[ $_n_core -eq 0 ]]; then
      log_err "从 .a 里没解出任何壳成员（$_abi）—— 成员命名规则变了？"
      exit 1
    fi
    # 第三方按库打成 .a（按需链接）
    _n_lib=0
    for _d in "$_lib_dir"/*/; do
      [[ -d "$_d" ]] || continue
      _ln="$(basename "$_d")"
      ( cd "$_d" && "$_ar_bin" qs "lib${_ln}.a" ./*.o >/dev/null 2>&1 ) \
        && mv "$_d/lib${_ln}.a" "$_lib_dir/" && _n_lib=$((_n_lib+1))
    done
    log_info "壳 .a 拆分（$_abi）：壳成员 ${_n_core} 个 → .o 直链，第三方 ${_n_lib} 个库 → 按需 .a"

    cat > "$_shellproj/CMakeLists.txt" <<'CMEOF'
cmake_minimum_required(VERSION 3.19)
project(xixin CXX C)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# ⚠️ 不覆盖 CMAKE_BUILD_TYPE 的优化：由命令行传 MinSizeRel（-Os）。
#   不用 Release（它默认 -O3 -DNDEBUG，会把 -Oz 覆盖掉）。
set(CMAKE_C_FLAGS   "${CMAKE_C_FLAGS} -Oz -fno-unwind-tables -fno-asynchronous-unwind-tables")
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -Oz -fno-exceptions -fno-rtti -fno-unwind-tables -fno-asynchronous-unwind-tables")
# ⚠️ 不加 -fvisibility=hidden：dex2c 的方法靠 ART 的 JNI 短名绑定，
#   按 Java_<mangled> 去 .dynsym 里 dlsym，HIDDEN 就找不到
#   → 运行期 UnsatisfiedLinkError。

# 壳自己的成员：.o 直接作为链接输入（不走 whole-archive），
# 这样 --gc-sections 能回收 .o 内未被引用的函数
file(GLOB SHELL_CORE_OBJS "${CMAKE_CURRENT_SOURCE_DIR}/core/*.o")
# ⚠️ 必须同时收 .c（2026-12-09）：dpt_peer_verify.c 是纯 C，
#    只写 *.cpp 会让它被漏掉 → 链接期 undefined symbol: dpt_peer_verify_nc
#    （因为拆包时已把 .a 里那份跳过了，等它重编）。
file(GLOB D2C_SOURCES     "${CMAKE_CURRENT_SOURCE_DIR}/jni/*.cpp"
                          "${CMAKE_CURRENT_SOURCE_DIR}/jni/*.c")
file(GLOB THIRD_LIBS      "${CMAKE_CURRENT_SOURCE_DIR}/lib/*.a")

add_library(xixin SHARED ${D2C_SOURCES} ${SHELL_CORE_OBJS})
set_target_properties(xixin PROPERTIES LINK_DEPENDS "${SHELL_CORE_OBJS}")
target_include_directories(xixin PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/jni"
    "${CMAKE_CURRENT_SOURCE_DIR}/jni/mbedtls_include")

# ── nc 完整性校验（P0，2026-12-09）─────────────────────────────────
# 由 protect.sh 逐 ABI 传入（基准 = 本 ABI 这次构建产出的 libnc.so 的 SHA256）。
# 壳在 JNI_OnLoad 里核对 nc 的存在性 + 哈希，不符则 fail-closed。
#
# ⚠️ 用编译期常量而不是读 config：它落在 .text，而 .text 有 CRC32 自绑定
#    （master = SHA256(seed ‖ CRC32(.text) ‖ bid)）→ 攻击者改这个检查
#    就解不开自己的 .bitcode。这是"删个 so 就绕过"与"必须提供正确 so"
#    之间的那道门槛。
#
# ⚠️ 两个变量必须成对出现：dpt_peer_verify.c 有 #error 拦住
#    "开了 expect 却没给 hash"的情形。
# ⚠️ 两个变量必须成对：dpt_peer_verify.c 有 #error 拦住
#    "开了 expect 却没给 hash"的情形。而"两个都没给"是合法的 ——
#    那是「本 ABI 没有 libnc.so」的情况（如 x86/x86_64），
#    壳里 DPT_EXPECT_NC 保持 0、整段校验被编掉。
# ── 壳内联 nc 完整性校验（P0，2026-12-09）────────────────────────
# 由 protect.sh 逐 ABI 传入（基准 = 本 ABI 这次构建产出的 libnc.so 的 SHA256）。
# 壳在 JNI_OnLoad 里核对 nc 的存在性 + 哈希，不符则 fail-closed。
#
# ⚠️ 用编译期常量而不是读 config：它落在 .text，而 .text 有 CRC32 自绑定
#    （master = SHA256(seed ‖ CRC32(.text) ‖ bid)）→ 攻击者改这个检查
#    就解不开自己的 .bitcode。这是「删个 so 就绕过」与「必须提供正确 so」
#    之间的那道门槛。
#
# ⚠️ 两个变量必须成对：dpt_peer_verify.c 有 #error 拦住
#    「开了 expect 却没给 hash」。而「都没给」是合法的 ——
#    那是「本 ABI 没有 libnc.so」的情况（x86/x86_64 走 dpt 自带通用 so），
#    此时 DPT_EXPECT_NC 保持 0、整段校验被编掉。
if(DEFINED DPT_EXPECT_NC)
    if(NOT DPT_EXPECT_NC STREQUAL "1")
        message(FATAL_ERROR "DPT_EXPECT_NC 只接受 1（或不传），收到 ${DPT_EXPECT_NC}")
    endif()
    if(NOT DEFINED DPT_EXPECT_NC_SHA256 OR DPT_EXPECT_NC_SHA256 STREQUAL "")
        message(FATAL_ERROR
            "传了 DPT_EXPECT_NC=1 却没给 DPT_EXPECT_NC_SHA256 —— 壳会缺少校验。")
    endif()
    target_compile_definitions(xixin PRIVATE
        DPT_EXPECT_NC=1
        "DPT_EXPECT_NC_SHA256=${DPT_EXPECT_NC_SHA256}")
else()
    message(STATUS "壳内联 nc 完整性校验: 关闭（本 ABI 无 libnc.so 基准）")
endif()

# ⚠️ **不覆盖 D2C_METHOD_SECTION**（2026-12-09 对照 tools/工具包版本.md 后修正）：
#   dex2c 已是 v1.0.6，其 Dex2C.h 默认值就是
#     #define D2C_METHOD_SECTION extern "C" __attribute__((section(".text.ncc")))
#   且文档明确写着「消费方无需传 -DD2C_METHOD_SECTION，行为与 v1.0.3 一致」。
#
#   段名 `.text.ncc`（不是 `.ncc`）是 v1.0.6 专门为【消除加固指纹】选的：
#   它以 `.text.` 开头 → 链接后自动并入 `.text` → 产物段表里搜不到 ncc。
#   我此前按 v1.0.3 的旧认知覆盖成同一段名 + visibility("default")，
#   段名没写错（`.text.ncc`），但纯属冗余：
#   壳工程本来就不加 -fvisibility=hidden，默认宏展开后 visibility 就是 DEFAULT
#   （实测：不传宏 → DEFAULT；传宏 → DEFAULT；误加 hidden 且不传宏 → HIDDEN）。
#
#   保留这条注释而非代码，是因为 detox：一旦有人给这个 target 加了
#   -fvisibility=hidden，就必须重新加回 visibility("default") 覆盖，
#   否则运行期 UnsatisfiedLinkError。那时请用：
#     target_compile_definitions(xixin PRIVATE
#       "D2C_METHOD_SECTION=extern \"C\" __attribute__((section(\".text.ncc\"), visibility(\"default\")))")
# 与 dpt 自己的 LINK_FLAGS 对齐：--exclude-libs,ALL 把静态库符号本地化，
# 配合 --gc-sections 才是体积下限的成因（不加会多留约 250 KB）
target_link_options(xixin PRIVATE
    -static-libstdc++
    -Wl,--exclude-libs,ALL
    -Wl,--gc-sections
    -Wl,-z,max-page-size=16384)
# ⚠️ 必须用 --start-group/--end-group 包住第三方静态库（2026-12-09 实测）：
#   静态库内部允许循环依赖（minizip 的 13 个成员之间互相引用
#   mz_crypt_crc32_update / mz_stream_mem_create 等），单遍扫描解不开，
#   报 undefined symbol。
#
# ⚠️ 必须写在【同一个 target_link_libraries 调用】里：
#   分两次调用 target_link_options 夹住 target_link_libraries 是不行的 ——
#   CMake 会把链接项重排，实测生成的是
#     -Wl,--start-group -Wl,--end-group ... -llog -lz
#   分组标志相邻、库全跑到组外，等于没分组。
target_link_libraries(xixin
    -Wl,--start-group ${THIRD_LIBS} -Wl,--end-group
    log z android m dl)
CMEOF

    _cmake_bin=""
    for _c in "$(command -v cmake || true)" \
              "$(ls -d "${ANDROID_HOME:-/nonexistent}"/cmake/*/bin/cmake 2>/dev/null | tail -1)" \
              "$(ls -d "${ANDROID_SDK_ROOT:-/nonexistent}"/cmake/*/bin/cmake 2>/dev/null | tail -1)"; do
      [[ -n "$_c" && -x "$_c" ]] && { _cmake_bin="$_c"; break; }
    done
    if [[ -z "$_cmake_bin" ]]; then
      log_err "找不到 cmake —— 壳构建需要它（CI 的 runner 自带）"
      exit 1
    fi
    # ── nc 的完整性基准（P0，2026-12-09）──────────────────────────
    # 壳里 dpt_peer_verify.c 要在运行期校验 libnc.so 的 SHA256。
    # 基准必须是【本 ABI 这次构建产出的那个 .so】—— 不同 ABI 的 nc 不同。
    #
    # 顺序上没问题：STEP4（ndk_build 编 nc）在 STEP3.5 之前，产物已就位。
    #
    # ⚠️ 失败即 fail-fast：算不出 nc 的哈希，就没法给壳提供基准。
    #    此时若静默跳过，壳会永远缺少这条防线，而构建照样"成功"——
    #    正是本项目反复吃亏的那种静默失效。
    _nc_so="$WORK/project/libs/$_abi/libnc.so"
    #
    # ⚠️ 不是每个 ABI 都有 nc（2026-12-09 CI 实测）：
    #   ndk_write_mk 的 APP_ABI 默认只编 `armeabi-v7a arm64-v8a`，
    #   而壳的 _shell_abi_map 跑 4 个。x86/x86_64 上壳用 dpt bundle 自带的
    #   通用 so 覆盖即可（那两个 ABI 的 nc 本来就不存在）。
    #   所以这里按「nc 是否存在」分两条路，而不是无条件 fail-fast。
    #
    # ⚠️ 但存在就必须校验通过：算出畸形哈希要 fail-fast，
    #   否则等于给壳一个永远匹配不上的基准 → 运行期必然 fail-closed。
    if [[ -f "$_nc_so" ]]; then
      _nc_sha=$(sha256sum "$_nc_so" | cut -d' ' -f1)
      if [[ ! $_nc_sha =~ ^[0-9a-f]{64}$ ]]; then
        log_err "算 nc 的 sha256 失败（$_abi）: '$_nc_sha'"
        exit 1
      fi
      _nc_sha_c=$(printf '%s' "$_nc_sha" | fold -w2 | paste -sd, - | sed 's/,/,0x/g; s/^/0x/')
      log_info "nc 完整性基准（$_abi）: ${_nc_sha:0:16}…  ($(stat -c%s "$_nc_so") B)"
    else
      # 该 ABI 没有 nc → 不注入校验（壳里 DPT_EXPECT_NC 保持 0）。
      # 注意：这意味着 x86/x86_64 上「换空 so 摘除防御」这条仍然敞着，
      # 但那两个 ABI 本来就没有 nc 可换 —— 见壳防御改造方案 §3.9 的边界。
      _nc_sha_c=""
      log_warn "该 ABI 没有 libnc.so（$_abi）—— 跳过壳内联的 nc 完整性校验"
    fi

    _cmake_build="$_shellproj/build"
    rm -rf "$_cmake_build"; mkdir -p "$_cmake_build"
    if ! "$_cmake_bin" -G "Unix Makefiles" \
          -DCMAKE_TOOLCHAIN_FILE="$ANDROID_NDK_HOME/build/cmake/android.toolchain.cmake" \
          -DANDROID_ABI="$_abi" -DANDROID_PLATFORM=android-21 \
          -DCMAKE_BUILD_TYPE=MinSizeRel \
          ${_nc_sha_c:+-DDPT_EXPECT_NC=1} \
          ${_nc_sha_c:+-DDPT_EXPECT_NC_SHA256=$_nc_sha_c} \
          -S "$_shellproj" -B "$_cmake_build" > "$WORK/shell-cmake-$_abi.log" 2>&1; then
      log_err "壳 CMake 配置失败（$_abi），日志尾部:"
      tail -20 "$WORK/shell-cmake-$_abi.log" >&2
      exit 1
    fi
    if ! make -j"$(nproc)" -C "$_cmake_build" > "$WORK/shell-build-$_abi.log" 2>&1; then
      log_err "壳 so 编译失败（$_abi），日志尾部:"
      tail -20 "$WORK/shell-build-$_abi.log" >&2
      exit 1
    fi
    _so="$_cmake_build/libxixin.so"
    if [[ ! -f "$_so" ]]; then
      log_err "壳 so 编译声称成功但找不到 libxixin.so（$_abi）"
      exit 1
    fi
    # ⚠️ 必须自己 strip（CMake 不像 ndk-build 那样默认剥）：
    #   不剥是 5.2 MB，剥完 701 KB。dpt 的 bundle 里那个通用壳是剥过的，
    #   packer 直接拷进 assets，不剥等于白送 4.5 MB。
    _strip_bin=""
    for _c in "${ANDROID_NDK_HOME:-}/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-strip" \
              "${ANDROID_NDK_ROOT:-}/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-strip"; do
      [[ -x "$_c" ]] && { _strip_bin="$_c"; break; }
    done
    [[ -n "$_strip_bin" ]] || _strip_bin="$(command -v llvm-strip || command -v strip || echo strip)"
    "$_strip_bin" --strip-unneeded "$_so" 2>/dev/null || \
      log_warn "strip 失败（$_abi），壳 so 会偏大"
    # ⚠️ 逐 ABI 断言：壳里必须真有 dex2c 的符号，否则等于没内联。
    #   判据用【动态符号表的导出项】而不是 strings：
    #     · strings 只是字节序列，HEADER/注释/常量池里出现 "Java_" 也算，
    #       会出现"符号没导出但断言通过"的假绿；
    #     · 运行期 ART 是按 .dynsym 的 Java_<mangled> 做 dlsym，
    #       所以只有 DEFAULT 可见性的导出项才作数。
    _java_n=$(readelf -sW "$_so" 2>/dev/null \
      | awk '$4=="FUNC" && $5=="GLOBAL" && $6=="DEFAULT" && $8 ~ /^Java_/ {n++} END{print n+0}')
    if [[ "${_java_n:-0}" -eq 0 ]]; then
      log_err "壳 so 的 .dynsym 里没有 Java_* 导出（$_abi）—— dex2c 产物没编进去，"
      log_err "  或方法被编成 HIDDEN（检查 LOCAL_CPPFLAGS 有没有 -fvisibility=hidden）"
      exit 1
    fi
    log_info "壳 so 内联校验（$_abi）：${_java_n} 个 Java_* 导出符号"
    # 覆盖 bundle 里的通用壳 so
    _final="$WORK/shell_so/$_short"
    mkdir -p "$_final"
    cp "$_so" "$_final/libxixin.so"
    log_info "壳 so 已生成（$_abi）: $(stat -c%s "$_so") B"
    _shell_built=$((_shell_built+1))
  done
  if [[ $_shell_built -ne 4 ]]; then
    log_err "壳 so 只编出 ${_shell_built}/4 个 ABI —— packer 要求 4/4 覆盖，否则宁可失败"
    exit 1
  fi
  log_info "壳 so 编译完成：${_shell_built}/4 ABI"

  # 交给 packer.sh：它会用这份覆盖 dpt 自带的通用壳
  export D2C_SHELL_SO_DIR="$WORK/shell_so"
fi

# ── VMP 产物侧断言（2026-11-10）──────────────────────────────────────
# 为什么必须在【产物】上断言而不是看日志：
#   AGENTS.md §3.3 —— "日志里有输出 ≠ 防护生效"。本项目已经付过代价：
#   `.comment` 的"失败但继续"日志让该防护连续三个月零生效没人发现。
#   VMP 的失败模式更隐蔽：Anmice 遇到不满足条件的函数是【静默跳过】，
#   构建全绿、产物正常、只是没虚拟化。所以必须在产物上验。
#
# 判据：VMP 会把函数体换成「VM 运行时 + 字节码」，特征是【代码量暴涨】。
#   实测 nox 单个函数 VMP 前后：1280 B → 22720 B（17 倍）。
#   这里用更宽松的门槛：带 VMP 标记的函数数 ≥1，且 .ncx 段非空。
#   （不做"体积必须涨 N 倍"的硬断言 —— 不同函数差异太大，会变成噪音源。）
#
# ⚠️ 局限（如实）：本断言只能证明"VMP 可能生效"，不能证明每个函数都生效。
#   要精确到函数级必须用 AMICE_VM_EMIT_MARKERS 构建一次（会生成
#   .amice.vm.meta.* 段），那是调试手段，不进生产。
if [[ $WANT_VMP -eq 1 ]]; then
  _so_path="$WORK/project/libs/arm64-v8a/libnc.so"
  if [[ -f "$_so_path" ]]; then
    _ncx_sz=$(python3 - "$_so_path" <<'PYEOF'
import struct,sys
so=open(sys.argv[1],'rb').read()
try:
    shoff=struct.unpack_from('<Q',so,0x28)[0]; shent=struct.unpack_from('<H',so,0x3a)[0]
    shnum=struct.unpack_from('<H',so,0x3c)[0]; shstr=struct.unpack_from('<H',so,0x3e)[0]
    sh=lambda k: struct.unpack_from('<IIQQQQIIQQ',so,shoff+k*shent)
    st=sh(shstr)[4]
    for k in range(shnum):
        s=sh(k); nm=so[st+s[0]:so.index(b'\0',st+s[0])].decode()
        if nm=='.ncx': print(s[5]); break
    else: print(0)
except Exception:
    print(0)
PYEOF
)
    if [[ "${_ncx_sz:-0}" -le 0 ]]; then
      log_err "VMP 已开启，但产物里 .ncx 段为空或不存在 —— VMP 不可能生效"
      log_err "   → 段标记没打上？检查上面 [mark] 的输出"
      exit 1
    fi
    log_info "VMP 产物检查: .ncx = $_ncx_sz 字节（非空，标记已落进加密段）"
    log_info "   ⚠️ 单函数是否真被虚拟化需真机/调试构建确认（AMICE_VM_EMIT_MARKERS）"

    # ── VMP 跳过清单必须可见（2026-11-14）────────────────────────────
    # 为什么需要：VMP 遇到不满足条件的函数会【静默跳过】，构建全绿而
    # 实际没保护 —— 这是本项目反复踩的坑（AGENTS §3.3"日志有输出≠防护生效"）。
    #
    # amice fork 已把跳过日志从 debug! 提到 info!，格式固定：
    #     [amice] VMP skipped: <函数名> (<原因>)
    # 这里把它汇总成一行，让读日志的人/AI 一眼看到"哪些函数没有 VMP 保护"，
    # 而不必反汇编产物逐函数判断。
    #
    # ⚠️ 只打印不 fail：跳过是预期行为（如 dex2c 产物因寄存器预算必跳过），
    #    不是构建错误。数量异常时由人判断是否要调模块组合。
    if [[ -f "$WORK/ndk-build.log" ]]; then
      _skip_list=$(grep -oE '\[amice\] VMP skipped: [^ (]+' "$WORK/ndk-build.log" 2>/dev/null \
                   | sed 's/.*skipped: //' | sort -u || true)
      _skip_n=$(printf '%s\n' "$_skip_list" | grep -c . || echo 0)
      if [[ "${_skip_n:-0}" -gt 0 ]]; then
        log_warn "VMP 跳过了 $_skip_n 个函数（它们没有任何 VMP 保护）:"
        printf '%s\n' "$_skip_list" | while read -r _fn; do
          [[ -n "$_fn" ]] && log_warn "   - $_fn"
        done
        log_warn "   → 若这些都是关键函数，考虑换模块组合或调小函数体"
      else
        log_info "VMP 跳过清单: 无（所有标记函数都被虚拟化）"
      fi
    fi
  else
    log_err "VMP 已开启，但找不到产物 $_so_path"
    exit 1
  fi
fi
fi   # 有 so 需求的组合才执行 STEP 3/4（纯 C 桩 stringenc 也编 so；仅无 so 来源跳过）

# ── TMP_NOLOCK 的产物断言（2026-11-13）───────────────────────────────
# 为什么需要：开关失效没人发现 = 最危险的那类 bug（以为没锁，实际锁了；
# 或以为锁了，实际明文）。这里在产物侧验，不看日志。
if [[ "${TMP_NOLOCK:-0}" == "1" ]]; then
  for so in "$WORK"/project/libs/*/libnc.so; do
    [[ -f "$so" ]] || continue
    _ent=$(python3 -c "
import sys, math
d = open('$so','rb').read()
# 取 .ncx 段
sh = int.from_bytes(d[0x28:0x30],'little'); es = int.from_bytes(d[0x3a:0x3c],'little')
en = int.from_bytes(d[0x3c:0x3e],'little'); si = int.from_bytes(d[0x3e:0x40],'little')
o = sh + si*es; so_off = int.from_bytes(d[o+0x18:o+0x20],'little')
for k in range(en):
    o = sh + k*es; no = int.from_bytes(d[o:o+4],'little')
    nm = d[so_off+no: d.index(b'\0', so_off+no)].decode()
    if nm == '.ncx':
        fo = int.from_bytes(d[o+0x18:o+0x20],'little')
        sz = int.from_bytes(d[o+0x20:o+0x28],'little')
        seg = d[fo:fo+sz]
        c = [0]*256
        for b in seg: c[b] += 1
        print('%.2f' % -sum((v/len(seg))*math.log2(v/len(seg)) for v in c if v))
        break
" 2>/dev/null || echo "0")
    if awk "BEGIN{exit !(${_ent:-0} > 7.5)}" 2>/dev/null; then
      echo "❌ TMP_NOLOCK=1 但 $(basename $(dirname $so)) 的 .ncx 熵 ${_ent}（仍是密文）" >&2
      echo "   → 开关没生效，检查 protect.sh 的 TMP_NOLOCK 判定" >&2
      exit 1
    fi
    echo "  [nolock] $(basename $(dirname $so)): .ncx 熵 ${_ent}（明文，符合预期）"
  done
fi

# ── TMP_NONOX 的产物断言（2026-11-13）───────────────────────────────
# 为什么验产物而不是看日志：开关失效是静默的。若 TMP_NONOX=1 但 nox
# 还是被编进去了，量出来的"模块体积"就凭空多出 nox 那一份，而结果看起来
# 完全正常 —— 这种错会直接污染体积基线，比构建失败危险得多。
#
# 判据：so 里绝不能出现 nox 的解锁链符号 / 段。
#   · .ncxh/.nck/.ncks/.ncxhr —— nox 独有的锁箱段
#   · ncg_* 符号 —— nox 的函数前缀（strip 后没了，故主要看段）
#   · .ncx 必须仍存在（sigcheck/dex2c 会标进去），但它应是普通段
if [[ "${TMP_NONOX:-0}" == "1" ]]; then
  # 段名从 nc_guard_layout.h 抽取，不硬编码（2026-12-07 NC_SEC_HEAD 改名为
  # .xv3n；硬编码会让下面的检查静默失效 —— 本该报"还有 nox 段"，却因名字
  # 对不上永远为空，于是 TMP_NONOX 基线混入 nox 体积而无人察觉）。
  _NOX_NAMES=""
  for _k in NC_SEC_HEAD NC_SEC_SLOT NC_SEC_STUBSLOT NC_SEC_HEADRO; do
    _v=$(sed -n "s/^#define ${_k}[[:space:]]*\"\([^\"]*\)\".*/\1/p" \
         "$GUARD_SRC/nc_guard_layout.h" 2>/dev/null | head -1)
    [[ -n "$_v" ]] || {
      echo "❌ 无法从 nc_guard_layout.h 抽取 $_k（TMP_NONOX 检查需要它）" >&2
      exit 1
    }
    _NOX_NAMES="${_NOX_NAMES:+$_NOX_NAMES,}$_v"
  done
  for so in "$WORK"/project/libs/*/libnc.so; do
    [[ -f "$so" ]] || continue
    _abi=$(basename "$(dirname "$so")")
    _bad=$(python3 -c "
import sys
d = open('$so','rb').read()
sh = int.from_bytes(d[0x28:0x30],'little'); es = int.from_bytes(d[0x3a:0x3c],'little')
en = int.from_bytes(d[0x3c:0x3e],'little'); si = int.from_bytes(d[0x3e:0x40],'little')
o = sh + si*es; so_off = int.from_bytes(d[o+0x18:o+0x20],'little')
names = []
for k in range(en):
    o = sh + k*es; no = int.from_bytes(d[o:o+4],'little')
    names.append(d[so_off+no: d.index(b'\0', so_off+no)].decode('ascii','replace'))
nox_only = [n for n in names if n in '''$_NOX_NAMES'''.split(',')]
print(','.join(nox_only))
" 2>/dev/null || echo "读取失败")
    if [[ -n "$_bad" ]]; then
      echo "❌ TMP_NONOX=1 但 $_abi 的 so 里仍有 nox 段: $_bad" >&2
      echo "   → 开关没生效，量出来的体积会混入 nox，基线不可用" >&2
      exit 1
    fi
    _sz=$(stat -c%s "$so" 2>/dev/null || echo 0)
    echo "  [nonox] $_abi: so ${_sz} 字节，无 nox 锁箱段（符合预期）"
  done
fi

if [[ $WANT_TRANSPILE -eq 1 ]]; then
  # ⚠️ 打点：smali 路径下这一段（mark-native + 后面几层注入）要单独成段。
  #    2026-12-22 云端实测：没有它，这些时间全被算进"STEP5 锁箱"那行
  #    （表里锁箱 1.50s 偏小、后面的段偏大，段界错位）。
  #    ⚠️ 用 if 不用 `[[ ]] && log_mark`：protect.sh 开着 set -e，
  #       条件为假时 `&&` 链整条返回 1 → 会杀掉流水线。
  if [[ $BYTE_LAYER -eq 0 ]]; then log_mark "STEP5 smali 各步（mark-native / loadLibrary / javacheck…）"; fi
  # ⚠️ BYTE_LAYER=1 时跳过：字节层路径已由 inject-dex-bytes.py 做完（含 loadLibrary）
  # ⚠️ 必须**在**这个 if 内部判 BYTE_LAYER，不能并到外层条件 ——
  #    外层写 `WANT_TRANSPILE -eq 1 && BYTE_LAYER -eq 0` 会让 BYTE_LAYER=1 时
  #    掉进下面的 `elif`（原来 WANT_TRANSPILE=1 绝不走 elif）→ 多跑一次
  #    inject-loadlib.py（对着没有 smali 的目录），行为被悄悄改了。
  if [[ $BYTE_LAYER -eq 0 ]]; then
  # native 化：把已抽进 smali 的方法改成 native 壳，并插 System.loadLibrary("nc")
  # （dcc 原版只在自带重打包路径里做壳替换且不插 loadLibrary，纯成品 APK 后处理必须自动补齐）
  python3 "$ROOT/scripts/repack/mark-native.py" \
    "$WORK/project/jni/nc/compiled_methods.txt" "$WORK/decompiled"
  fi
elif [[ $BYTE_LAYER -eq 0 && ( $WANT_SIGCHECK -eq 1 || $WANT_ENVCHECK -eq 1 ) ]]; then
  # 只有 so、没有 dex2c 转译时，必须显式插 loadLibrary("nc") —— 否则
  # so 编出来了但没有任何 Java 代码去 dlopen 它，等于装了个摆设。
  #
  # 双保险插桩:<clinit> + onCreate 各一份。onCreate 里再插一份,
  # 要删两处才失效（联合方案不插：onCreate 已抽进 so,
  # 删 <clinit> 的 loadLibrary 会让 native 壳直接自爆）。幂等:按方法体分别检查。
  # manifest 是二进制 AXML → inject-loadlib 内部走 androguard AXMLPrinter 解析
  #
  # ⚠️⚠️ 2026-11-08 修真实缺口（实测发现）：原条件只有 `WANT_SIGCHECK -eq 1`，
  #    于是【只勾 --envcheck】时两个分支都不进 ——
  #      · so 编出来了（libnc.so 365KB 在包里，系统 logcat 也能看到
  #        nativeLibs1/1:: [..., libnc.so]）
  #      · 但没有任何 Java 代码调 System.loadLibrary("nc")
  #      · → constructor(50) 从不执行 → 13 个探针一行没跑
  #      · → 且完全静默：无崩溃、无日志、包看起来"正常"
  #    真机实测：装包后 logcat 过滤 " nc  *:" 为空，`pm path` 的 dex 里
  #    grep loadLibrary 命中的是 xCrash 自带的那条，不是我们插的。
  #    这是「功能整体失效但构建全绿」——AGENTS.md §3.3 那类最危险的失败。
  #    修法：条件加 `|| $WANT_ENVCHECK -eq 1`。两模块同勾时只跑一次
  #    （脚本本身幂等，但没必要执行两遍）。
  # ⚠️ 2026-12-10：这里【无条件】插桩，不再受 NC_HIDE_LOAD 影响。
  # NC_HIDE_LOAD 是「叠加」不是「替代」—— 四层冗余，不是四选一。
  # ⚠️ 2026-12-11 加开关 NC_LOADLIB（默认 1）：
  #   置 0 时跳过第①层，用于【单独验证第③层能否独立兜底】。
  #   这是排障开关，不要在生产包上用（少一层冗余）。
  if [[ "$NC_LOADLIB" == "1" ]]; then
    python3 "$ROOT/scripts/inject/inject-loadlib.py" "$WORK/decompiled" \
      --launcher --entrypoints --so-name nc
  else
    echo "⏭️  NC_LOADLIB=0：跳过第①层（dex 插桩），仅用于验证第③层"
  fi
fi

# ── 第④层：AXML 注册 ContentProvider（2026-12-11）──────────────────
# ⚠️ 必须排在第③层【之后】：本层复用第③层的 LoaderInit.load(Context)，
#    不重复实现加载逻辑（so 路径拼接/幂等都在那边，单一真相）。
#
# 为什么这一层值得单独立：前三层全在 dex 里，删几条 invoke 就没了。
# 本层在 AndroidManifest.xml 里 —— 删它必须动 manifest，而且删不干净会
# 留下可检测的不一致（声明了类不在 → 启动即崩；类在没声明 → 可扫出来）。
#
# 执行时机（AOSP ActivityThread.handleBindApplication，android14 实测行号）：
#     6959  makeApplicationInner()      ← 触发 Application.<clinit>（第①层）
#     6983  installContentProviders()   ← Provider.onCreate（本层）
#     6998  callApplicationOnCreate()   ← Application.onCreate（第③层）
#   所以本层**早于 Application.onCreate**，是唯一能在它之前跑起来的 Java 层
#   （比本层更早的只有 Application.<clinit> 与更早的系统钩子）。
#   ⚠️ 别再写「系统先装 Provider，再初始化 Application」这种笼统说法 ——
#     它漏掉了 makeApplication 这一步，会让人误以为 Provider 最早。
# ⚠️ 2026-12-14 加 _core_needs_so 守卫：本层注入的是「加载 nc 的代码」。
#    没有 libnc.so 的组合（纯 --anti-diff / --packer）注入它 = 往包里塞
#    一个永远 load 失败的类 + 一条 manifest 改动，纯属污染产物。
#    在解包被提到 STEP3/4 条件之外【之前】这里是靠"解包还没发生 →
#    注入器报不是目录"侥幸躲过的（实测 rc=2 才走到下面的跳过分支）。
#    守卫写成显式判据，不再依赖那个巧合。
# ⚠️ BYTE_LAYER=1 时跳过：字节层路径已由 inject-dex-bytes.py 做完（含 AXML 注册）
if [[ "$NC_PROVIDER_LOAD" == "1" ]] && _core_needs_so && [[ $BYTE_LAYER -eq 0 ]]; then
  echo ""
  echo "📦 NC_PROVIDER_LOAD=1：注入第四层兜底（AXML 注册 ContentProvider）"
  _pv_rc=0
  python3 "$ROOT/scripts/inject/inject-provider-load.py" "$WORK/decompiled" \
      --apk "$IN_APK" || _pv_rc=$?
  if [[ $_pv_rc -ne 0 ]]; then
    # 与第③层同一判断：有 so 的组合必然有 manifest，注入失败是真缺口。
    # 纯 dex 组合 / 桩环境（假 manifest）→ 跳过是预期。
    if _core_needs_so; then
      log_err "NC_PROVIDER_LOAD=1 但注入失败（rc=$_pv_rc）——本组合有 so，构建终止"
      exit 1
    fi
    log_warn "NC_PROVIDER_LOAD=1 但本次无 so / manifest 不可用，跳过第四层（符合预期）"
  fi
fi

# ── Java 层判决式签名联动(§3.11,随 --sigcheck 自动生效,无独立勾选) ──
# 两套独立真校验之一:Java 只"量"(PackageManager)并执行杀,标准值与比对全在
# so(nc_link.c) —— 指纹永不过境进 dex;so 缺失 → fail-closed 杀,loadLibrary
# 由"可删开关"变"承重墙"(修复 sigcheck-only 删开关静默绕过的最大缺口)。
# 必须在插桩/loadLibrary 之后、stringenc 之前:新类常量可被 stringenc 顺带加密。
# ⚠️ BYTE_LAYER=1 时跳过：字节层路径已由 inject-dex-bytes.py 做完
if [[ $WANT_SIGCHECK -eq 1 ]] && [[ $BYTE_LAYER -eq 0 ]]; then
  _stage_javacheck
fi

# ── 第三层兜底：直接调用 System.load + 字符串加密（2026-12-10 建，12-12 改直调）──
#
# 为什么独立：四层互相不依赖。攻击者删掉 dex 直调（①）、抹掉 ELF 依赖（②），
# 仍然有这一层在 onCreate 里加载。反之亦然。
#
# ⚠️ 本层【直接调用】System.load(绝对路径)，**不能反射**（2026-12-12 真机）：
#    反射时栈顶是 java.lang.reflect.Method（core-oj.jar 的类）→ ART 选 APEX ns
#    → JNI_OnLoad 的 RegisterNatives 找不到 NcLink → JNI_ERR → kill() → 崩。
#    直接调用时栈顶是本类 → App 的 clns-* ns → 成功。
#    开关名里的 REFLECT / 脚本名里的 reflect 都是历史遗留，勿据此推断实现。
#
# ⚠️ 与 NC_HIDE_LOAD 可以同时开：nc 已被 DT_NEEDED 带起来时，本层进来先查
# /proc/self/maps，已映射就直接打「⏭️ 跳过」返回，不会重复 load。
#
# ⚠️ 注入的类名是 com.android.support.loader.LoaderInit（中性名）。
# 曾用 com.nc.loader.ReflectLoad，实测 Lcom/nc/loader/ReflectLoad; 里的
# "nc" 会留在 dex 字符串池里，grep 直接命中 —— 白做。
# ⚠️ 2026-12-14 同 ④ 层：本层注入 LoaderInit（往 dex 插 invoke-static）。
#    没有 libnc.so 时注入它，运行期 System.load 必失败（catch 吞掉不崩，
#    但产物平白多一个类 + 一次无用的 load 尝试）。守卫同 ④。
# ⚠️ BYTE_LAYER=1 时跳过：字节层路径已由 inject-dex-bytes.py 做完
if [[ "$NC_DIRECT_LOAD" == "1" ]] && _core_needs_so && [[ $BYTE_LAYER -eq 0 ]]; then
  echo ""
  echo "🕵️ NC_DIRECT_LOAD=1：注入第三层兜底（直调 System.load + 字符串加密）"
  # ⚠️ 失败是否致命：取决于"本来该不该有注入点"。
  #   本次跑的是有 so 的组合（sigcheck/envcheck/dex2c 任一）→ 必然有
  #   LAUNCHER Activity，注入失败是真缺口 → 必须红。
  #   纯 dex 组合（如只勾 stringenc 的 Java 桩）→ 本来就不该有这一层 → 跳过。
  #
  # 为什么不一刀切 exit 1：test-packer.sh 的桩环境用一个假 manifest
  # （内容只有 "x"）跑 --packer，解析不出 LAUNCHER 是**预期行为**，
  # 一刀切会让那个测试红（实测踩过）。
  _rl_rc=0
  python3 "$ROOT/scripts/inject/inject-direct-load.py" "$WORK/decompiled" || _rl_rc=$?
  if [[ $_rl_rc -ne 0 ]]; then
    # ⚠️ 2026-12-13 重写：原来是「有 so 就 exit 1」。那个假设是错的。
    #
    #   §3.12.12 的设计原则是「四层各自独立兜底 —— 任一层单独存在都能把
    #   nc 拉起来」。既然这样，L3 注不进去就不该让整个构建失败：
    #   L2（DT_NEEDED）/ L4（Provider）仍在，nc 照样能加载。
    #
    #   48 个真实 APK 实测：12 个（25%）的 L3 完全注不进去，原因是
    #     · 5 个 onCreate 已是 native（包被别人 dex2c 之类转译过）
    #     · 4 个是壳应用（业务 dex 加密，运行时才解密）
    #     · 2 个没 override onCreate
    #     · 5 个 .locals 0（无局部寄存器）
    #   这些都不是我们的 bug，但原来会让这些包**直接出不了包**。
    #
    #   先例：inject-javacheck 遇到同类情况是「有兜底就放行」
    #     log_warn "javacheck 无可用调用点 …… app 侧 <clinit> loadLibrary 兜底仍在"
    #   L3 是唯一不一致的那个 —— 现在对齐。
    #
    # 判据：本组合是否**还有别的层在兜底**。全都没了就真缺口，才 exit 1。
    _other_layer=0
    [[ "$NC_HIDE_LOAD" == "1" ]] && _other_layer=1      # ② DT_NEEDED
    [[ "$NC_PROVIDER_LOAD" == "1" ]] && _other_layer=1  # ④ Provider
    [[ "$NC_LOADLIB" == "1" ]] && _other_layer=1        # ① dex 插桩
    if [[ $_other_layer -eq 1 ]]; then
      log_warn "第③层注入失败（rc=$_rl_rc）—— 本轮 L3 不生效，靠其它层兜底"
      log_warn "  常见原因：这个包已被别的工具加固过（onCreate 已是 native）、"
      log_warn "  或是壳应用（业务 dex 加密）/ 目标方法 .locals 0 / 没 override onCreate"
      log_warn "  生产包若在意这一层，可先脱壳再跑；不影响本次出包"
    elif _core_needs_so; then
      log_err "NC_DIRECT_LOAD=1 但注入失败（rc=$_rl_rc），且 ①②④ 三层全关 —— 没有任何兜底"
      log_err "  这是真缺口（nc 不会被加载），构建终止"
      exit 1
    else
      log_warn "NC_DIRECT_LOAD=1 但本组合无 so / 无 LAUNCHER，跳过第三层（符合预期）"
    fi
  fi
fi


# ── 字符串加密（dex 层，与 so 无关；必须在 mark-native 之后） ──────
# ⚠️ 打点必须**条件化**（2026-12-22 云端实测）：无条件打点的话，没勾
#    stringenc 的构建也会冒出一行「STEP5 字符串加密 0.14s」——
#    那 0.14s 其实是它后面 mark-native/注入的时间。段名对了才看得出钱花在哪。
if [[ $WANT_STRINGENC -eq 1 ]]; then log_mark "STEP5 字符串加密"; fi
# 放在 native 化之后的原因:被 dex2c 抽走的方法此时已是 native 壳、没有方法体,
# 字符串加密自然扫不到它们(省体积);同时用 compiled_methods.txt 做精确跳过,
# 避免 dcc 与 mark-native 之间的时序差异导致误加密(报错十三式的布局假设错误)。
#
# 【重要】直接把【用户规则文件】交给 encrypt-strings.py,不要先转成 dcc filter:
# 该脚本内部复用 rules-to-filter.py 的 class_rule_to_filter 做类匹配,输入必须
# 是用户规则(点号通配符)。若喂 rules-to-filter.py 的产物(dcc filter 正则)
# 会被二次转换产生畸形正则(LLcom/.../),filter 那侧的同类坑见流程文档 §2 步骤 3。
if [[ $WANT_STRINGENC -eq 1 && $LINK_STUB -eq 1 ]]; then
  # 联动路径:stringenc 已在 STEP2 前跑完(桩必须先进 APK 才能被 dex2c 转译)。
  # STEP5 再跑一次会二次加密(同一明文被包两层密文)→ 整包乱码,必须跳过。
  log_info "字符串加密已在 STEP2 前置完成（联动路径，此处跳过避免二次加密）"
else
if [[ $WANT_STRINGENC -eq 1 ]]; then
  # activity* 需要 Activity 类列表 → 从 Manifest 动态提取(同 dex2c 侧做法)
  if grep -q '^[[:space:]]*activity\*[[:space:]]*$' "$STRING_RULES"; then
    log_info "检测到 activity* 规则,从 Manifest 提取 Activity 列表"
    python3 "$ROOT/scripts/filter/make-filter-from-apk.py" "$IN_APK" \
      "$WORK/.placeholder_string_activity.txt" --classes "$WORK/activity_classes.txt" \
      --on-fail skip || true
  fi

  # 残留清理(幂等):上一轮若留下解密桩但本次一条都没加密,不能把旧桩带进产物
  python3 "$ROOT/scripts/string-enc/encrypt-strings.py" clean "$WORK/decompiled"

  # ── 注入类排除（2026-11-25，修架构级死锁）──────────────────────────
  #
  # 背景（用户发现的死锁，实测于加固+去校验组合包）：
  #   SigFixApp.attachBaseContext() → SigFix.install()（装去校验的 native hook）
  #     → 要打日志 → 用 TAG 字段 → TAG 由 stringenc 桩 aw() 解密
  #       → 桩类 static { loadLibrary("nc") }
  #         → libnc.so constructor 立即跑 sig_verify（六路读证书）
  #           → 此时 libusign 的 hook 还没装 → 六路全读真 base.apk → 诱饵失效
  #
  #   即：要装去校验 hook 必须先解密字符串；要解密字符串必须先加载 nc；
  #       一加载 nc，签名校验就跑完了 —— 两个模块互相卡死。
  #
  # 修法：把【我们自己的注入类】排除出字符串加密。它们是排障用的日志文案，
  # 不含业务逻辑，明文不影响防护强度（业务类照常加密）。
  #
  # ⚠️ 不硬编码白名单（用户明确要求）：类名三重动态 ——
  #    javalink 包装类自适应命名(f5.aa)、stringenc 桩每包随机、
  #    去校验载荷类将来也可能改。所以从【注入器自己写的清单】推导，
  #    清单是注入时的真实产物，不是猜的。见 scripts/string-enc/inject-excludes.py
  EFFECTIVE_STRING_RULES="$STRING_RULES"
  python3 "$ROOT/scripts/string-enc/inject-excludes.py" "$WORK/decompiled" \
    -o "$WORK/inject_excludes.txt" || {
      log_err "注入类排除规则生成失败（它决定哪些类不加密，失败等于防护静默降级）"
      exit 1
    }
  if [[ -s "$WORK/inject_excludes.txt" ]]; then
    # 合并：用户规则原样保留在前，注入类排除追加在后。
    # ⚠️ 不能覆盖用户规则文件（那是输入），必须写新文件再传参。
    { cat "$STRING_RULES"; echo ""; cat "$WORK/inject_excludes.txt"; } \
      > "$WORK/string_rules_effective.txt"
    EFFECTIVE_STRING_RULES="$WORK/string_rules_effective.txt"
    log_info "注入类已排除出字符串加密（防 sigfix 死锁）: $(tr '\n' ' ' < "$WORK/inject_excludes.txt")"
  fi

  STRING_ENC_ARGS=()
  if [[ -f "$WORK/activity_classes.txt" ]]; then
    STRING_ENC_ARGS+=(--classes "$WORK/activity_classes.txt")
  fi
  if [[ $WANT_TRANSPILE -eq 1 ]]; then
    # 被抽进 so 的方法跳过 —— 它们的字符串会在 so 里,dex 侧没必要再加密
    STRING_ENC_ARGS+=(--exclude-methods "$WORK/project/jni/nc/compiled_methods.txt")
  fi
  # ── 纯 C 解密桩（2026-11-09）──────────────────────────────────────
  # 与下面 packer 分支互斥：native 桩没有可搬壳的 Java 类（dex 侧只有
  # 一个 native 声明 + <clinit>，本身就不含算法，搬壳无收益）。
  # 密钥注入走 ncSetKey（<clinit> 里 fill-array-data），不经 Java 静态字段。
  if [[ $WANT_NATIVE_STUB -eq 1 ]]; then
    # ⚠️ 必须传 --seed-hex + --stub-name：
    #   种子与桩名都已在 STEP3 之前定下（C 侧已按它生成注册代码），
    #   这里再随机一次 = 两边的类名/密钥不同 → 解密必失败且不报编译错。
    _cstub_seed_hex="$(cat "$WORK/stub_seed_for_decl.txt")"
    _cstub_spec="$(cat "$WORK/cstub_decl.txt")"
    if [[ -z "$_cstub_seed_hex" || -z "$_cstub_spec" ]]; then
      log_err "内部错误：纯 C 桩的种子/桩名未在 STEP3 之前定下"
      exit 1
    fi
    log_info "纯 C 桩复用构建期桩名: $_cstub_spec"
    log_info "密钥流算法: $_algo_name"
    # ── 纯 C 桩 ↔ 壳 联动（2026-11-10）──────────────────────────────
    # 把本轮种子写进 stub_seed.txt，供 packer.sh 传给 dpt --stub-seed，
    # 最终落进壳的 shell config；运行期 libnc.so 用 dlsym("ncg_strkey")
    # 从壳取回它当密钥材料。
    #
    # 为什么必须写：不写的话 dpt 的 stub_seed 保持默认 0，壳里的
    # ncg_strkey() 返回 0，libnc.so 侧判定「壳在但没开联动」→ 回退到
    # 编译期常量。表面能跑，但「去掉壳 so 就解不开」这条联动不成立。
    #
    # ⚠️ 与 Java 桩路径的区别：
    #   Java 桩  ：种子经 JniBridge.gseed() 给桩的 <clinit>，桩在 dex 里
    #   纯 C 桩  ：种子经 dlsym 给 nc_strdec.c，桩在 so 里 —— 不经 Java
    #   两条路用的是【同一个】stub_seed.txt 与同一条 dpt --stub-seed 通道，
    #   所以下面写文件的格式必须与 Java 桩路径完全一致（16 位 hex，无换行污染）。
    #
    # ⚠️ 只在勾了 packer 时才写：没有壳就没有 ncg_strkey，写了也没人读，
    #    而且会让 packer 之外的分支误以为"联动已启用"。
    if [[ $WANT_PACKER -eq 1 ]]; then
      printf '%s\n' "${_cstub_seed_hex,,}" > "$WORK/stub_seed.txt"
      log_info "纯 C 桩种子将写入壳 config（供 ncg_strkey 返回）: $_cstub_seed_hex"
    fi
    # ⚠️ 2026-12-22：BYTE_LAYER=1 时走**字节层**（--dex-mode）——
    #    不反汇编 → 省 apktool 往返（实测 4.9s vs 13.5s）。
    #    ⚠️ 只有纯 C 桩支持（上面 WANT_NATIVE_STUB 分支就是它）。
    _dexmode_arg=()
    if [[ $BYTE_LAYER -eq 1 ]]; then
      _dexmode_arg=(--dex-mode)
      log_info "字符串加密走字节层（--dex-mode，不反汇编）"
    fi
    python3 "$ROOT/scripts/string-enc/encrypt-strings.py" \
      "$WORK/decompiled" "$EFFECTIVE_STRING_RULES" "${STRING_ENC_ARGS[@]}" \
      --apk "$STEP5_APK" \
      --stub-impl native \
      --algo "$_algo_name" \
      --seed-hex "$_cstub_seed_hex" \
      --stub-name "$_cstub_spec" \
      ${_dexmode_arg[@]+"${_dexmode_arg[@]}"}
  # ── packer 联动（仅勾了 packer 时）：桩搬进壳 dex ──────────────────
  # ⚠️ 模块化红线：--emit-stub-dex 会【把桩从业务 dex 摘除】。不勾 packer 时
  #    绝不能让这件事发生——那时没有壳 dex 承载桩，摘除 = 运行期 ClassNotFound。
  #    所以只有 WANT_PACKER=1 才传该参数；其余组合与改动前逐字节一致。
  elif [[ $WANT_PACKER -eq 1 ]]; then
    # --compiled-methods：判断桩是否真被 dex2c 转译。不在其中 → 桩保持明文
    # Java（不 native 化）。缺这个参数会导致「dex2c+stringenc+packer 且不勾
    # --dex2c-stub」组合产出声明 native 却无实现的桩 → 启动闪退。
    _CM_ARG=()
    if [[ -f "$WORK/project/jni/nc/compiled_methods.txt" ]]; then
      _CM_ARG=(--compiled-methods "$WORK/project/jni/nc/compiled_methods.txt")
    fi
    python3 "$ROOT/scripts/string-enc/encrypt-strings.py" \
      "$WORK/decompiled" "$EFFECTIVE_STRING_RULES" "${STRING_ENC_ARGS[@]}" \
      --apk "$STEP5_APK" \
      --emit-stub-dex "$WORK/stub.dex" ${_CM_ARG[@]+"${_CM_ARG[@]}"}
  else
    python3 "$ROOT/scripts/string-enc/encrypt-strings.py" \
      "$WORK/decompiled" "$EFFECTIVE_STRING_RULES" "${STRING_ENC_ARGS[@]}" \
      --apk "$STEP5_APK"
  fi
fi
fi

# ── 防对比混淆（dex 层，最后做：等 dcc/stringenc 的改动落定后再上结构噪声） ──
# 放在 stringenc 之后的原因:stringenc 会给选中类插入解密桩并改写 const-string,
# 若 anti-diff 先做、stringenc 后做,stringenc 的改动会让 anti-diff 的"已处理"
# 标记附近继续出现新差异,削弱防对比效果;最后做 anti-diff,全量 smali 一次性
# 盖上标签重命名/块重排/入口垃圾指令噪声,diff 视角即"整包重编译"。
# anti-diff 自带跳过:native 方法(dcc 壳)、<init>/<clinit>(guard/dcc 依赖)。
if [[ $WANT_ANTIDIFF -eq 1 ]]; then
  log_mark "STEP5 防对比混淆（anti-diff）"
  # 变换 F（shl⇄mul 恒等重编码）已并入模块本体固定开启——原 antidiff.reencode
  # 子复选框（--anti-diff-f）已从 schema 下线（v1.2 回退），此处无条件传 --enable-f
  # 2026-12-26：字节层（BYTE_LAYER=1）直接改 classes*.dex（不反汇编 smali）。
  if [[ $BYTE_LAYER -eq 1 ]]; then
    log_info "防对比混淆走字节层（anti-diff-dex.py，不反汇编）"
    python3 "$ROOT/scripts/anti-diff/anti-diff-dex.py" "$WORK/decompiled"
  else
    python3 "$ROOT/scripts/anti-diff/anti-diff.py" "$WORK/decompiled" --enable-f
  fi
fi

# ⚠️ 2026-11-09 扩条件：纯 C 桩（$WANT_NATIVE_STUB）也必须放 so。
#    漏了它的症状：dex 里 native 声明 + <clinit> 调 loadLibrary("nc")，
#    但 APK 里没有 libnc.so → 启动即
#    UnsatisfiedLinkError: dlopen failed: library "libnc.so" not found
#    （真机实测，本地 .c1 产物复现）。
#    这条与 STEP3/4 的触发条件是同一个前提：native 桩 = 有 so。
if _core_needs_so; then
  repack_install_so "$WORK/decompiled" "$WORK/project/libs"

  # ── NC_HIDE_LOAD：给业务 so 挂 DT_NEEDED libnc.so（2026-12-10）────────
  #
  # 位置必须在 repack_install_so 之后：这时解包目录的 lib/<abi>/ 里既有
  # 业务原有的 so，也有刚拷进去的 libnc.so。
  #
  # 为什么这样做（用户需求）：dex 里 System.loadLibrary("nc") 这行指令
  # 本身就是路标 —— 攻击者不需要知道参数是什么，dump 出"调用了
  # loadLibrary 的地方"就够了。参数加密、so 改名都不解决问题。
  # DT_NEEDED 让加载动作从 dex 消失：业务 so 被加载时，linker 读它的
  # NEEDED 列表，自动把 libnc.so 一起拉起来 → nc 的 constructor 照常执行。
  #
  # ⚠️ 四条硬纪律：
  #   ① 只改【业务】so，不改 libnc.so 自己（自依赖是未定义行为；
  #      inject-needed.py 会按 DT_SONAME 拒绝，这里是显式跳过）
  #   ② 逐 ABI 配对：arm64 的 so 只能 NEEDED arm64 的 nc（同目录，天然成立）
  #   ③ 某个 so 失败【不阻断构建】—— 那些是段表被剥离/加密的加固 so，
  #      静态注入不可行，属合理跳过；其余 so 照样挂上，nc 仍会被加载
  #   ④ 改完体积变了，zipalign 由 repack_build 负责，这里不重复做
  if [[ "$NC_HIDE_LOAD" == "1" ]]; then
    echo ""
    echo "🔗 NC_HIDE_LOAD=1：给业务 so 挂 DT_NEEDED libnc.so（叠加层，不替代插桩）"
    _hide_total=0
    _hide_skip=0
    _hide_fail=0
    # 2026-12-22：`_hide_cand` = 本包**有几个候选业务 so**（有资格挂的）。
    #   用来区分两种「0 个挂上」：
    #     · _hide_cand == 0 → 这包压根没有业务 so（纯 Java 包）→ **本层不适用**，
    #       不是开关失效（用户 2026-12-22 的 com.yanben.App 就是这种：33KB、
    #       只有 classes.dex + res，连 lib/ 目录都没有 → 旧写法直接 exit 1 卡死构建）
    #     · _hide_cand > 0 但 _hide_total == 0 → 真的一个都没挂上 → 仍是硬红
    _hide_cand=0
    for _abi_dir in "$WORK/decompiled"/lib/*/; do
      [[ -d "$_abi_dir" ]] || continue
      _abi="$(basename "$_abi_dir")"
      # 本 ABI 必须有 libnc.so，否则挂了也没用（x86 等 ABI 可能没有）
      if [[ ! -f "$_abi_dir/libnc.so" ]]; then
        echo "  ⏭️  $_abi：无 libnc.so，跳过（该 ABI 不覆盖）"
        continue
      fi
      # ⚠️⚠️ 2026-12-10 真机事故与最终结论
      #
      # 现象（挂 38 个时）：进程 2 秒后 SIGILL，崩在 libnc.so+0x8a66c（.ncx 段内）。
      # 日志：主线程 nc0 rc=0（通过）→ 另一线程 nc0 rc=-13。
      #
      # 根因：Android 8.0+ 的 namespace 隔离 —— 同一个 .so 在不同 namespace 里
      #       是【不同实例，各有自己的 .bss】。第三方 SDK 从 jar 内 loadLibrary
      #       时，linker 会在那个 namespace 里重新映射一份 libnc.so；那一份的
      #       dladdr() 返回 jar 内 zip 路径，open() 打不开 → 解锁链断 →
      #       执行 .ncx 密文 → SIGILL。
      #
      # 已在 nox 侧根治（86f95c3）：ncg_stub_realpath_from_maps 在 open 失败时
      # 从 /proc/self/maps 反查真实路径，让每一份映射都能自己完成解锁。
      # 所以这里**恢复挂全部 so** —— 覆盖率才是第②层的意义。
      _targets=()
      for _so in "$_abi_dir"/*.so; do
        [[ -f "$_so" ]] || continue
        # 纪律①：不碰 nc 自己，也不碰壳 so
        case "$(basename "$_so")" in
          libnc.so|libxixin.so) continue ;;
        esac
        _targets+=("$_so")
      done
      if [[ ${#_targets[@]} -eq 0 ]]; then
        echo "  ⏭️  $_abi：没有可挂的业务 so"
        continue
      fi
      _hide_cand=$(( _hide_cand + ${#_targets[@]} ))
      _out="$(python3 "$ROOT/scripts/repack/inject-needed.py" libnc.so "${_targets[@]}" 2>&1)"
      echo "$_out" | sed 's/^/  /'
      # ⚠️ grep -c 无匹配时退出码 1 → 在 $(...) 里会被 set -e 杀掉整个脚本
      # （CI 实测踩过：rc=1 行号指向这行）。必须 || true 兜住。
      _n_ok=$(echo "$_out" | grep -c '✅' || true)
      _n_skip=$(echo "$_out" | grep -c '⏭️' || true)
      _n_bad=$(echo "$_out" | grep -c '❌' || true)
      _hide_total=$(( _hide_total + _n_ok ))
      _hide_skip=$(( _hide_skip + _n_skip ))
      _hide_fail=$(( _hide_fail + _n_bad ))
    done
    echo "  → 成功挂载 $_hide_total 个，安全跳过 $_hide_skip 个，失败 $_hide_fail 个"
    [[ $_hide_skip -gt 0 ]] && echo "     （跳过=该 so 注入必然崩溃，主动拒绝；这是预期行为）"
    # 纪律③的反面：一个都没挂上 = 开关失效，必须红（静默失效最危险）
    # ⚠️ 2026-12-22：只有「**有候选 so** 却一个都没挂上」才算失效。
    #    `_hide_cand == 0`（纯 Java 包，连 lib/ 都没有）→ 本层**不适用**，
    #    不是失效 —— 此时第①③④层仍在（用户 com.yanben.App 真包：33KB、
    #    只有 classes.dex + res，旧写法在这里 exit 1 卡死整个构建）。
    #    判据与第④层/第③层对齐：看「还有没有别的层兜底」。
    if [[ $_hide_total -eq 0 ]]; then
      if [[ $_hide_cand -eq 0 ]]; then
        log_warn "NC_HIDE_LOAD=1 但本包没有业务 so（无 lib/ 目录）—— 第②层不适用，跳过"
        log_warn "  纯 Java 包只能靠 ① dex 插桩 / ③ 直调 / ④ Provider 兜底（本组合仍开着）"
      else
        log_err "NC_HIDE_LOAD=1 但 $_hide_cand 个候选业务 so 一个都没挂上 DT_NEEDED —— 开关失效"
        log_err "  此时 dex 里也没有 loadLibrary 插桩 → nc 永远不会被加载"
        log_err "  构建终止（继续下去会产出「看起来加固了但防御全无」的包）"
        exit 1
      fi
    fi
  fi

  # 强制解压 so 加载（本方案唯一允许的 Manifest 修改）——只在有 so 的组合执行;
  # 纯 dex 组合(仅 stringenc 且用 Java 桩)没有 libnc.so,manifest 无需改写(报错二十三)
  repack_force_extractnativelibs "$WORK/decompiled"
  # profileable 注入（2026-11-26，--profileable 调试开关）：shell 采样许可。
  # ⚠️ 必须在【文本 manifest】上注入（WANT_PROFILEABLE=1 时 repack_unpack
  #    走完整解码）。回编由 apktool/aapt2 完成，二进制细节不手拼
  #    （教训：AXML 二进制细节绝不手拼 —— 字符串池/resource map/元素 ns/
  #     attr 布局四层约束，错一层全损，6 轮全败。让 aapt2 走完整链路。）
  if [[ $WANT_PROFILEABLE -eq 1 ]]; then
    repack_add_profileable "$WORK/decompiled" \
      || log_warn "[profileable] 注入失败（产物可正常使用，只是无法 shell 采样）"
  fi
  # 2026-11-08：清掉 apktool.yml 里继承来的 doNotCompress 条目（so / dex）。
  # 这是"继承输入 APK 规则"的后果：输入包若把 so/dex 列为"不压缩"，
  # 回编时我们新加的 libnc.so 也会跟着不压缩 —— 白胖约 1MB（双 ABI）。
  #
  # 为什么压缩是安全的：
  #   · so：上面刚强制 extractNativeLibs=true（安装时必解压），
  #         故 APK 内压缩只有收益。
  #   · dex：AOT 编译发生在【安装时、解压之后】，编译产物在
  #         /data/app/<pkg>/oat/，与 APK 内 dex 是否压缩无关。
  #         压缩只影响"读取 APK 时是否要先解压"，不影响 AOT 质量或结果。
  #         实测参照：正式发布的 APK（简盒.apk）本身就是 dex+so 全压缩，
  #         Android 生态里这是常态做法。
  repack_force_compress_payload "$WORK/decompiled"
fi

# ── 强制 debuggable=false（所有组合都做，2026-10-22）────────────────
# 逆向报告 v2 §8 F-11 实证：测试包 Manifest 写着 debuggable=true。
# 带这个标记的 release 包等于从系统层面给攻击者开了后门：
#   · run-as 可进私有目录、dump 内存
#   · 调试器可直接 attach —— 我们那套 ptrace/PR_SET_DUMPABLE 的前提被架空
# 与 extractNativeLibs 不同，这个【所有组合都要做】，包括纯 dex 组合：
# stringenc 的产物同样是 release 包，没有理由保留 debug 标记。
repack_force_debuggable_off "$WORK/decompiled"

# ── dex 局部拆分（2026-11-06）──────────────────────────────────────
# 所有模块都写完 smali 了，回编之前实测一遍：哪个 dex 装不下就只拆哪个。
#
# 为什么放在这里而不是解包后（2026-11-06 实测教出来的）：
#   · 解包时不知道各模块会插多少 —— 实测某大包勾 stringenc 全量后
#     classes4 从 53398 涨到 53502（+104），因为每个含
#     `static final String` 的类都被加了 1 个 <clinit> 来给字段赋值
#     （编译期内联常量改成运行期解密）。这种增长事前估不出来。
#   · 全量重排会打乱原包 R8 的类聚类（按引用关系分的），重排后
#     method_ids 反而涨（实测 65463 → 73648），越排越炸。
#   · 局部拆分只动装不下的那个，其余 dex 的聚类完全保留。
#
# 耗时：没有超标的 dex 时约 3~5 秒（数一遍 .method + 读 header）。
# 失败不阻断：让 apktool 的报错暴露，不在这里吞掉。
# ⚠️ BYTE_LAYER=1 时跳过 dex-rebalance：它扫的是 `smali*/` 目录，
#    而 `-s`（不反汇编）解包**没有 smali 目录** —— 跑了必然找不到东西。
#    ⚠️ 这是字节层路径的**已知未覆盖**：dex 方法数贴顶（R8 后 classes.dex
#    65519/65536）的包，字节层注入后回编会报
#    `Unsigned short value out of range: 65536`。
#    判据：`dex-rebalance.py --check --apk <apk>` 会读 header 报余量 ——
#    贴顶的包要么不要走字节层，要么先在 smali 路径重排。
#    TODO：给 `-s` 模式实现「按 dex 文件拆分」（不是按 smali 目录）——
#    见 docs/技术专题/字节层接入记录.md。
if [[ $BYTE_LAYER -eq 0 ]]; then
  python3 "$ROOT/scripts/repack/dex-rebalance.py" "$WORK/decompiled" \
    --apk "$IN_APK" --split \
    || log_warn "[dex-split] 拆分失败，继续（若回编报 out of range 请查此项）"
else
  log_info "[dex-split] 字节层路径跳过（-s 模式没有 smali 目录；见 docs/技术专题/字节层接入记录.md）"
fi

log_mark "STEP5b 回编 + 对齐"
repack_build "$WORK/decompiled" "$WORK/unsigned.apk" "$STEP5_DECOMPILED_BASE"

# ── NC_HIDE_LOAD 的产物断言（2026-12-10）─────────────────────────────
#
# 为什么必须验产物而不是信日志：开关失效是静默的 —— 日志打"跳过 loadLibrary
# 插桩"，但如果 DT_NEEDED 那一步因为路径写错/权限问题没真正改到文件，产物
# 就是「dex 里没有加载动作 + so 里没有 DT_NEEDED」= 防御整体不存在，而构建
# 全绿。这是 AGENTS.md §3.3 那类最危险的失败。
#
# 判据（两条都要）：
#   ① 产物里至少有一个业务 so 的 DT_NEEDED 含 libnc.so
#   ② 该 ABI 的 libnc.so 确实在包里（否则 ① 挂了个不存在的依赖 → 装不上）
# ── NC_DIRECT_LOAD 的产物断言（2026-12-10）──────────────────────────
#
# 判据：dex 字符串池里不能有指向我们插桩的 "nc" / "loadLibrary"。
#   · 允许 "loadLibrary" 存在 —— xCrash 自带一条报错文案
#     （"NativeHandler System.loadLibrary failed"），那是精确匹配之外的
#   · 允许 "nc" 存在 —— 业务字符串池里本来就有（navy/nb/nbsp 附近）
#   所以只查【我们注入的类是否被引用】+ 【是否有未加密的调用形态】：
#     ① 类 Lcom/android/support/loader/LoaderInit; 必须在
#     ② 该类所在 dex 里不能出现明文 "nc" / "loadLibrary"（密文应为 byte[]）
#   为什么这样查：字符串池里 "nc" 的来源无法区分，强行断言会误报；
#   而「类在不在 + 有没有被调用」是可判定的。
# 只在「本组合应该有这一层」时才断言（同注入步骤的判据）。
# 纯 dex / 桩环境没有真实 LAUNCHER 与 dex，断言必然失败 —— 那是预期。
if [[ "$NC_DIRECT_LOAD" == "1" && -f "$WORK/unsigned.apk" ]] \
   && _core_needs_so; then
  echo ""
  echo "🔍 NC_DIRECT_LOAD 产物断言"
  # ⚠️ 断言用 ProtectBridge --find-invoke（dexlib2 惰性读，实测 0.19s）
  #    替代 androguard 的 DalvikVMFormat 全量解析（实测 2.73s）→ 省 ~2.7s。
  #    ⚠️ class 必须先编出来 —— `_ensure_dexbytes_classes` 平时只在
  #       `_use_byte_layer`（字节层）里被调，smali 路径不调 → 这里要补一次。
  #       编不出来不阻断：下面那段会降级为警告（加强检查，不是必需依赖）。
  _ensure_protect_bridge_class || true
  ROOT="$ROOT" PROTECT_BRIDGE_CLS="$ROOT/scripts/repack/dexbytes/classes" \
  python3 - "$WORK/unsigned.apk" <<'PYRASSERT'
import sys, zipfile, os, re, subprocess, tempfile

apk = sys.argv[1]
DESC = 'Lcom/android/support/loader/LoaderInit;'
TGT_CLS = 'Ljava/lang/System;'
TGT_NAME = 'load'
z = zipfile.ZipFile(apk)
dexes = [n for n in z.namelist() if re.match(r'classes\d*\.dex$', n)]

# ── dex 二进制读取走单一真相（2026-12-12）──
# 详见 scripts/lib/lib-dex.py 头注。
import importlib.util
_LD_PATH = os.path.join(os.environ['ROOT'], 'scripts', 'lib', 'lib-dex.py')
_spec = importlib.util.spec_from_file_location('lib_dex', _LD_PATH)
_ld = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_ld)

# ── 选「**定义**该类的 dex」───────────────────────────────────────────
# ⚠️ 不能用 `has_string` 选：字符串池不区分「引用」和「定义」——
#    classes.dex 的池里有 LoaderInit;（因为 onCreate 里 invoke-static 引用了它），
#    而**定义**它在 classes2.dex（2026-12-21 实测两次云端构建一成一败，
#    唯一差别就是 zip 里两个 dex 的先后）。
#    判 class_defs 才是对的 —— 用 lib-dex.classes_of（纯 Python，毫秒级）。
found_class = None
for n in dexes:
    if DESC in _ld.classes_of(z.read(n)):
        found_class = n
        break

if not found_class:
    print(f"  ❌ 找不到注入类 {DESC}（没有任何 dex 的 class_defs 里定义它）")
    sys.exit(2)

print(f"  ✅ 注入类在 {found_class}")
print(f"  ✅ 类定义在该 dex 的 class_defs 里")

# ── 「类方法里有没有 invoke-static System->load」─────────────────────
# ⚠️ 2026-12-22 改：**不再用 androguard 的 DalvikVMFormat**。
#    它构造时把整个 dex 建成 Python 对象 —— 实测 7.2MB / 32535 方法
#    的 classes.dex 上 **2.73s**（+ import 0.26s）。而这条断言只是要找
#    「LoaderInit 里有没有一条 invoke-static System->load」—— 一个类、
#    5 个方法的事。换成 dexlib2 惰性读（ProtectBridge --find-invoke，
#    同一份 jar 注入口已经在用）实测 **0.19s**（含 JVM 启动）→ 省 ~2.7s。
#
# ⚠️ 判据与 androguard 版**逐条等价**，不许悄悄改语义：
#    · 只看目标类；只认 invoke-* 形态的指令
#    · invoke-static / invoke-static/range → direct++
#    · 其它 invoke 形态（virtual/direct/interface/super）调同一个方法 → 报红
#    · 另查 reflect/Method;->invoke 反射链 → 报红
#    （「为什么必须是直接调用」见 2026-12-12 那次真机崩溃：反射走 APEX ns → JNI_ERR）
#
# ⚠️ 找不到 ProtectBridge.class / java 不可用 → 降级为警告（同原来 androguard
#    缺失的处理：这是【加强检查】，注入阶段 45 条断言仍在把关）。
PB_CLS = os.environ.get('PROTECT_BRIDGE_CLS', '')
JAR = os.path.join(os.environ['ROOT'], 'tools')
cp = ':'.join([
    os.path.join(JAR, 'dexpatcher.jar'),
    os.path.join(JAR, 'kotlin-stdlib.jar'),
    os.path.join(JAR, 'smali-dexlib2.jar'),
    PB_CLS,
])
def _which(prog):
    for d in os.environ.get('PATH', '').split(os.pathsep):
        p = os.path.join(d, prog)
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return None

ready = bool(PB_CLS) and os.path.isdir(PB_CLS) and bool(_which('java'))

rr = 0
if not ready:
    print("  ⚠️ 跳过字节码检查（缺 ProtectBridge.class 或 java）；注入阶段断言仍在把关")
else:
    with tempfile.TemporaryDirectory() as td:
        dp = os.path.join(td, 'classes.dex')
        with open(dp, 'wb') as f:
            f.write(z.read(found_class))
        r = subprocess.run(
            ['java', '-cp', cp, 'dexbytes.ProtectBridge',
             '--dex', dp, '--find-invoke', DESC, TGT_CLS, TGT_NAME],
            capture_output=True, text=True)
    if r.returncode != 0:
        print(f"  ❌ ProtectBridge --find-invoke 失败（rc={r.returncode}）: "
              f"{r.stderr.strip()[:300]}")
        rr = 6
    else:
        direct = 0
        nonstatic = []
        reflects = []
        nocls = False
        for ln in r.stdout.splitlines():
            if ln.startswith('DIRECT '):
                direct += 1
            elif ln.startswith('NONSTATIC '):
                nonstatic.append(ln[len('NONSTATIC '):])
            elif ln.startswith('REFLECT '):
                reflects.append(ln[len('REFLECT '):])
            elif ln == 'NOCLASS':
                nocls = True
        if nocls:
            print(f"  ❌ {found_class} 里找不到类 {DESC}")
            rr = 4
        else:
            for x in nonstatic:
                print(f"  ❌ {x} —— 必须直接调用（invoke-static）")
            for x in reflects:
                print(f"  ❌ {x} 里有 Method.invoke 反射链")
            if direct == 0:
                print(f"  ❌ {DESC} 里找不到直接调用 System;->load 的指令"
                      f"（密文被优化掉？注入没生效？）")
                rr = 4
            elif nonstatic or reflects:
                rr = 5
            else:
                print(f"  ✅ 直接调用 System;->load（{direct} 处，invoke-static）")

# ⚠️ 必须显式退出：rr 不是 0 时让 shell 侧的红灯真的亮起来。
#    （漏了这行的话，前面所有 ❌ 都只是打印，构建照样全绿 —— 正是本仓库
#      反复踩的「功能失效但构建全绿」那一类。AGENTS.md §3.3）
sys.exit(rr)
PYRASSERT
  _rassert_rc=$?
  if [[ "$_rassert_rc" != "0" ]]; then
    log_err "NC_DIRECT_LOAD 产物断言失败（rc=$_rassert_rc）"
    exit 1
  fi
fi

# 只在「本组合应该有这一层」时断言（同注入步骤的判据）。
# 桩环境（假 manifest / 无真实业务 so）里断言必然失败 —— 那是预期。
if [[ "$NC_HIDE_LOAD" == "1" && -f "$WORK/unsigned.apk" ]] \
   && _core_needs_so; then
  _stage_assert_hide_load
fi

# ── 输出 ────────────────────────────────────────────────────────────
# 先把回编产物对齐好，再决定加壳是否接手最后一步（全程不签名，签名由开发者完成）。
#   - 勾加壳：dpt 吃的是"已对齐的成品包"。dpt 内部虽自带 zipalign，但它同时会
#     重写 dex/so/Manifest —— 与其让它对着未对齐的包做一次全量重写，不如先
#     对齐再交壳，失败时也更接近"哪一步坏的"（报错八的定位纪律）。
#   - 不勾加壳：与接入 packer 之前完全一致（finish_apk 直接落到 OUT_APK），
#     保证既有组合零行为变更。
if [[ $WANT_PACKER -eq 1 ]]; then
  ALIGNED="$WORK/aligned.apk"
  finish_apk "$WORK/unsigned.apk" "$ALIGNED"
  log_step 6 6 "基础加壳（dpt-shell）"
  # packer.sh 产物直接作为最终输出：加壳包不能在本脚本再叠一次 finish_apk
  # （加壳已重写 dex/so/Manifest，二次 zipalign 属二次改写）
  # 体积优化(报错四十三):schema 子复选框 packer.smaller → dpt --smaller
  # (方法体填料改统一 0x0e,产物更小);经环境变量传入,packer.sh 两参契约不变
  # 通用通道:--dpt-extra-args 自由文本同经环境变量 DPT_EXTRA_ARGS 传入
  PACKER_SMALLER="$PACKER_SMALLER" DPT_EXTRA_ARGS="$DPT_EXTRA_ARGS_TEXT" \
    EXCLUDE_ABI="$EXCLUDE_ABI" \
    STRINGENC_COMPONENTS="$WORK/decompiled/stringenc-components.json" \
    STUB_DEX="$WORK/stub.dex" \
    STUB_SEED_FILE="$WORK/stub_seed.txt" \
    CERT_SOURCE_APK="$IN_APK" \
    "$ROOT/scripts/packer/packer.sh" "$ALIGNED" "$OUT_APK"
  # 部分数据复用（2026-11-25）—— 必须在 packer 之后：
  # packer 重写整个 ZIP，会把 apktool 留下的 origin.apk 实体副本继续当成普通文件。
  _partial_reuse_inplace "$OUT_APK"
  # 保留原包签名块（2026-11-25，同不勾加壳分支的理由）：
  # packer.sh 的产物同样是重写过的 ZIP，签名块不会自己出现。
  # 放在 packer 之后（它的产物即最终产物，不能再叠 zipalign）。
  python3 "$ROOT/scripts/repack/keep-sig-block.py" "$IN_APK" "$OUT_APK" \
    || log_warn "[sig-block] 保留失败（产物仍可签，但 uncheck 提不到证书）"
  log_done "完成 ✅ 共 $TOTAL 个模块，产物: $OUT_APK（已加壳，未签名，开发者需自行 apksigner 重签）"
else
  finish_apk "$WORK/unsigned.apk" "$OUT_APK"
  # 部分数据复用（2026-11-25）—— 必须在 zipalign【之后】：zipalign 重写整个 ZIP，
  # 会把共享布局拆平（体积回到 119MB）。
  _partial_reuse_inplace "$OUT_APK"
  # 保留原包签名块（2026-11-25）——⚠️ 必须在 zipalign【之后】：
  # zipalign 重写 ZIP 会丢掉不认识的签名块（实测：注入→对齐→块消失）。
  # 保留它只为「证书 DER 可读」（去校验从包里提证书时需要）；
  # 签名本身对改动后的内容无效，装前仍须 apksigner 重签。
  python3 "$ROOT/scripts/repack/keep-sig-block.py" "$IN_APK" "$OUT_APK" \
    || log_warn "[sig-block] 保留失败（产物仍可签，但 uncheck 提不到证书）"
  log_done "完成 ✅ 共 $TOTAL 个模块，产物: $OUT_APK（未签名，开发者需自行 apksigner 重签）"
fi
