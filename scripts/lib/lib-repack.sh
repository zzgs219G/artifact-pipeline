#!/usr/bin/env bash
# lib-repack.sh — apktool 解包/注入/重打包公共库（source 使用，不直接执行）
#
# 抽取自旧 protect-sigcheck.sh / protect-sigcheck-only.sh / protect-dcc.sh 三处
# 几乎相同的"解包 → 放 so → 改 extractNativeLibs → 回编 → zipalign"逻辑
# （2025-09 三总控已合并为 protect.sh，本库继续为其唯一解包/回编实现）。
#
# 依赖：ROOT（仓库根，绝对路径）、MODULE_TAG 已由调用方设置。
# 历次报错教训固定在代码里：
#   - apktool d 不带 --force-manifest（报错五：文本 manifest 回编成灰包）
#   - --no-debug-info（报错八：剥离 debug_info，dex 缩小约 1.8MB）
#   - 二进制 AXML 用 patch-extractnativelibs.py 原位改写（报错五）
#   - apktool.jar 固定路径在开工前 require_file（空目录不被 git 跟踪的教训）

_lib_repack_guard() {
  if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    echo "❌ lib-repack.sh 是公共库，请用 source 引入" >&2
    exit 1
  fi
  : "${ROOT:?使用 lib-repack.sh 前必须设置 ROOT 为仓库根目录}"
}
_lib_repack_guard

# apktool.jar 独立放 tools/apktool.jar（2026-10-21 从 dcc.zip 原样提取，
# sha256 与 zip 内文件逐字节一致）。dcc 引擎连同 dcc.zip 已退役删除——
# apktool 是解包/回编核心链路，不该寄居在已下架引擎的分发包里，
# 且 15MB 的 jar 藏在 zip 里导致每次构建都要解压整个 dcc（23MB）。
# 现为 git 跟踪的独立文件，不再依赖任何解压步骤。
APKTOOL_JAR="$ROOT/tools/apktool.jar"

# repack_require_tools — 开工前校验 apktool.jar 存在
repack_require_tools() {
  require_file "$APKTOOL_JAR" "apktool.jar（tools/ 根下，git 跟踪）"
}

# repack_unpack <输出目录> <输入.apk>
repack_unpack() {
  local out="$1" apk="$2"
  # ⚠️ -r（不解资源）是历史默认：快，但 manifest 保持二进制 AXML。
  # 2026-11-26 加 WANT_PROFILEABLE 分支：profileable 注入需要【文本】
  # manifest + 完整资源上下文回编（手拼二进制 6 轮全败，见
  # 手拼 AXML 六轮全败的教训）。只有这个开关要文本态。
  # 云端 aapt2 正常，完整解码多花 2~3 分钟可接受。
  #
  # ⚠️ 2026-12-21 加 `-s`（不反汇编）分支：走字节层时（`_use_byte_layer`）
  # dex **原样**放在解包目录根部（`classes.dex` / `classes2.dex`…），
  # 没有 `smali*/` 目录 → 回编时 apktool **不汇编 smali**。
  # 实测（样本.apk）：`d -r -s` 0.36s / `b` 0.81s vs `d -r` 3.9s / `b` 10.7s。
  # ⚠️⚠️ `-s` 下 `--no-debug-info` **不生效**（不解 dex，没机会做）——
  #     实测解出的 classes.dex 仍有 887 个 debug_info。DexPatcher 已能处理
  #     （`insertBeforeReturn` 会丢掉目标方法的 debug_info_off）。
  if [[ "${WANT_PROFILEABLE:-0}" == "1" ]]; then
    java -jar "$APKTOOL_JAR" d -f --no-debug-info -o "$out" "$apk"
  elif [[ "${BYTE_LAYER:-0}" == "1" ]]; then
    java -jar "$APKTOOL_JAR" d -r -s -f --no-debug-info -o "$out" "$apk"
  else
    java -jar "$APKTOOL_JAR" d -r -f --no-debug-info -o "$out" "$apk"
  fi

  # ⚠️ dex 拆分【不在】这里做 —— 改为回编前局部拆分（protect.sh 的
  # repack_build 之前调 dex-rebalance.py --split）。
  # 原因（2026-11-06 实测）：解包时还不知道各模块会插多少东西，
  # 此时重排等于全量搬 8 万个文件（38 秒）且打乱原包 R8 的类聚类
  # （实测重排后 method_ids 反而从 65463 涨到 73648，回编更炸）。
  # 正确做法是等所有模块写完、回编之前，实测哪些 dex 装不下，
  # 只拆那几个。

  # 报错十八: 回编会把各 dex 版本全部降成 035(原始信息丢失),解包后先记录
  python3 "$ROOT/scripts/repack/patch-dex-version.py" save "$apk" "$out"
}


# repack_install_so <解包目录> <libs根目录> — 把编译产物里所有 ABI 的 .so 拷进解包目录
repack_install_so() {
  local decompiled="$1" libs_root="$2"
  local abi_dir abi
  for abi_dir in "$libs_root"/*; do
    [[ -d "$abi_dir" ]] || continue
    abi="$(basename "$abi_dir")"
    mkdir -p "$decompiled/lib/$abi"
    find "$abi_dir" -maxdepth 1 -name '*.so' -exec cp {} "$decompiled/lib/$abi/" \;
  done
}

# repack_force_extractnativelibs <解包目录> — 二进制 AXML 原位改写 extractNativeLibs=true
repack_force_extractnativelibs() {
  local decompiled="$1"
  local mf="$decompiled/AndroidManifest.xml"
  # 完整解码（WANT_PROFILEABLE=1）下 manifest 是文本：直接 sed。
  # 二进制态维持原 patch-extractnativelibs.py 原位改写。
  if head -c 4 "$mf" | grep -q $'\x03\x00\x08\x00'; then
    python3 "$ROOT/scripts/repack/patch-extractnativelibs.py" "$mf"
  else
    sed -i 's/android:extractNativeLibs="false"/android:extractNativeLibs="true"/g' "$mf"
    if grep -q 'android:extractNativeLibs="true"' "$mf"; then
      echo "ℹ️ extractNativeLibs 文本态已确保为 true"
    else
      log_warn "[extractNativeLibs] 文本 manifest 无该属性（原包未显式声明）——"
      log_warn "  回编后系统默认值视 targetSdk 而定，请核对产物"
    fi
  fi
}

# repack_add_profileable <解包目录> — 注入 <profileable android:shell="true"/>（2026-11-26）
#
# 为什么需要：simpleperf / am profile 对非 debuggable 包默认拒绝
#   （Process not debuggable, and not profileable by shell）。这一行
#   就是官方的采样许可开关（Android 10+），加了它 adb 能直接对包做
#   函数级 CPU 采样 —— 排障专用，正式产物不要加。
#
# 实现：manifest 在 -r 解包态是二进制 AXML；新增【元素】需要字符串池扩容
#   + chunk 偏移重算（axml_edit.py 的能力是加【属性】，不是加子元素）。
#   所以走 apktool --only-manifest 的文本形态中转：
#     ① apktool d --only-manifest 解出文本 manifest（含 apktool.yml 元数据）
#     ② 文本里插 <profileable android:shell="true"/>
#     ③ apktool b 只回编 manifest → 得一个中间 APK
#     ④ 从中间 APK 提取编好的 AXML，替换回 $WORK/decompiled/
#   ⚠️ 第①③需要 aapt2 —— 本地 Termux 的 aapt2 arm64 会 SIGILL（已知），
#     所以本函数实际只在云端跑。本地要跑就 export USE_SYSTEM_AAPT2。
# repack_add_profileable <成品.apk> — 注入 <profileable android:shell="true"/>（2026-11-26）
#
# 为什么需要：simpleperf / am profile 对非 debuggable 包默认拒绝
#   （Process not debuggable, and not profileable by shell）。这一行
#   就是官方的采样许可开关（Android 10+），加了它 adb 能直接对包做
#   函数级 CPU 采样 —— 排障专用，正式产物不要加。
#
# 实现：走 apktool 完整解码（文本 manifest）→ 插一行 → 正常回编。
#   为什么不用二进制手拼（2026-11-26 已删除那条路的实现）：AXML 要同时
#   满足字符串池 / resource map / 元素 ns / attrExt 布局四层约束，错一层
#   全损。实测 6 轮全败（MT 显示 <android:profileable/> 损坏形态）。
#   aapt2 在云端正常，让它走完整链路，多花 2~3 分钟换确定性。
repack_add_profileable() {
  local decompiled="$1"
  local mf="$decompiled/AndroidManifest.xml"
  [[ -f "$mf" ]] || { log_warn "AndroidManifest.xml 不存在，跳过 profileable"; return 1; }

  # 仅完整解码（WANT_PROFILEABLE=1 时 repack_unpack 走此路径）下 manifest
  # 是文本；二进制态(-r)无法安全注入（手拼 AXML 6 轮全败）。
  if head -c 4 "$mf" | grep -q $'\x03\x00\x08\x00'; then
    log_err "[profileable] manifest 是二进制 AXML（repack_unpack 未走完整解码）——"
    log_err "  注入需要文本态。检查 WANT_PROFILEABLE 分支是否生效。"
    return 1
  fi
  if grep -q "<profileable" "$mf"; then
    log_info "[profileable] 已存在，跳过"
    return 0
  fi
  # ⚠️⚠️ 2026-11-26 修正：<profileable> 是 <application> 的【子元素】。
  #   旧实现插在 `<application` 之前 → 变成 <manifest> 的直接子元素，
  #   aapt2 判为未知元素（静默忽略或报错），采样许可根本没生效，
  #   而当时没有任何测试或产物断言能发现这一点。
  #   正确插法：定位 <application ...> 标签的闭合尖括号，插在其后。
  python3 - "$mf" <<'PY'
import re, sys
p = sys.argv[1]
s = open(p, encoding='utf-8').read()
m = re.search(r'<application\b', s)
if not m:
    sys.exit("[profileable] manifest 里没有 <application>，无法注入")
j = s.find('>', m.end())
if j < 0:
    sys.exit("[profileable] <application> 标签未闭合")
s = s[:j + 1] + '\n        <profileable android:shell="true"/>' + s[j + 1:]
open(p, 'w', encoding='utf-8').write(s)
print("[profileable] 已注入 <application> 内")
PY
  # 产物侧断言：注入后必须真的落在 <application> 与 </application> 之间
  python3 - "$mf" <<'PY' || return 1
import re, sys
s = open(sys.argv[1], encoding='utf-8').read()
m = re.search(r'<application\b[^>]*>(.*?)</application>', s, re.S)
if not m:
    sys.exit("[profileable] 解析不到 <application> 体，注入无效")
if '<profileable' not in m.group(1):
    sys.exit("[profileable] <profileable> 不在 <application> 内（aapt 会忽略）")
print("[profileable] 已确认在 <application> 子元素位置")
PY
  log_info "[profileable] 注入完成（回编由 apktool/aapt2 完成，二进制细节不手拼）"
}

# repack_force_compress_payload <解包目录> — 从 apktool.yml 的 doNotCompress 删掉 so / dex
#
# ── 为什么必须做（2026-11-08）─────────────────────────────────────
#   apktool 解包时会把【输入 APK 的实际情况】记进 apktool.yml：
#   若输入的 so/dex 是 STORED（不压缩），就写 `- so` / `- dex`；
#   回编时按这两条把所有 .so/.dex 一律 STORED —— 包括我们新加的 libnc.so。
#
#   实测两个真实输入，差异只来自这条规则：
#     简盒.apk（正式包）  doNotCompress 无 so/dex → 回编产物 dex+so 全压缩
#     demo_1.0.apk（测试包）doNotCompress 有 so/dex → 回编产物全 STORED
#   demo 那条路实测白占：libnc.so 608936 → 608936（双 ABI 约 1.2 MB），
#   classes.dex 1423839 → 1423839（约 700 KB）。
#
# ── 为什么压缩 so 安全 ──────────────────────────────────────────
#   压缩 so 与"能否加载"的唯一冲突点：
#     extractNativeLibs=false 时，系统直接把 APK 内 lib 目录 mmap，
#     此时 so 必须 STORED + 4KB 页对齐；压缩则装不上。
#   而本流水线【无条件强制 extractNativeLibs=true】
#   （repack_force_extractnativelibs，与 repack_install_so 同一步执行），
#   true = 安装时解压到 /data/app/<pkg>/lib/。既然必解压，APK 内就该压缩。
#
# ── 为什么压缩 dex 也安全 ───────────────────────────────────────
#   AOT（dex2oat）发生在【安装时、解压之后】，产物落在
#   /data/app/<pkg>/oat/<abi>/*.odex|*.vdex，与 APK 内 dex 是否压缩无关。
#   压缩只影响"读 APK 时是否要先解压"这一层，不影响 AOT 质量或结果。
#   生态佐证：正式发布的 APK（简盒.apk）本身就是 dex+so 全压缩，
#   市面上绝大多数 APK 也是如此 —— 这是常态，不是特例。
#
# ⚠️ `arsc` / `png` / `webp` / `assets/*.prof` 一律不动：
#     resources.arsc 的不压缩是 AAPT 的硬约束（资源偏移需页对齐）；
#     png/webp 本身已压缩，再压无用且可能影响资源加载。
#
# ⚠️ 幂等：yml 里没有 so/dex 条目时原样返回（输入本来就是压缩的包）。
repack_force_compress_payload() {
  local decompiled="$1"
  local yml="$decompiled/apktool.yml"
  [[ -f "$yml" ]] || return 0
  python3 - "$yml" <<'PY'
import sys, re, io

# 要强制压缩的条目。语义见函数头注释。
TARGETS = ('so', 'dex')

path = sys.argv[1]
with io.open(path, 'r', encoding='utf-8') as f:
    lines = f.read().split('\n')

out = []
in_section = False
removed = {}
for ln in lines:
    if re.match(r'^doNotCompress\s*:', ln):
        in_section = True
        out.append(ln)
        continue
    if in_section:
        # 列表项形如 "- so" / "- dex"；遇到非列表行则离开该段
        m = re.match(r'^\s*-\s*(.+?)\s*$', ln)
        if m is None:
            in_section = False
            out.append(ln)
            continue
        name = m.group(1)
        if name in TARGETS:
            removed[name] = removed.get(name, 0) + 1
            continue          # 丢掉这一行
        out.append(ln)
        continue
    out.append(ln)

if removed:
    with io.open(path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(out))
    detail = ', '.join('%s x%d' % (k, v) for k, v in sorted(removed.items()))
    print('  [repack] doNotCompress: 已移除 %s → 这些条目将被压缩' % detail)
else:
    print('  [repack] doNotCompress: 无 so/dex 条目，保持不变（输入本来就是压缩的）')
PY
}

# repack_build <解包目录> <输出未对齐.apk> [底包.apk]
#
# 2026-12-27：给了底包且不是 profileable 完整解码模式时，优先走
# `scripts/repack/fast-repack.py`（字节层 -s：未改动条目原压缩字节复用，
# 只重压改动/新增条目；支持多线程）；不适用（smali 模式 / ZIP64 等）或失败
# 自动回落 `apktool b`，产物行为不变。
repack_build() {
  local decompiled="$1" out="$2" base="${3:-}"
  local fast_ok=0
  if [[ -n "$base" && -f "$base" && "${WANT_PROFILEABLE:-0}" != "1" \
        && -f "$ROOT/scripts/repack/fast-repack.py" ]]; then
    if python3 "$ROOT/scripts/repack/fast-repack.py" "$base" "$decompiled" "$out"; then
      fast_ok=1
    else
      echo "⚠️ [repack] fast-repack 不适用/失败，回落 apktool b"
      rm -f "$out"
    fi
  fi
  if [[ $fast_ok -ne 1 ]]; then
    java -jar "$APKTOOL_JAR" b -o "$out" "$decompiled"
  fi
  # 报错十八: 回编后按解包时记录的原始版本逐 dex 恢复(只升不降,
  # max(原版本, minSdk 推导下限)),对任意 App/minSdk 组合通用。
  # fast-repack 路径已在压缩前把版本改好（省掉回编后的整包 raw-copy 重写）。
  if [[ $fast_ok -ne 1 ]]; then
    python3 "$ROOT/scripts/repack/patch-dex-version.py" restore "$out" "$decompiled"
  fi
}

# repack_force_debuggable_off <解包目录> — 强制 debuggable=false
#
# 为什么必须做（2026-10-29 外部实测报告 §3.2）：
#   实测测试 APK 的 Manifest 写着 debuggable=true。带这个标记的 release 包：
#     · `run-as <pkg>` 可进应用私有目录，读写文件、dump 内存
#     · 调试器可直接 attach —— 我们那套 ptrace(TRACEME) / PR_SET_DUMPABLE
#       全部建立"不许被调试"的前提，debuggable=true 等于从系统层面给开了后门
#     · `am set-debug-app` 等工具链全线可用
#
# ⚠️ 与 extractNativeLibs 不同：debuggable 属性【可能不存在】。
#   不存在时的语义就是 false（Android 默认），所以脚本对"属性不存在"
#   返回成功而非报错 —— 绝大多数正常 App 本来就不写这个属性，
#   若照搬 extractNativeLibs 的"缺则报错"，会让绝大多数包构建失败。
repack_force_debuggable_off() {
  local decompiled="$1"
  local mf="$decompiled/AndroidManifest.xml"
  # 解包可能产出二进制 AXML（-r 模式），也可能被 apktool 转成文本 XML。
  # 文本形态下 patche 方式不同 —— 先探测，避免把文本 XML 喂给二进制解析器。
  if [ ! -f "$mf" ]; then
    log_warn "AndroidManifest.xml 不存在，跳过 debuggable 处理"
    return 0
  fi
  if head -c 4 "$mf" | od -An -tx1 | tr -d ' \n' | grep -q '^03000800$'; then
    python3 "$ROOT/scripts/repack/patch-debuggable.py" "$mf"
  else
    # 文本 XML：apktool 未加 -r 时会解码成文本。用属性替换处理。
    if grep -q 'android:debuggable="true"' "$mf"; then
      sed -i 's/android:debuggable="true"/android:debuggable="false"/g' "$mf"
      log_info "debuggable → false（文本 XML）"
    else
      log_info "debuggable 已是 false 或未设置（文本 XML），跳过"
    fi
  fi
}
