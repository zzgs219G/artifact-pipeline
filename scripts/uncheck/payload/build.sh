#!/usr/bin/env bash
# build.sh — 载荷编译链（两段式）
#
#   SigFix.java / SigFixApp.java / SigFixAtomic.java → javac → d8 → boot.dex（进 App 的 classesN.dex）
#   SigFixImpl.java                                  → javac → d8 → payload.dex（进 assets，运行时投放）
#   usign_hook.c     → clang → libusign_{arm64,armv7}.so          （进 lib/{abi}/，
#                                                                 shadowhook 静态链入）
#
# 第三段是 native 层 APK 路径重定向（补 Java 层 hook 覆盖不到的路径）：
#   App 自己 ZipFile(base.apk) 读签名 / native so 解析 APK Signing Block。
# 只在 host 有 NDK 时才编；没有 NDK 则跳过并警告（Java 层仍可用）。
#
# ⚠️ 为什么必须两段（2026-11-21 真机实测后重构）：
#   目标是反射访问隐藏 API，而 Android 9+ 的拦截判定依据是
#   **加载该 Class 的 DexFile 的 domain**。
#   同一个 dex 里的类，domain 就是应用域 → 反射被拦
#   （实测 Android 17：setHiddenApiExemptions 直接 blocked，
#    报 NoSuchMethodException，hook 完全装不上）。
#
#   而用 `new DexFile(path)`（不传 ClassLoader）加载的 dex 会走
#   BootClassLoader，其 domain 是平台域 → 不受拦截。
#   所以「真正干活的类」必须单独成一个 dex 文件，
#   由引导器（SigFix，留在 App 的 dex 里）在运行时投放 + 加载。
#
#   把两者编在同一个 dex 里，或让 SigFixImpl 跟 App 一起被打包 —— 都会
#   退回应用域，绕不过去。这是本模块最核心的一条结构约束。
#
# 用法: build.sh [输出目录](默认 payload/)
# 依赖: javac / tools/d8.jar($SIGFIX_D8) / android.jar($SIGFIX_ANDROID_JAR)
# U3（2027-01-01）：CLI 已改为纯 dex/zip 装配，不再生成 smali，也不需要 apktool。
set -euo pipefail

_HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
_ROOT="$(dirname "$(dirname "$(dirname "$_HERE")")")"        # payload → uncheck → scripts → 仓库根

SRC_BOOT="$_HERE/src/com/nc/uncheck/SigFix.java"
SRC_IMPL="$_HERE/src/com/nc/uncheck/SigFixImpl.java"
OUT_DIR="${1:-$_HERE}"

D8_JAR="${SIGFIX_D8:-$_ROOT/scripts/string-enc/tools/d8.jar}"

ANDROID_JAR="${SIGFIX_ANDROID_JAR:-}"
if [ -z "$ANDROID_JAR" ]; then
  for cand in \
    "$HOME/tmp/toolchain/android-all.jar" \
    "$HOME/android-sdk/platforms/android-37/android.jar" \
    "$HOME/android-sdk/platforms/android-36/android.jar" \
    "${ANDROID_HOME:-$HOME/android-sdk}/platforms/android-37/android.jar" \
    "${ANDROID_HOME:-$HOME/android-sdk}/platforms/android-36/android.jar"
  do
    [ -f "$cand" ] && { ANDROID_JAR="$cand"; break; }
  done
fi

for f in "$SRC_BOOT" "$SRC_IMPL" "$D8_JAR"; do
  [ -f "$f" ] || { echo "❌ 缺依赖: $f" >&2; exit 1; }
done
[ -n "$ANDROID_JAR" ] && [ -f "$ANDROID_JAR" ] \
  || { echo "❌ 找不到 android.jar，请设 SIGFIX_ANDROID_JAR=<path>" >&2; exit 1; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# ── native 层（可选：需要 NDK）─────────────────────────────────────────
# 没有 NDK 时跳过，产物少两个 so —— Java 层 hook 仍然工作，
# 只是 App 自读 APK / native 解析签名块这两条路径不会被覆盖。
echo "==> native 层（APK 路径重定向）"
if bash "$_HERE/c/build-native.sh"; then
  : # build-native.sh 自己会打印产物
else
  echo "⚠️ native 层编译失败（缺 NDK？），跳过。"
  echo "   Java 层 hook 仍可用，但 App 自读 APK 的签名校验不会被绕过。"
  echo "   要补：装 Android NDK 后重跑本脚本。"
fi

echo "==> javac (android.jar = $ANDROID_JAR)"
mkdir -p "$WORK/src/com/nc/uncheck" "$WORK/classes"
# 只在临时副本里替换占位符，仓库源码保持占位符形态
cp "$SRC_BOOT" "$WORK/src/com/nc/uncheck/SigFix.java"
# 其余源文件原样拷过去（SigFixImpl / ArtProbe / Probe ... 新增文件自动纳入）
for f in "$_HERE"/src/com/nc/uncheck/*.java; do
  b=$(basename "$f")
  [ "$b" = "SigFix.java" ] && continue
  cp "$f" "$WORK/src/com/nc/uncheck/$b"
done
# 证书改为运行时从 assets/nc_sigfix/sigfix.json 读取，dex 里不再烘焙任何
# 目标相关数据 —— dex 因此是**静态资产**，可入 git、可下载、可缓存。

# ⚠️ 不能把 javac 输出直接管道 grep 后 `|| true`：javac 失败会被管道吞掉，
# 后面只检查 SigFix/SigFixImpl 两个 class，其它类编译失败可能产出半套载荷。
JAVAC_LOG="$WORK/javac.log"
if ! javac -source 8 -target 8 -encoding UTF-8 \
      -bootclasspath "$ANDROID_JAR" -cp "$ANDROID_JAR" \
      -d "$WORK/classes" \
      "$WORK"/src/com/nc/uncheck/*.java >"$JAVAC_LOG" 2>&1; then
  echo "❌ javac 编译失败:" >&2
  grep -vE "^注|^Note|bootstrap class path|obsolete|Xlint" "$JAVAC_LOG" >&2 || cat "$JAVAC_LOG" >&2
  exit 1
fi
grep -vE "^注|^Note|bootstrap class path|obsolete|Xlint" "$JAVAC_LOG" || true

for c in SigFix SigFixImpl; do
  [ -f "$WORK/classes/com/nc/uncheck/$c.class" ] \
    || { echo "❌ javac 未产出 $c.class" >&2; exit 1; }
done

# ── 第一段：引导器 → boot.dex（进 App 的新 classesN.dex）──────────────────
echo "==> d8 引导器 (min-api 21)"
mkdir -p "$WORK/dex-boot"
# 引导器组：SigFix（生命周期注入用）+ SigFixApp（Manifest 挂载用）。
# 这两个类必须留在 App 的 dex 里（普通应用域），
# 只有 SigFixImpl 才需要进 payload.dex 由 BootClassLoader 加载。
BOOT_CLASSES=()
while IFS= read -r f; do
  base=$(basename "$f")
  case "$base" in
    SigFix.class|SigFix\$*|SigFixApp.class|SigFixApp\$*|SigFixAtomic.class|SigFixAtomic\$*) BOOT_CLASSES+=("$f") ;;
  esac
done < <(find "$WORK/classes/com/nc/uncheck" -name '*.class' | sort)
[ "${#BOOT_CLASSES[@]}" -gt 0 ] || { echo "❌ 引导器组为空" >&2; exit 1; }
echo "    引导器收 ${#BOOT_CLASSES[@]} 个 class"
java -cp "$D8_JAR" com.android.tools.r8.D8 --release --min-api 21 \
     --output "$WORK/dex-boot" "${BOOT_CLASSES[@]}"
[ -f "$WORK/dex-boot/classes.dex" ] || { echo "❌ 引导器 d8 失败" >&2; exit 1; }
mkdir -p "$OUT_DIR"
# 引导器 dex 直接作为独立产物保留：CLI U3 / jian_box 都把它追加为目标包的
# 新 classesN.dex（不需要 smali / 不需要回编）。
cp "$WORK/dex-boot/classes.dex" "$OUT_DIR/boot.dex"
rm -f "$OUT_DIR"/SigFix*.smali

# ── 第二段：实现类 → payload.dex（进 assets，运行时由 DexFile 加载）────
echo "==> d8 实现类 (min-api 21)"
mkdir -p "$WORK/dex-impl"
# 收集 com/nc/uncheck 下所有 class，但**排除引导器 SigFix**（它必须留在 App 的 dex 里）
IMPL_CLASSES=()
while IFS= read -r f; do
  base=$(basename "$f")
  case "$base" in
    SigFix.class|SigFix\$*|SigFixApp.class|SigFixApp\$*|SigFixAtomic.class|SigFixAtomic\$*) continue ;;   # 引导器组，不进 payload
  esac
  IMPL_CLASSES+=("$f")
done < <(find "$WORK/classes/com/nc/uncheck" -name '*.class' | sort)
[ "${#IMPL_CLASSES[@]}" -gt 0 ] || { echo "❌ payload 里没有任何 class" >&2; exit 1; }
echo "    payload 收 ${#IMPL_CLASSES[@]} 个 class"
java -cp "$D8_JAR" com.android.tools.r8.D8 --release --min-api 21 \
     --output "$WORK/dex-impl" "${IMPL_CLASSES[@]}"
[ -f "$WORK/dex-impl/classes.dex" ] || { echo "❌ 实现类 d8 失败" >&2; exit 1; }
cp "$WORK/dex-impl/classes.dex" "$OUT_DIR/payload.dex"

# ── 自检 ─────────────────────────────────────────────────────────────
echo "==> dex 自检"
python3 - "$OUT_DIR" <<'PY'
import os, sys

out_dir = sys.argv[1]
boot = os.path.join(out_dir, 'boot.dex')
payload = os.path.join(out_dir, 'payload.dex')
for p in (boot, payload):
    if not os.path.isfile(p):
        raise SystemExit(f'❌ 没有产出 {os.path.basename(p)}')
    if open(p, 'rb').read(4) != b'dex\n':
        raise SystemExit(f'❌ {os.path.basename(p)} magic 非法')

braw = open(boot, 'rb').read()
praw = open(payload, 'rb').read()
if b'com/nc/uncheck/SigFixImpl' in braw or b'Lcom/nc/uncheck/SigFixImpl;' in braw:
    raise SystemExit('❌ boot.dex 混入 SigFixImpl（两段必须严格分开）')
if not (b'Lcom/nc/uncheck/SigFix;' in braw or b'com/nc/uncheck/SigFix;' in braw):
    raise SystemExit('❌ boot.dex 里找不到 SigFix')
if not (b'Lcom/nc/uncheck/SigFixApp;' in braw or b'com/nc/uncheck/SigFixApp;' in braw):
    raise SystemExit('❌ boot.dex 里找不到 SigFixApp')
if b'Lcom/nc/uncheck/SigFixImpl;' not in praw and b'com/nc/uncheck/SigFixImpl' not in praw:
    raise SystemExit('❌ payload.dex 里找不到 SigFixImpl')
if b'com/nc/uncheck/SigFix;' in praw.replace(b'com/nc/uncheck/SigFixImpl', b'') \
        or b'Lcom/nc/uncheck/SigFix;' in praw:
    raise SystemExit(
        '❌ payload.dex 里混进了引导器 SigFix —— 两段必须严格分开，\n'
        '   否则实现类会退回应用域，BootClassLoader 绕法失效。')
print(f'✅ boot.dex: {len(braw)} B（SigFix + SigFixApp + SigFixAtomic）')
print(f'✅ payload.dex: {len(praw)} B，含 SigFixImpl，未混入引导器')
PY

echo "==> 完成。产物目录: $OUT_DIR/"
echo "    boot.dex       → 追加为目标包的新 classesN.dex（引导器）"
echo "    payload.dex    → 放进 assets/nc_sigfix/（BootClassLoader 加载）"
