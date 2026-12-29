#!/usr/bin/env bash
# build-native.sh — 编译 javahook 的 JNI bridge（libjavahook.so）
#
# 产物：payload/lib/arm64-v8a/libjavahook.so, payload/lib/armeabi-v7a/libjavahook.so
#
# 架构（两条独立动态库）：
#   liblsplant.so   —— 预编译的 LSPlant（LGPL-3.0，源码在 third_party/lsplant）
#   libjavahook.so  —— 我们的 JNI bridge：JNI_OnLoad 用 ShadowHook 作为 inline hook 后端、
#                      xDL 解析 libart 符号来初始化 LSPlant；暴露 nativeIsReady/nativeHook。
# libjavahook.so 动态链接 liblsplant.so（NEEDED），不把 LSPlant 静态塞进来。
#
# 依赖：Android NDK（设 JAVAHOOK_NDK 或自动探测 ~/android-ndk-*）
set -euo pipefail

_HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PAYLOAD="$_HERE/payload"
SH="$_HERE/third_party/shadowhook"
LS_HEADER="$_HERE/third_party/lsplant/include"

NDK_ROOT="${JAVAHOOK_NDK:-}"
if [ -z "$NDK_ROOT" ]; then
  for cand in "$HOME"/android-ndk-*/android-ndk-* "$HOME"/android-ndk-*/android-ndk "$HOME"/android-ndk-*; do
    [ -x "$cand/toolchains/llvm/prebuilt/linux-x86_64/bin/clang" ] && { NDK_ROOT="$cand"; break; }
  done
fi
[ -n "$NDK_ROOT" ] || { echo "❌ 找不到 NDK，设 JAVAHOOK_NDK=<ndk 根目录>" >&2; exit 1; }
TC="$NDK_ROOT/toolchains/llvm/prebuilt/linux-x86_64/bin"
[ -d "$SH" ] || { echo "❌ 缺 shadowhook 源码: $SH" >&2; exit 1; }
[ -f "$LS_HEADER/lsplant.hpp" ] || { echo "❌ 缺 lsplant.hpp: $LS_HEADER" >&2; exit 1; }

build_abi() {
  local abi="$1" target="$2" arch="$3"
  local outdir="$PAYLOAD/lib/$abi"
  [ -f "$outdir/liblsplant.so" ] || { echo "❌ 缺 $outdir/liblsplant.so（LSPlant 预编译库）" >&2; return 1; }
  mkdir -p "$outdir"
  local work; work="$(mktemp -d)"

  (
    cd "$SH"
    local files=()
    while IFS= read -r f; do files+=("$f"); done < <(
      ls *.c 2>/dev/null
      ls "arch/$arch"/*.c 2>/dev/null
      ls "arch/$arch"/*.S 2>/dev/null
      ls common/*.c 2>/dev/null
      ls third_party/*/*.c 2>/dev/null
    )
    local objs=()
    for f in "${files[@]}"; do
      local o="$work/HOOK_$(echo "$f" | tr '/' '_').o"
      "$TC/clang" --target="${target}21" -Os -fPIC -ffunction-sections -fdata-sections -c "$f" -o "$o" \
        -I. -Iinclude -I"arch/$arch" -Icommon -Ithird_party/xdl -Ithird_party/bsd -Ithird_party/lss \
        || { echo "❌ 编译 shadowhook 失败: $f" >&2; exit 1; }
      objs+=("$o")
    done
    "$TC/llvm-ar" rcs "$work/libshadowhook.a" "${objs[@]}"
  )

  # 只导出 JNI 入口，其余符号（ShadowHook、自带的 new/delete 等）全部本地化
  printf '{\n  global:\n    Java_com_nc_javahook_*;\n  local:\n    *;\n};\n' > "$work/exports.map"
  "$TC/clang++" --target="${target}21" -Os -std=c++23 -fno-rtti -fno-exceptions \
    -ffunction-sections -fdata-sections -fvisibility=hidden \
    -shared -fPIC -nostdlib++ \
    -o "$outdir/libjavahook.so" \
    "$_HERE/native/javahook_jni.cpp" "$work/libshadowhook.a" \
    -L"$outdir" -llsplant \
    -I"$LS_HEADER" -I"$SH/include" -I"$SH/third_party/xdl" \
    -llog -Wl,--exclude-libs,ALL -Wl,--gc-sections -Wl,--icf=all -Wl,-s \
    -Wl,--version-script="$work/exports.map" \
    -Wl,-z,max-page-size=16384 -Wl,-soname,libjavahook.so
  rm -rf "$work"
  echo "✅ $outdir/libjavahook.so ($(stat -c%s "$outdir/libjavahook.so") B)"
}

build_abi arm64-v8a aarch64-linux-android arm64
build_abi armeabi-v7a armv7a-linux-androideabi arm

# 自检：JNI 符号 + NEEDED liblsplant.so + 不依赖 libc++_shared.so
for abi in arm64-v8a armeabi-v7a; do
  f="$PAYLOAD/lib/$abi/libjavahook.so"
  [ -f "$f" ] || { echo "❌ 缺 $f" >&2; exit 1; }
  nm -D "$f" 2>/dev/null | grep -q Java_com_nc_javahook_HookEngine_nativeHook \
    || { echo "❌ $f 缺 JNI 符号" >&2; exit 1; }
  readelf -d "$f" | grep -q 'liblsplant.so' \
    || { echo "❌ $f 没链接 liblsplant.so" >&2; exit 1; }
  if readelf -d "$f" | grep -q 'libc++_shared.so'; then
    echo "❌ $f 意外依赖 libc++_shared.so" >&2; exit 1
  fi
done
echo "✅ 自检通过"
