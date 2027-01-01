#!/usr/bin/env bash
# build-prebuilt.sh — 提前编译 Key Attestation 固定部分的静态库（每 ABI 一份）
#
# 覆盖 57/65 个编译单元：mbedtls(24) + aidl_gen(27) + 固定 attest 源(6)；
# 不覆盖每包变的 attest_entry.c（attest_expected.h）与 guard 的 sig_check 等。
#
# 产物：<out>/<abi>/libnc_attest_pre.a + BUILD_INFO（源码指纹/标志版本/NDK）
# 默认 out = scripts/guard/attest/prebuilt
#
# ⚠️ 必须用官方 Linux x86_64 NDK r29 编译（云端 GitHub Actions）；
#    本地 Termux aarch64 NDK r29 有已知产物真机 SIGILL 问题，不要用它生成入库产物。
# ⚠️ 改了 lib-ndk.sh 的 APP_CFLAGS/APP_CPPFLAGS 或覆盖源文件后，必须重跑本脚本，
#    并同步 prebuilt_hash.py 的 FLAGS_VERSION；test-attest-prebuilt 会校验指纹。
set -euo pipefail
_HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
_ROOT="$(cd "$_HERE/../../.." && pwd)"
OUT_DIR="${1:-$_HERE/prebuilt}"
NDK="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}"
[[ -n "$NDK" && -x "$NDK/ndk-build" ]] || {
  echo "❌ 需要 ANDROID_NDK_HOME 指向 NDK r29（ndk-build 不存在: $NDK）" >&2
  exit 1
}
if ! grep -qE '^Pkg\.Revision[[:space:]]*=[[:space:]]*29\.' "$NDK/source.properties" 2>/dev/null; then
  echo "❌ 预编译库必须用 NDK r29（检测到: $(grep -E '^Pkg\.Revision' "$NDK/source.properties" 2>/dev/null || echo '未知')）" >&2
  exit 1
fi
NOX_LAYOUT="$_ROOT/tools/nox/so-guard/nc_guard_layout.h"
if [[ ! -f "$NOX_LAYOUT" ]]; then
  unzip -qo "$_ROOT/tools/nox.zip" -d "$_ROOT/tools"
fi
[[ -f "$NOX_LAYOUT" ]] || { echo "❌ 缺 $NOX_LAYOUT" >&2; exit 1; }

WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
PROJ="$WORK/proj"
JNI="$PROJ/jni"
mkdir -p "$JNI" "$JNI/attest_aidl" "$JNI/mbedtls"

# 与 protect.sh 的工程布局保持一致：头文件放 jni 根，aidl/mbedtls 各自子目录
cp "$_ROOT/scripts/guard/attest/src/"*.h "$JNI/"
for f in attest_verify.c attest_retry.c attest_keystore2.cpp \
         attest_binder_shim.cpp attest_cxx_stubs.c ndk_shims.cpp; do
  cp "$_ROOT/scripts/guard/attest/src/$f" "$JNI/"
done
cp -r "$_ROOT/scripts/guard/attest/aidl_gen/include/." "$JNI/attest_aidl/"
cp "$_ROOT/scripts/guard/attest/aidl_gen/src/"*.cpp "$JNI/attest_aidl/"
cp -r "$_ROOT/scripts/guard/attest/third_party/mbedtls/." "$JNI/mbedtls/"
cp "$NOX_LAYOUT" "$JNI/nc_guard_layout.h"

cat > "$JNI/Application.mk" <<'EOF'
APP_STL := c++_static
APP_CPPFLAGS += -fvisibility=hidden -fno-ident -Oz -ffunction-sections -fdata-sections \
                -fno-exceptions -fno-rtti -fno-unwind-tables \
                -fno-asynchronous-unwind-tables
APP_CFLAGS   := -fvisibility=hidden -fno-ident -Oz -ffunction-sections -fdata-sections \
                -fstack-protector-strong \
                -fno-asynchronous-unwind-tables -fno-unwind-tables \
                -DNC_GUARD_SECTIONED -DNCG_PATH_STRICT \
                -DMBEDTLS_CONFIG_FILE=\"nc_mbedtls_config.h\"
APP_PLATFORM := android-21
APP_ABI := armeabi-v7a arm64-v8a
EOF

cat > "$JNI/Android.mk" <<'EOF'
LOCAL_PATH := $(call my-dir)
include $(CLEAR_VARS)
LOCAL_MODULE := nc_attest_pre
LOCAL_LDLIBS := -llog -ldl
SOURCES := $(wildcard $(LOCAL_PATH)/*.c) $(wildcard $(LOCAL_PATH)/*.cpp) \
           $(wildcard $(LOCAL_PATH)/mbedtls/library/*.c) \
           $(wildcard $(LOCAL_PATH)/attest_aidl/*.cpp)
LOCAL_C_INCLUDES := $(LOCAL_PATH) $(LOCAL_PATH)/mbedtls/include \
                    $(LOCAL_PATH)/mbedtls/config $(LOCAL_PATH)/attest_aidl
LOCAL_SRC_FILES := $(SOURCES:$(LOCAL_PATH)/%=%)
LOCAL_CFLAGS := -DJava_amimo_dcc_DccApplication_init__=ncg_zombie_dcc_init
LOCAL_CPPFLAGS := -DJava_amimo_dcc_DccApplication_init__=ncg_zombie_dcc_init
ifeq ($(TARGET_ARCH_ABI),arm64-v8a)
LOCAL_CFLAGS += -mbranch-protection=standard
LOCAL_CPPFLAGS += -mbranch-protection=standard
endif
include $(BUILD_STATIC_LIBRARY)
EOF

PATH="$NDK:$PATH" ndk-build -j"$(nproc)" -C "$PROJ" >/dev/null
mkdir -p "$OUT_DIR/armeabi-v7a" "$OUT_DIR/arm64-v8a"
STRIP="$(ls "$NDK"/toolchains/llvm/prebuilt/*/bin/llvm-strip 2>/dev/null | head -1)"
for abi in armeabi-v7a arm64-v8a; do
  cp "$PROJ/obj/local/$abi/libnc_attest_pre.a" "$OUT_DIR/$abi/libnc_attest_pre.a"
  # 只删调试段（不删符号/不影响链接），入库体积 8MB → ~1.3MB/ABI
  if [[ -n "$STRIP" && -x "$STRIP" ]]; then
    "$STRIP" --strip-debug "$OUT_DIR/$abi/libnc_attest_pre.a"
  fi
done
python3 "$_HERE/prebuilt_hash.py" --write "$OUT_DIR" >/dev/null
echo "✅ 预编译静态库已生成: $OUT_DIR"
ls -l "$OUT_DIR"/*/libnc_attest_pre.a
