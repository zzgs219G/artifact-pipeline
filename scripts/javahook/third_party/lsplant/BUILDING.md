# LSPlant 预编译说明

- 来源：https://github.com/LSPosed/LSPlant
- 固定 commit：`40cb19489f4bc2fae19907d7f924d6f58869e0a1`（2026-12-20）
- 许可：LGPL-3.0（见 LICENSE）

## 本次预编译 liblsplant.so 的方式（NDK r29）

- 目标：armeabi-v7a / arm64-v8a，最低 API 21，`LSPLANT_STANDALONE=ON`，`ANDROID_STL=none`，关闭 RTTI/异常（`-fno-rtti -fno-exceptions`）。
- 依赖 libcxx 头文件来自 `org.lsposed.libcxx:libcxx`（30.0.16248370 的 std-modules + 29.0.14206865 的 libcxx.a），
  C++23 `std` 模块通过自建 `libc++.modules.json`（指向 `std-modules/std.cppm`）接入 CMake；
  补了一个 `std::__ndk1::__hash_memory` shim（FNV-1a），因为 libcxx 29 的 .a 没有该新符号。
- DexBuilder 依赖 `parallel_hashmap` 头文件（见 external/dex_builder/external/parallel_hashmap）。
- 产物：`payload/lib/{arm64-v8a,armeabi-v7a}/liblsplant.so`（已 strip，NEEDED 只有 liblog/libz/libm/libdl/libc）。

重新构建需要：CMake >= 3.28、Ninja、NDK r29；按 `build-lsplant.sh` 的参数重新配置并 `ninja lsplant`。

## 2026-12-30 体积优化重编（-Os + 隐藏内部符号）

旧产物 2.12MB（arm64）/ 1.46MB（armv7）偏大：CMake 没设 build type 实际是 `-O0`，且没加
`-fvisibility=hidden`，把 libc++ 3400+ 个内部符号全导出了（仅 `.dynstr` 就 680KB）。

重编参数（CMake + Ninja，`src` = `lsplant/src/main/jni`）：

```bash
cmake -G Ninja -S "$SRC" -B build-arm64-size \
  -DCMAKE_TOOLCHAIN_FILE=$NDK/build/cmake/android.toolchain.cmake \
  -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-21 -DANDROID_STL=none \
  -DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON \
  -DLSPLANT_STANDALONE=ON -DLSPLANT_BUILD_SHARED=ON \
  -DCMAKE_BUILD_TYPE=MinSizeRel \
  -DCMAKE_CXX_STDLIB_MODULES_JSON=$BUILD/libcxx.modules.json \
  -Dcxx_DIR=$BUILD/cmake-prefix/lib/cmake/cxx \
  -DDEBUG_SYMBOLS_PATH=$BUILD/symbols-size \
  -DCMAKE_CXX_FLAGS="-fno-rtti -fno-exceptions -fvisibility=hidden -fvisibility-inlines-hidden -Wno-unused-command-line-argument" \
  -DCMAKE_SHARED_LINKER_FLAGS="-Wl,--exclude-libs,ALL -Wl,--icf=all -Wl,--gc-sections"
ninja -C build-arm64-size lsplant
```

⚠️ 必须传 `DEBUG_SYMBOLS_PATH`（CMakeLists 的 POST_BUILD 在变量未定义时会在 `/arm64-v8a` 建目录 → 失败）。
armv7 改 `ANDROID_ABI=armeabi-v7a`。

结果（保留 `gnu::visibility("default")` 的 8 个 LSPlant 公共 API；arm64 16KB 页对齐不变）：

| 文件 | 旧大小 | 新大小 | 导出符号 |
|---|---:|---:|---:|
| `lib/arm64-v8a/liblsplant.so` | 2,121,152 | 201,672 | 3415 → 28 |
| `lib/armeabi-v7a/liblsplant.so` | 1,460,608 | 141,080 | 3415 → 28 |

⚠️ 隐藏内部符号后 `liblsplant.so` 不再导出 libc++ 的 `operator new/delete`，`libjavahook.so`
（`-nostdlib++`）自己带了最小 `operator new/delete`（malloc/free），并用 version script 只导出
`Java_com_nc_javahook_*`；`build-native.sh` 同步改为 `-Os -fvisibility=hidden --gc-sections --icf=all -s`，
`libjavahook.so` 141KB → 68.8KB（arm64）/ 67.1KB（armv7）。
