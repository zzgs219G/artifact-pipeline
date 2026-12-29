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
