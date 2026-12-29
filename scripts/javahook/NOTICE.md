# javahook 第三方组件声明

本模块的 native 层使用以下第三方组件：

- **LSPlant**（Java/ART hook 库）
  - Copyright (C) 2022 LSPosed <https://lsposed.org/>
  - License: GNU Lesser General Public License v3.0 (LGPL-3.0)
  - Source: https://github.com/LSPosed/LSPlant （commit 40cb19489f4bc2fae19907d7f924d6f58869e0a1）
  - 本模块以独立动态库 `liblsplant.so` 动态链接使用；若分发包含本模块的 APK，请在
    `assets/licenses/` 中附带 `LICENSES/LSPlant-LGPL-3.0.txt` 与 `LICENSES/GPL-3.0.txt`，
    并在应用「关于/开源许可」中注明使用了 LSPlant（附源码地址）。
- **ShadowHook**（Android inline hook 框架，仅作为 LSPlant 的 inline hook 后端，静态链接进 `libjavahook.so`）
  - Copyright (c) 2022 ByteDance
  - License: Apache License 2.0（见 third_party/shadowhook/README 及其许可证说明）
- **xDL**（ELF 符号解析，MIT License）
  - Copyright (c) 2020-2025 HexHacking Team
  - License: MIT（见 third_party/xdl/LICENSE）
- **DexBuilder / parallel-hashmap**（LSPlant 的 dex 生成依赖）
  - 见 third_party/lsplant/DEX_BUILDER_LICENSE 与 PARALLEL_HASHMAP_LICENSE
