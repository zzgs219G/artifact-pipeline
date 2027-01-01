# 第三方代码声明

## LSPosed AndroidHiddenApiBypass

- 项目：https://github.com/LSPosed/AndroidHiddenApiBypass
- 许可证：Apache License 2.0
- 引入版本：`master`（2026-01 抓取）
- 引入文件：
  - `src/org/lsposed/hiddenapibypass/HiddenApiBypass.java`
  - `src/org/lsposed/hiddenapibypass/Helper.java`
  - `src/org/lsposed/hiddenapibypass/CoreOjClassLoader.java`
  - `src/org/lsposed/hiddenapibypass/library/BuildConfig.java`（本地最小 shim，DEBUG=false）
  - `stubs/dalvik/system/VMRuntime.java`（compileOnly stub，不进 dex）
- 本地改动：
  - 去掉 `androidx.annotation` 注解（探针不依赖 androidx）；
  - 按上游构建时的 ASM remap 规则，把 `stub.sun.misc.Unsafe` / `stub.dalvik.system.VMRuntime`
    引用改为真实 `sun.misc.Unsafe` / `dalvik.system.VMRuntime`；
  - `BuildConfig` 用本地 shim 替代 Gradle 生成物。
- 用途：探针 `#11 AppComponentFactory 检测` 在 targetSdk 34 下读取被 hidden API 拦截的
  `LoadedApk.mAppComponentFactory`，让运行时工厂校验可用；读取失败时仍回退 `NA`。
