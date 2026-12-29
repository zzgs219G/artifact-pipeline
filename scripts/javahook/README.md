# javahook —— 独立 Java 方法 Hook 载荷（LSPlant）

> **独立模块**：不修改、不依赖 `scripts/uncheck/` 的去校验四个载荷文件。
> 面向云注入（cloudinject）等需要“注入后运行时拦截/改 Java 方法”的场景。

## 能力

- 基于 **LSPlant**（LGPL-3.0）做 ART Java 方法 hook，不需要 root / Xposed / LSPosed / Frida server。
- 不修改目标原 dex/smali，只在运行时替换方法：
  - **拦截方法**：目标方法被调用时完全不执行原方法（如 `android.app.Dialog.show()` 弹窗不出现）；
  - **改返回值**：固定返回 `false` / `true` / 数字 / 字符串（如 `isVip()` 恒 `false`）。
- 分发时载荷跟着 APK 走，对方装上即可生效。

## 目录

```
scripts/javahook/
├── build.sh                 # javac → d8 → payload/javahook.dex
├── build-native.sh          # ShadowHook + JNI bridge → payload/lib/*/libjavahook.so
├── src/com/nc/javahook/
│   ├── HookEngine.java      # 公共 API：hook() / installHooks(json) / installAsset()
│   └── MethodHooker.java    # LSPlant 回调对象（不调原方法，返回预设值）
├── native/javahook_jni.cpp  # JNI bridge：JNI_OnLoad 初始化 LSPlant + ShadowHook + xDL
├── payload/
│   ├── javahook.dex         # Java 载荷（追加到目标 APK classesN.dex）
│   ├── lib/{arm64-v8a,armeabi-v7a}/
│   │   ├── libjavahook.so   # 我们的 JNI bridge（依赖 liblsplant.so）
│   │   └── liblsplant.so    # 预编译 LSPlant
│   ├── hooks.example.json   # 规则示例
│   └── LICENSES/            # 分发时随 APK 放入 assets/licenses/ 的许可证文本
├── third_party/
│   ├── lsplant/             # LSPlant 源码（commit 40cb194）+ 依赖 DexBuilder/phmap
│   └── shadowhook/          # inline hook 后端（ShadowHook，内含 third_party/xdl 符号解析）
├── licenses/                # LGPL-3.0 / GPL-3.0 / 第三方声明
└── tests/test-artifacts.py  # 产物与规则静态自检
```

## 对接方式（cloudinject 等注入器）

1. 把 `payload/javahook.dex` 作为新的 `classesN+1.dex` 追加进目标 APK（或加载到能看见目标类的 ClassLoader）。
2. 把 `payload/lib/<abi>/libjavahook.so` 和 `liblsplant.so` 放进目标 APK 的 `lib/<abi>/`。
   - 两条都是动态库；`libjavahook.so` 的 NEEDED 是 `liblsplant.so`。
   - 已按 16KB 页对齐（`max-page-size=16384`）。
3. 在目标 App 启动早期（Application/ContentProvider 入口）调用一次：
   ```java
   // JSON 字符串方式
   HookEngine.installHooks(ctx.getClassLoader(), json);
   // 或从 assets/nc_javahook/hooks.json 读
   HookEngine.installAsset(ctx, "nc_javahook/hooks.json");
   ```
   由于 `libjavahook.so` 的 `JNI_OnLoad` 才做 LSPlant 初始化，调用前提是 `System.loadLibrary("javahook")`
   已被 `HookEngine` 的 static 块触发；`HookEngine` 类加载即完成。
4. 规则 JSON：
   ```json
   {
     "hooks": [
       {"class": "android.app.Dialog", "method": "show", "params": []},
       {"class": "com.example.Foo", "method": "isVip", "params": [], "return": false}
     ]
   }
   ```
   - `params` **可省略**：自动按方法名匹配（同名重载会全部 hook；填了 `params` 则只匹配该签名）；
   - 省略 `return` = 跳过原方法并按返回类型给默认值（void→null，boolean→false，数字→0）；
   - 支持基本类型、`java.lang.String`、数组类型等；
   - **dex2c / native 方法自动识别**（`Modifier.isNative`）：自动走 `GetNativeFunction` + ShadowHook 替换 JNI 函数指针，
     不改 `native`、不改 smali；`boolean` 支持指定 `return: true/false`，其它返回类型目前固定 0/null（后续可扩展）。
5. **许可证**：目标 APK 的 `assets/licenses/` 放入 `payload/LICENSES/` 的文件；若你修改了 LSPlant 源码，
   修改部分也须按 LGPL-3.0 提供。`liblsplant.so` 保持独立 `.so` 以符合 LGPL 的可替换要求。

## 构建

```bash
bash scripts/javahook/build.sh          # 生成 payload/javahook.dex
bash scripts/javahook/build-native.sh   # 重新编 libjavahook.so（依赖 NDK）
python3 scripts/javahook/tests/test-artifacts.py
```

`payload/lib/*/liblsplant.so` 是预编译的 LSPlant（NDK r29，standalone，无 libc++_shared 依赖）。
重新编译 LSPlant 见 `third_party/lsplant/BUILDING.md`（源版本 `40cb194`）。

## 限制（如实）

- 普通 Java/Kotlin 方法走 LSPlant ART Hook；dex2c 后的 `native` 方法自动检测并走 `GetNativeFunction` + ShadowHook 替换 JNI 函数指针（不改 smali）。
- native 方法当前布尔返回支持指定 `return: true/false`；其他返回类型固定 0/null，需要自定义返回值/参数逻辑时要扩展 C 桩。
- 被 ART 内联/编译期常量化（`const val`）的调用可能 hook 不到，必要时需 Deoptimize 或换 hook 点。
- 目标方法被调用时的 classloader 必须能看见 `HookEngine/MethodHooker` 与目标类（所以把 `javahook.dex` 放进目标 App 的 classloader 最稳）。
- 若目标 App 有签名校验，注入会改签名，需要另行处理（不在本模块范围）。
- 真机兼容性依赖 LSPlant 对各 Android 版本的支持；本项目尚未覆盖所有 Android 版本真机测试。
