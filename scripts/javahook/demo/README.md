# javahook demo —— 样本 APK 去授权弹窗

用仓库里的 `scripts/样本.apk` 做的最小示例：样本（简盒旧版）启动时会弹
「需要存储权限 / 授权访问 / 暂不授权」授权弹窗；用 javahook 在运行时把它的权限判断
改成恒 true，主界面就不再弹这个弹窗。

## 原理

样本 `StoragePermissionManager.kt` 里的 `hasStoragePermission(Context)` 在 Android 11+
调用框架方法 `android.os.Environment.isExternalStorageManager()` 判断是否已授权。
样本是 R8 混淆包，业务类名/方法名被改成不可读字符，但**框架方法名不会混淆**，所以规则直接打框架方法：

`hooks.json`：

```json
{
  "hooks": [
    {
      "class": "android.os.Environment",
      "method": "isExternalStorageManager",
      "params": [],
      "return": true
    }
  ]
}
```

- 只匹配无参重载（`isExternalStorageManager()`），不动 `isExternalStorageManager(File)`；
- 加载时机：demo 通过往 `AndroidManifest.xml` 里注入一个最低权限的出入口
  `com.nc.javahook.demo.DemoProvider`（`exported=false`，authority `com.nc.javahook.demo.provider`），
  它的 `onCreate()` 在 `Application.onCreate()` 之前执行，调用
  `HookEngine.installAsset(ctx, "nc_javahook/hooks.json")` 安装规则；
- 载荷：`classes2.dex` = `payload/javahook.dex`，`classes3.dex` = DemoProvider，
  `lib/{arm64-v8a,armeabi-v7a}/{libjavahook.so,liblsplant.so}`，
  `assets/nc_javahook/hooks.json`，`assets/licenses/`（LGPL/GPL 文本）。

> `DemoProvider` 只是 demo 的启动入口，不是 cloudinject 的正式接入方式；
> 正式接入时由 cloudinject 在自己已有的启动点调用 `HookEngine.installHooks/installAsset`。

## 构建

```bash
bash scripts/javahook/demo/build-demo.sh [样本.apk] [输出.apk]
# 默认：scripts/样本.apk → ./javahook-demo.apk
```

脚本做的事：javac/d8 编译 DemoProvider + HookEngine → 复制 javahook 载荷 →
用 `scripts/uncheck/axml_edit.py add-provider` 给原 manifest 加 provider →
`repack.py` 重打包（保留原条目压缩方式，删旧 v1 签名，追加 9 个文件）→
`zipalign -f -p 4` → `apksigner` 签名并校验。
默认用 `keytool` 临时生成测试证书；如需与样本同证书以便覆盖安装，可设环境变量
`DEMO_KEYSTORE` / `DEMO_KEYSTORE_PASS` / `DEMO_KEY_ALIAS` / `DEMO_KEY_PASS` 指向已有发布证书。

依赖：`javac/java`、`d8.jar`（仓库自带）、`unzip`、`zipalign`、`apksigner`、`keytool`、
`android.jar`（自动探测 `~/android-sdk/platforms/android-*/android.jar`，可用 `JAVAHOOK_ANDROID_JAR` 指定）。

## 安装 & 验证

1. 默认临时证书签名的 demo 需**先卸载手机上已装的简盒**；若用样本同证书签名（`DEMO_KEYSTORE`）则可直接覆盖安装。
2. 安装 demo APK，直接打开：
   - 原版样本：进入主页会弹「需要存储权限」（授权访问 / 暂不授权）；
   - demo：直接进入主页，不出现授权弹窗。
3. 看日志确认 hook 生效（可选）：

```bash
adb logcat -s JavaHook JavaHookDemo
# 预期出现：
# JavaHookDemo: ready=true installed=1 hookCount=1 isHooked=true
# JavaHook: LSPlant init OK
# JavaHook: 已 hook(Java) android.os.Environment.isExternalStorageManager → true
```

## 说明与限制

- 仅支持 Android 11+（API 30+）走 `Environment.isExternalStorageManager()` 分支；
  Android 10 及以下样本走 `ContextCompat.checkSelfPermission`，本规则不生效。
- demo 只改了运行时判断，**没有真正授予存储权限**；其它依赖真实存储权限的操作仍会失败（示例目的只是演示弹窗拦截）。
- `libjavahook.so/liblsplant.so` 只提供 `arm64-v8a` 与 `armeabi-v7a`（无 x86）。
- 本地环境无真机（`adb devices` 为空），本 demo 只做了构建/静态校验；真机效果需安装确认（对应 `docs/待办.md` JH-1）。
- 如果安装后不生效，先看 `adb logcat -s JavaHook JavaHookDemo`：确认 `LSPlant init OK`、`installed=1`、
  provider 是否被系统注册（`adb shell dumpsys package com.xixin.box | grep -A5 "Registered ContentProviders"`）。
