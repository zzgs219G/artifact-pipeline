# scripts/guard/probe — 23 项运行时完整性/签名探针（生产模块）

一套**自己写的干净 Java 源码**实现的签名/完整性探针，覆盖原版
`签名探针_2.0.apk` 报告里的全部 23 项检查。不依赖反编译产物，不手写 smali。

> **给 AI / 新接手者（先看这里）**：
> - 本目录是**通用 23 项探针模块**（不是 `scripts/guard/src` 的加固 C 探针）；
> - 每项「探针在干嘛 × 去签名校验怎么绕 × 还剩什么缺口」见
>   `docs/技术专题/23项探针与去签名校验对照.md`（真机基线：原包 **23/0**（targetSdk 34，`#11` 用 HiddenApiBypass 读到运行时工厂）；同证书去校验包 21/2：`#14/#22`；重签证书再叠加 `#5`）；
> - 真机测试壳（UI + 23 项列表 + 弹窗详情 + 复制报告）：`tests/harness/`，
>   构建：`bash scripts/guard/probe/build-probe-apk.sh`（或看 `Download/probe-harness_ui_v3.apk`）；
> - 最近加强的检测（2026-12-31）：
>   - #3 子进程读真实 base.apk 与进程内读取字节对比（抓 IO 重定向/origin 替换）；
>   - #4 隔离进程 `ParcelFileDescriptor` + `readlink(/proc/self/fd/N)` 检查 fd 是否真指向 `sourceDir`（抓 memfd/origin）；
>   - #19 增加反射调用 `getPackageArchiveInfo` 路径（抓只改直接 invoke-virtual 的方案）；
>   - #22 检查 `IPackageManager$Stub$Proxy` 内部 IBinder 字段是否被替换（抓 SRPatch FakeIBinder/mRemote 包装）。
> - 2027-01-01 M2 加强（用户同意）：
>   - #5 `ProcessChecks.run5` 调 `AttestVerify.verify`：严格解析 KeyDescription，要求 TEE/StrongBox（Software 归 `NA` 表示设备不支持硬件证明，不再当篡改）、随机 challenge 一致、包名一致、原证书 SHA-256 在 signatureDigests 中、证书链逐级验签并锚定内嵌 Google 根；
>   - #15 `SignChecks.run15` 调 `ProbeJarVerify.verify`：`JarFile(verify=true)` 真验 v1 JAR 签名并逐条目核对期望证书叶子指纹；v1 可选（有则必须验签通过），至少要求 v2/v3 之一；
>   - 宿主测试 `tests/test-probe-strength.py`（含 `--self-mutation`），已接入 CI。
> - 2027-01-02 分发稳定性优化（两轮）：
>   - #22 A/B 主通道全跳过返回 `NA`（C 路正常不能绕过）；字段反射失败用 `asBinder()` 兜底；`BinderProxy` 校验 ClassLoader；
>   - #10 已检测到核心异常先报 `MISMATCH`，仅 LoadedApk 反射不可用才 `NA`；放行 `androidx.`/`io.flutter.` 等已知库基类；
>   - #11 运行时 `LoadedApk.mAppComponentFactory` 取不到时返回 `NA`，不再只看清单就报 OK；黑名单改为具体工具特征；引入 LSPosed AndroidHiddenApiBypass（Apache-2.0，纯 Java）在 targetSdk 34 下读取运行时工厂；并加多信号交叉（ApplicationInfo/PackageManager ACF 一致性、LSPatch/NPatch Stub 类、sourceDir 缓存路径、assets/npatch、metadata、maps libnpatch/liblspatch）；
>   - #12 只放行本包安装目录下的 base/split；隐藏 API 失败归 `NA`；
>   - #23 不再硬编码 Parcel 字段数（只查 `STRING_CREATOR`/`mNativePtr` 关键字段）；`setHiddenApiExemptions` 先读后恢复，不清空宿主豁免；
>   - #3 流式 SHA-256 对比（不整包读内存），对比不可用返回 `NA`；子进程 stderr 排空；
>   - #7 支持 SHA-1/SHA-256/SHA-384/SHA-512/MD5 与 MANIFEST 折行；读取失败 `ERR`、缺失条目计异常；
>   - #15 只认叶子证书；#16 匿名 W+X（JIT/V8）不直接判可疑；#4 解析失败归 `NA`；#2 空期望值归 `NA`；
>   - #4/#17 隔离服务超时 4s → 8s；#5 唯一 alias 防并发冲突；
>   - `build-probe-apk.sh` 支持从 `ANDROID_HOME`/`ANDROID_SDK_ROOT`/`PATH` 查找工具（含 apksigner）；
>   - 源码稳定性回归 `tests/test-probe-stability.py`（含 `--self-mutation`）已接入 CI；`test-probe-strength.py --self-mutation` 也已进 CI。
> - 跨版本事实（2027-01-02 联网核对 AOSP / 官方文档）：
>   - `IPackageManager.aidl` 中 `getPackageInfo` 始终是第 3 个方法（事务码 3，Android 8/10/12/13/14/15/16/17 一致）；flags 在 Android 12 及以前是 `int`，Android 13（API 33）起改为 `long`，与 `transactGetPackageInfo` 的 `SDK_INT >= 33` 分支一致。
>   - 官方文档确认 `Class.getDeclaredFields()/getDeclaredMethods()` 会过滤非 SDK 成员；AOSP `Parcel.java` 字段数在 Android 8.1/10/14/15 分别为 97/102/119/129，本机只暴露 `STRING_CREATOR`（public-api）与 `mNativePtr`（unsupported）。因此 #23 只要求公开字段 `STRING_CREATOR` 存在。
>   - `LoadedApk.mAppComponentFactory` 与 `getAppFactory()` 在 hiddenapi-flags 中是 `lo-prio,max-target-o`（targetSdk > 26 被拦）；现在由 vendored HiddenApiBypass 读取，读取失败时仍返回 `NA`。集成到 targetSdk 34 的目标 App 时同样可复用该 bypass。
>   - `ActivityThread.sPackageManager`、`ApplicationPackageManager.mPM`、`LoadedApk.mApplication` 为 `unsupported`；本机 Android 17 可读，但不是公开契约，跨版本/OEM 仍需真机矩阵。
>   - 2027-01-02 非 debuggable 测试壳（`android:debuggable=false`）真机复测：与原 debuggable 壳一致，**22 通过 / 0 异常 / 1 未知（#11）**；本机 hidden API 过滤不因 debuggable 改变。
>   - 2027-01-02 测试壳 `targetSdkVersion` 默认 34（`PROBE_TARGET_SDK` 可覆盖）。`#11` 通过 vendored LSPosed AndroidHiddenApiBypass 读取被 `max-target-o` 拦截的 `LoadedApk.mAppComponentFactory`：真机 Android 17 / targetSdk 34 实测 `HAB fields=32 read=android.app.AppComponentFactory`，原包 **23/0**；若 bypass 初始化失败会自动回退 `NA`，不假绿。注意：Google Play 审核不允许 hidden API 使用，本探针是测试壳/本地检测模块，不上架。

## 23 项检查

| # | 探针 | 实现类 | # | 探针 | 实现类 |
|---|---|---|---|---|---|
| 1 | PackageManager | SignChecks | 13 | 签名公钥指纹 | SignChecks |
| 2 | IPackageManager 直连 | ProcessChecks | 14 | 自实现 Binder 事务取签名 | ProcessChecks |
| 3 | 直接读 APK 文件 | SignChecks | 15 | 签名方案齐全度 | SignChecks |
| 4 | 隔离进程解析 | ProcessChecks | 16 | so 来源与完整性 | EnvChecks |
| 5 | Key Attestation | ProcessChecks | 17 | 多进程状态一致性 | ProcessChecks |
| 6 | IO 重定向 / fd 完整性 | EnvChecks | 18 | 系统类身份自检 | ProcessChecks |
| 7 | MANIFEST 摘要校验 | SignChecks | 19 | 归档解析 | SignChecks |
| 8 | CREATOR 代理检测 | EnvChecks | 20 | 私有副本签名解析 | SignChecks |
| 9 | 安装路径检测 | EnvChecks | 21 | 多通道文件元数据交叉 | EnvChecks |
| 10 | Application 类名校验 | EnvChecks | 22 | PMS 动态代理检测 | EnvChecks |
| 11 | AppComponentFactory 检测 | EnvChecks | 23 | hidden API 政策探针 | EnvChecks |
| 12 | ClassLoader dex 来源 | EnvChecks | | | |

## 目录

```
scripts/guard/probe/
├── src/com/nc/probe/
│   ├── ProbeResult.java          单项结果模型（title/status/value/detail/ms）
│   ├── ProbeUtil.java            哈希/证书/APK(v1+v2/v3 Signing Block)/maps 工具
│   ├── AttestVerify.java         #5 Key Attestation 纯 Java 校验核心（DER/链/challenge/包名/摘要）
│   ├── ProbeJarVerify.java       #15 v1 JAR 真验签（纯 java.util.jar）
│   ├── SignChecks.java           #1 #3 #7 #13 #15 #19 #20
│   ├── EnvChecks.java            #6 #8 #9 #10 #11 #12 #16 #21 #22 #23
│   ├── ProcessChecks.java        #2 #4 #5 #14 #17 #18
│   ├── ProbeIsolatedService.java isolatedProcess 服务（#4/#17 用）
│   └── ProbeEngine.java          调度 1..23 项 + 统计
├── src/org/lsposed/hiddenapibypass/  vendored LSPosed HiddenApiBypass（Apache-2.0，#11 用）
├── stubs/                        compileOnly stub（dalvik.system.VMRuntime，不进 dex）
├── build-probe.sh                javac → d8 → out/probe.dex
├── build-probe-apk.sh            测试壳 APK 构建 + 签名
├── tests/test-probe-build.sh     宿主断言：23 标题 / 23 个 runX / 类齐全
├── tests/test-probe-strength.py  #5/#15 宿主行为测试 + 自变异
├── tests/test-probe-stability.py 分发稳定性源码接线断言 + 自变异
├── THIRD_PARTY_NOTICES.md        第三方代码来源/许可证/改动
└── README.md
```

## 用法

```java
// 目标 App 的原始签名指纹（SHA-256 大写 hex）与原始公钥指纹
ProbeResult[] r = ProbeEngine.runAll(context, expectedCertSha256, expectedPubKeySha256);
ProbeEngine.Statistical s = ProbeEngine.summarize(r);  // ok/mismatch/na/err
```

构建 / 测试：

```bash
bash scripts/guard/probe/build-probe.sh          # → scripts/guard/probe/out/probe.dex
bash scripts/guard/probe/tests/test-probe-build.sh
bash scripts/guard/probe/build-probe-apk.sh      # → out/probe-harness.apk（真机测试壳，默认用 jian_box 的「熠小夕」keystore 签名，cert D82E48DA…）
```

说明：
- #4/#17 依赖目标 App 的 manifest 注册
  `<service android:name="com.nc.probe.ProbeIsolatedService"
   android:isolatedProcess="true" android:exported="false"/>`；
  没注册时这两项返回 `NA`，不影响其它项。
- 所有 `runX` 都自己 catch Throwable，不崩宿主。
- 已知环境误报（2026-12-30 小米 Android 17 原包）：`memfd:gralloc_shared_memory`
  和系统 OAT/odex inode 不一致 —— 本模块的 #6/#16 故意不把这两类信号当异常。

## 验收

- 宿主：编译 + dex 结构断言（`tests/test-probe-build.sh`）。
- 真机（2027-01-01 Android 17 红米）：原签名探针 **23/0**（#5 TEE/TEE 4 级链验证通过、#15 v1 验签 5 条目通过）；去签+key B 探针 **21/2**（#5 摘要不匹配、#14 直连，符合预期）。
- 未接入 `protect.sh` / `Guard` / `inject-javacheck.py`（尚未修改冻结代码）。
