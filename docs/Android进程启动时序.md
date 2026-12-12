# Android 进程启动时序 — 注入点怎么选

> **本文回答一个问题：想在「目标 App 的任何代码执行之前」注入一段逻辑，
> 有哪些位置、各自的时机和代价是什么。**
>
> 写于 2026-11-27。起因：讨论「用 AXML 注册替代改 Application 类名」时，
> 发现仓库里一处文档把 `ContentProvider` 与 `Application` 的先后写反了，
> 而每次讨论都要重新推一遍时序 —— 这份表就是那个推演过程的结果。
>
> ⚠️ 以 AOSP `ActivityThread.handleBindApplication()` 为准。
> 厂商 ROM 可能有差异，但下面这些是 Android 框架层的契约，不是实现细节。

---

## 0. 一句话结论

**`Application.attachBaseContext()` 是「能改的地方里最早的一个」。**
比它更早的只有 `ActivityThread` 内部（系统类，改不了）。

想要更隐蔽，只能换**同一时机或更早**的挂载点 —— 换到更晚的点是净损失。

> **本文两部分，别混读：**
> · §1~§6 讲 **Android 系统**的时序 —— 回答"我们的注入点能挂在哪"；
> · **§7 讲我们产物自己的时序** —— 装上加固包后，壳 so / nc / dex /
>   assets 按什么顺序加载、各自跑到哪一步。数据来自真机 logcat
>   （`scripts/dev/trace-startup.sh`），不是推演。
>
> §7 记录了**两个已确认的缺陷**：壳的 `load_peer_lib("nc")` 必然失败
> （namespace 不匹配），以及由此导致 `dpt_peer_verify_nc` 即使接线也无效。

---

## 1. 完整时序（进程启动 → 首页可见）

```
zygote fork 出新进程
  │
  ├─ ActivityThread.main()                        ⛔ 系统类，不可改
  │
  └─ handleBindApplication()
       │
       ├─ ① LoadedApk.makeApplicationInner()      （AOSP android14: 行 6959）
       │     │
       │     ├─ appComponentFactory.instantiateApplication()   ← AXML 属性
       │     │     （Android 9+；默认是 androidx 的 CoreComponentFactory）
       │     │
       │     ├─ cl.loadClass(appClass).newInstance()
       │     │     └─ ★ Application.<clinit>   ← 最早的可改点（第①层在这）
       │     │
       │     ├─ new Application()
       │     │     └─ Application.<init>       ← 可改构造器
       │     │
       │     └─ attachBaseContext(base)        ← 可改（现在 SigFix / Guard 挂这）
       │
       ├─ ② installContentProviders()            （行 6983）
       │     └─ 每个 Provider 的 onCreate()      ← 可改（第④层在这）
       │
       ├─ ③ Instrumentation.callApplicationOnCreate()  （行 6998）
       │     └─ Application.onCreate()          ← 可改（第③层注入点）
       │
       └─ 之后 ActivityThread 才进入消息循环
             └─ Activity.onCreate()             ← 最晚
```

**关键（AOSP 源码顺序，不是观察值）：**

```
Application.<clinit>  →  attachBaseContext  →  Provider.onCreate  →  Application.onCreate  →  Activity.onCreate
```

即：**Provider 早于 `Application.onCreate`，但晚于 `Application.<clinit>`
和 `attachBaseContext`。**

> ⚠️ 2026-12-12 更正：本节旧版本把 `Application.onCreate()` 画在
> `makeApplication()` 内部，于是推出「Provider 在 onCreate 之后」—— **错的**。
> AOSP `handleBindApplication` 里 `callApplicationOnCreate` 在
> `installContentProviders` **之后**。已按源码行号更正。

---

### 2026-12-12 真机日志：Provider 确实早于 Application.onCreate

真机日志与上面的 AOSP 结论一致：

```
[layer] L4 本层已执行（ContentProvider.onCreate）   ← Provider 先跑
[layer] L4 ✅ 本层正在加载 nc
[NCG-TRACE] new launch (sig_verify)                ← nc 构造函数
[layer] L3 ⏭️ 跳过                                  ← Application.onCreate 里的 L3 后跑
```

**原因就是框架顺序**：`installContentProviders()`（行 6983）在
`callApplicationOnCreate()`（行 6998）之前。不是「Compose 多返回路径」
也不是「initOrder 意外」—— 那是我 2026-12-12 早期写在此处的错误解释，已删。

⚠️ **2026-12-12 真机已复核确认**：`Application.<clinit>`（第①层）确实
   **早于第④层 Provider**，与 AOSP 一致。证据（四层全开的包）：

```
[layer] L4 本层已执行（ContentProvider.onCreate）
[layer] early L4 之前 nc 已被加载（可能是 ①或②，看 src=）
[layer] L4 ⏭️ 跳过（nc 已加载，不是本层干的）
nc0 rc=0 src=direct ra_delta=0xbb88      ← direct=Java 主动；0xbb88=直接加载
```

`src=direct` 排除了第②层（那会是 `src=needed` / `ra_delta=0x188`），
且在 L4 之前只有第①层能加载 → 判定为 `Application.<clinit>` 抢到的。
**这条彻底否掉了旧文档「L1 晚于 Provider」的说法。**

**结论（对四层冗余的意义）**：
- AOSP 顺序是 `② → ①(Application.<clinit>) → ④ → ③`，但**别依赖顺序**：
  某层被关掉、或 nc 已被更早的层抢走时，实际日志完全不同。
- 验证某层能否独立兜底，唯一可靠办法是**关掉其它层**（四个开关都支持）。
- 日志里看 `[layer] X ✅ 本层正在加载 nc` 就知道实际是谁加载的。

---

## 2. 五个可选挂载点逐一对比

| # | 挂载点 | 时机 | 怎么改 | 隐蔽性 | 删除难度 |
|---|---|---|---|---|---|
| 1 | `Application.<clinit>` | **最早**（类加载时，makeApplicationInner 内） | 改 dex（加 `<clinit>`） | 低 | 中 |
| 2 | `appComponentFactory` | 早（实例化 Application 的那一步） | AXML 改一个属性 | **高**（属性名很常见，AndroidX 本来就用它） | 中 |
| 3 | `new Application()` 构造器 | 早 | 改 dex 字节码 | 低 | 中 |
| 4 | **`attachBaseContext`** | **★ 现用** | 改 Application 类（换成我们的代理类） | **低**（类名 `com.nc.uncheck.SigFixApp` 一眼可见） | 中（双保险） |
| 5 | `ContentProvider.onCreate` | **中**（早于 Application.onCreate，晚于 attachBaseContext） | AXML 加子元素 | **高**（可混在系统 Provider 里） | **易**（删掉即可绕过） |
| 6 | `Application.onCreate` | 晚 | 改 dex | 低 | 中 |

### 为什么 Provider 适合做「补位」而不是主挂载点

| 项 | 说明 |
|---|---|
| 时机 | **早于 `Application.onCreate`**（`installContentProviders` 在 `callApplicationOnCreate` 之前），但晚于 `<clinit>` / `attachBaseContext` |
| 优势 | 目标 App 若在 `Application.onCreate` 里读 APK，Provider **来得及**拦住 |
| 最易被删 | 删掉 `<provider>` 元素 = 完全绕过。所以它适合当**冗余层**，不能当唯一防线 |
| 插入成本最高 | 要扩字符串池 + 插 START/END 元素 + 补 resource map（`axml-add-profileable.py` 在这上面失败过 6 轮） |

**结论**：Provider 的价值不在「隐蔽」，而在「**换了一个删除面**」——
前三层删 dex 里的 invoke，它要删 manifest 元素。所以本仓库把它用作第④层冗余
（`libnc.so` 的四层加载路径之一，见 流程文档 §3.12.12），而不是主挂载点。

> ⚠️ 2026-12-12 更正：本节旧版本写「Provider 时机**最晚**」「比
> `Application.onCreate` 晚」——**与 AOSP 相反**，已修正。

---

## 3. 时序与「能拦住什么」的关系

时序早，只意味着「跑在别人的代码前面」。能拦住什么，取决于**挂上去之后 hook 了哪些接口**。

| 目标的校验代码在哪 | 需要的最晚时机 |
|---|---|
| `Application.onCreate` | `attachBaseContext` 或更早（**Provider 也来得及**，它更早） |
| `ContentProvider.onCreate` | `attachBaseContext`（Provider 本身更早，但要比它早只能靠 `<clinit>`/`attachBaseContext`） |
| `Activity.onCreate` | `attachBaseContext` |
| **`Application` 的 `static {}`（`<clinit>`）** | **比 `new Application()` 还早 —— 只能靠双保险的另一处（`<clinit>` 自己）** |

最后一行是关键：**`<clinit>` 在类第一次被用到时执行，可能早于 `attachBaseContext`**
（`LoadedApk.makeApplication` 加载 Application 类时就会触发它的 `<clinit>`）。
所以双保险里 `<clinit>` 那份不是冗余，是覆盖「Application 自己的静态初始化」这个
最早的时机。

---

## 4. 现在实际用的是什么

```
sigcheck 单独方案（--sigcheck 不配 dex2c）
  ├─ inject-loadlib.py --entrypoints
  │    → <clinit> 插 System.loadLibrary   （覆盖 Application 静态初始化）
  │    → onCreate 插 System.loadLibrary   （覆盖 <clinit> 被删的情况）
  └─ Guard.java 的 catch(UnsatisfiedLinkError) → kill()   （so 缺失兜底）

去校验（scripts/uncheck/）
  └─ 改 android:name="com.nc.uncheck.SigFixApp"
       → SigFixApp.attachBaseContext 里调 SigFix.install()
```

两套都挂在**最早可用的位置**，区别只在于「改 dex 还是改 manifest」。

---

## 5. 如果将来要换挂载点

**能不能换，先看这条**：

| 想解决的问题 | 该换到哪 |
|---|---|
| 类名太显眼（`com.nc.uncheck.SigFixApp`） | `appComponentFactory`（更早 + 属性常见） |
| 想尽量少改 dex | `appComponentFactory` 或 Provider |
| 想覆盖 `<clinit>` 级别的初始化 | 只能继续用 `<clinit>` 注入，没有替代 |

**`appComponentFactory` 的注意点**：

```xml
<!-- 原包可能已经有这个属性 -->
android:appComponentFactory="androidx.core.app.CoreComponentFactory"
```

不能直接覆盖（会破坏 AndroidX 的组件实例化），必须**继承**：

```java
public class X extends androidx.core.app.CoreComponentFactory {
    @Override public Application instantiateApplication(ClassLoader cl, String name) {
        Application app = super.instantiateApplication(cl, name);
        /* 这里注入 —— 比 attachBaseContext 更早 */
        return app;
    }
}
```

`instantiateApplication` 里拿到的是 `Application` 实例但**尚未 `attach`**，
所以 `getBaseContext()` 还是 null —— 能做的是纯 native 侧的初始化（如 `System.load`），
依赖 Context 的动作要留到 `attachBaseContext`。

---

## 6. 常见误解（本文存在的原因）

| 误解 | 事实 |
|---|---|
| ❌ `ContentProvider.onCreate` 早于 `Application.attachBaseContext` | **反了**。Provider 在 `installContentProviders()` 里跑，那是 `makeApplication()` 之后 |
| ❌ 挂在 `Activity.onCreate` 足够早 | 太晚。`Application.onCreate` 和 Provider 都已经跑完了 |
| ❌ `<clinit>` 和 `onCreate` 双保险，`<clinit>` 是冗余 | 不冗余。`<clinit>` 覆盖「Application 类自己的静态初始化」，比任何 Application 方法都早 |
| ❌ 注入点越早，能拦的越多 | 时序只是前提。能拦什么取决于 hook 了哪些接口（见 §3） |

---

## 7. 加固包的运行期时序（2026-12-09 真机实测）

§1 讲的是**系统**的时序，回答"能挂在哪"。本节讲的是**我们产物**装上后
实际发生了什么 —— 两者不是一回事。

数据来源：`scripts/dev/trace-startup.sh com.xixin.box .MainActivity <serial>`
在 Xiaomi 2602BRT18C / Android 17 / arm64 上抓的 logcat（ART 的
`nativeloader` 标签 + 壳/nc 自己的日志）。

### 7.1 实际顺序

```
① zygote fork → ActivityThread.main()
    com.xixin.box: Process 30422 created

② ClassLoader 配置（ART nativeloader）
    Configuring clns-10 for other apk ...base.apk
      library_path = .../lib/arm64 : ...base.apk!/lib/arm64-v8a
      permitted_path = /data:/mnt/expand:/data/user/0/com.xixin.box

③ 壳 so 加载（从 dpt-libs，不是从 lib/）
    nativeloader: Load /data/user/0/com.xixin.box/dpt-libs/arm64/libxixin.so
                  using class loader ns clns-10 : ok

④ 壳的 JNI_OnLoad
    ├─ read_shell_config(assets/xixin_config)
    ├─ 密钥派生成功：
    │    dpt_native: [kl] apk=... cert_len=666 crc_rc=0
    │                text_crc=0x799952c1 derive_rc=0
    │    （= 证书 DER + CRC32(.text) + seed → master → 段密钥）
    ├─ load_peer_lib("nc")                       ❌ 失败（见 §7.2）
    │    nativeloader: Load libnc.so using **APEX ns com_android_art**
    │                  for caller core-oj.jar → dlopen failed: not found
    │    dpt_native: peer lib(nc) not loaded — its constructor defence will NOT run
    └─ JNI_OnLoad 返回 JNI_VERSION_1_6

⑤ libnc.so 由【业务路径】加载（不是壳）
    nativeloader: Load .../lib/arm64/libnc.so using class loader ns clns-10
                  (caller=/data/user/0/com.xixin.box/code_cache/xixin_dexes.zip) : ok

⑥ nc 的防御链（nox 侧，完整在跑）
    nc: 【成功】APK 已打开 / maps 直接定位到 APK
    nc: 【数据】多路取证书 ok=6/6 mismatch=0
         4 条路径各有：open / openat / openat64 / svc / syscall
    nc: actual_fp=d82e48dae7ce6268ebcefd61feb8128fdf1a55f574cbbbc788db7be4491b689e
    nc: 【流程】so 已加载,进入签名校验 sig_verify

⑦ xxxApplication.attachBaseContext → Application.onCreate
    （壳 so 里的 dex2c 转译方法）

⑧ Activity.performCreate → MainActivity.onCreate（壳 so）
    栈里可见：com.xixin.box.MainActivity.onCreate:-2
              com.xixin.box.MainActivity.l۟:-2
    ↓ onCreate 反射调用 l۟（libnc.so，已在 ⑥ 注册）
    ↓ l۟ 解 assets/xixin_data → 还原业务 dex
```

### 7.2 已知缺陷：壳加载 nc 这条链没生效

`dpt.cpp` 的 `load_peer_lib` 用 `System.loadLibrary("nc")`，实测必失败：

```
Load libnc.so using APEX ns com_android_art for caller core-oj.jar
  → dlopen failed: library "libnc.so" not found
```

**根因**：`System.loadLibrary` 依赖**调用栈上的 classloader 上下文**决定
namespace。壳的 `JNI_OnLoad` 由 ART 直接调用，栈上只有 `core-oj.jar`，
于是走了 ART 自己的 APEX namespace，那里没有 App 的 `libnc.so`。

**后果**：

| 影响 | 说明 |
|---|---|
| nc 的 constructor 防御不由壳触发 | nc 是被业务路径（⑤）带起来的 |
| `dpt_peer_verify_nc` 即使接线也无效 | 它想在壳的 JNI_OnLoad 里校验 nc 的 SHA256，但**那时 nc 还没加载、路径也拿不到** |

可行修法（未实施，需单独决策）：

- **绝对路径 dlopen**：从壳自身路径（`dladdr`）推出 `lib/arm64/libnc.so`，
  直接 `dlopen("<绝对路径>", RTLD_NOW)`，绕开 namespace 查找
- **推迟加载**：不在 JNI_OnLoad 里做，改由 `attachBaseContext` 之后的某个
  时点触发（那时 App classloader 已就绪）

⚠️ 但要注意：**nc 现在是被业务 dex 正常带起来的**（⑤ 就是 ok 的），
所以"删 nc 会崩"这条依赖**依然成立** —— 只是不经过壳。

### 7.3 怎么自己抓一遍

```bash
# 设备连上后
scripts/dev/trace-startup.sh <包名> [Activity简名] [设备序列号]

# 例
scripts/dev/trace-startup.sh com.xixin.box .MainActivity 192.168.1.5:42647
```

输出 5 段（so 加载 / JNI 入口 / 加固设施日志 / 失败项 / 存活状态），
原始完整 logcat 存到 `./startup-<pkg>-<时间>.log`，同时推一份到设备
`/sdcard/Download/`。

**它能证明什么**：so 的实际加载顺序、namespace、壳/nc 各自的防御链是否
真的执行、有没有 `UnsatisfiedLinkError`。

**它不能证明什么**：壳/nc 内部的细粒度步骤（那些是 `DLOGI`，Release 构建
被 `LOGGING_DISABLE` 编掉了）。要看细粒度得另编一版打开日志的包。

