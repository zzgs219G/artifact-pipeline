# AI 接手文档（2026-11-02）

> **给下一个接手这个项目的 AI。** 本文只写「不写下来你就一定会踩」的东西，
> 不写项目介绍（那看 `流程文档.md` §0.1b 全景图）、不写机制细节（那看 `流程文档.md`）。
>
> ⚠️ **本文与源码冲突时，以源码为准。** 文档会过期，源码不会。

---

## 0.0 读本文之前：先读这三份，否则会问错问题

> 📌 **不知道「该读哪份」→ `docs/README.md`**（文档总索引，2026-12-21 新建：
> 我要干什么 → 读哪份，一张表）。下面这三份是**不读会问错问题**的最小集。

> 🔴 **2026-11-10 补**。写这条的原因很直接：接手时只读了本文和 `流程文档.md`，
> 就以为「纯 C 桩的密钥在壳 so 里」，据此规划了整轮方案 —— 全是错的。
> 那件事 `模块联动关系.md` 写得清清楚楚。**本文不是全景，只是陷阱清单。**

| 顺序 | 文档 | 它回答什么 | 不读会怎样 |
|---|---|---|---|
| 0 | **`docs/操作手册/发布与验证流程.md`** | **改完代码到交付的完整 SOP**（打 tag / 换分发包 / 云端构建 / 真机验证） | 不打 tag、不换包、走本地构建 —— 交付的东西根本不是改后的代码 |
| 1 | **`docs/技术专题/模块联动关系.md`** | 模块之间**已实现**的 8 条隐式联动 + 组合矩阵 | 会重复设计已经做好的东西；会以为「勾 A 就自动有 B」 |
| 2 | **`docs/流程文档.md`** §3.7 | stringenc 内部完整机制（桩的两条路线、密钥来源、执行顺序） | 分不清 Java 桩与纯 C 桩的差异 |
| 3 | **`docs/操作手册/配置schema.md`** | schema 字段语义、UI 与执行的分工 | 改 schema 时改错层 |

**尤其是 `模块联动关系.md` 联动③④⑤⑧** —— 讲的就是「字符串加密 ↔ 壳」这条链。
联动⑧（2026-11-10 新增）明写了 **Java 桩与纯 C 桩在这条链上不对称**：

```
Java 桩：SEED = JniBridge.gseed()      → 密钥来自壳 so，去掉壳就解不开 ✅
纯 C 桩：NC_STRDEC_KEY_BYTES（编译期） → 密钥在 libnc.so，去掉壳照常解 ❌
```

如果你接手时要动「字符串加密与壳的联动」，**先看联动⑧再动手**。

---

## 0. 三十秒定位

```
/data/data/com.termux/files/home/克隆仓库x/     ← 所有仓库都在这一层（平级）
├── artifact-pipeline/     ← 主流水线（你大概率从这开始）
├── nox/                   ← so 段加密设施的【唯一源码真相源】
├── Dex2C/                 ← dex2c 转译引擎（自研 fork）
├── d2c/                   ← 上游 d2c（只读参考，不要改）
├── dpt-shell/             ← 基础加壳
├── EdgeRelay/             ← 触发网关（Cloudflare Worker）
├── ApkForge/              ← 本地 APK 工具（dex 注入 + 去签名校验，日常用它）
├── json/                  ← schema 镜像 + 去校验载荷分发
└── jian_box/              ← 被加固的目标 App（keystore 在这）
```

**改 so 层的东西去 `nox`，不要在 `artifact-pipeline` 里找 `nc_guard_*.c`**
——那已经在 2026-10-30 迁走上游了。

### ⚠️ 本仓库有两条方向相反的线

| 线 | 目录 | 卡片 | workflow | 文档 |
|---|---|---|---|---|
| **加固** | `scripts/guard/` 等 | `configs/v1`（7 模块） | `protect-modules.yml` | `流程文档.md` / `模块联动关系.md` |
| **去校验** | `scripts/uncheck/` | `configs/v2`（1 开关） | `uncheck.yml` | `scripts/uncheck/README.md` |

两条线**不共用代码、不共用 workflow、不共用文档**。
把去校验的改动混进加固文档是明确禁止的；反之亦然。

**去校验的日常入口是 `ApkForge`（本地 App），不是本仓库的脚本**
（本仓库只做上游参考实现 + 云端执行端）。详见 `scripts/uncheck/README.md`。

---

## 1. 周边仓库的角色（最容易搞混）

> 全部**平级并列**在同一父目录下。依赖方向**单向**：本仓库消费三个工具上游的
> 分发包（zip），工具上游都不认识本仓库。
>
> 🔴 **2026-11-10 补**：另有 `防御仓库/` 一个目录，里面是 7 个**只读参考**的
> 开源防御项目（Polaris / Tigress / o-mvll / VMPacker / XopProtector /
> sentry / amice）。**不要改它们**，用途是对照技术强度。评估结论：
> 虚拟化方面我们（nox 的 Amice VMP）已到 Tigress VM-1 级（superoperators +
> handler 拆分都启用了）；真正缺的是 **MIR 层反反编译**（Polaris 的
> dirty-bytes / function-splitting）与**检测评分化**（sentry 的加权三态）。

| 仓库 | 改什么 | 与本文档的关系 |
|---|---|---|
| `nox` | `scripts/so-guard/*.c`、`so-section-lock.py`、`so_section_mark.py`、`nox` CLI、`test.sh` | 打包成 `tools/nox.zip` 给本仓库。**完整说明见 [`上游仓库-nox.md`](./上游仓库-nox.md)** |
| `artifact-pipeline` | `protect.sh`、`guard/src/*.c`、`string-enc/`、`lib-ndk.sh` | 本仓库。消费 `tools/nox.zip`、`tools/dex2c.zip`、`tools/dpt-shell.zip` |
| `Dex2C` | `dcc.py`、`dex2c/writer.py`、`dex2c/compiler.py` | 打包成 `tools/dex2c.zip`（唯一转译引擎） |
| `dpt-shell` | 加壳器（Java） | 打包成 `tools/dpt-shell.zip`（packer 模块） |
| `d2c` | 上游 d2c | **只读参考，不要改** |
| `EdgeRelay` | Cloudflare Worker | 触发本仓库 workflow 的网关 |
| `jian_box` | 被加固的目标 App | keystore 在这里 |

**`artifact-pipeline` 里不保存 nox 的 `.c` 源码**，只有 `tools/nox.zip`。
同理也不保存 Dex2C / dpt-shell 的源码。

### 1.1 nox 上游的四个关键事实（改 so 层前必读）

1. **没有 `nc_guard_*.c` 可改** —— 去 `../../nox/scripts/so-guard/` 改。
   本仓库里连副本都没有（刻意：双源头必然漂移）。
2. **它有自己的 CLI 和自测**，本仓库文档此前完全没提：
   ```bash
   cd ../../nox
   ./test.sh                                   # V1–V10，零参数即可跑（判据 0 失败）
   ./nox protect mycode.c --apk app.apk -o libmy.so   # 一条命令编译+加密+strip
   ```
3. **改完必须换 zip** —— 🔴 **跑一键脚本，别手工 cp**（2026-12-16 加）：
   ```bash
   cd ../../nox && ./test.sh                     # 判据 0 失败
   # 出混淆包：推 tag 走 nox 的 release.yml（tag 名带 -obf）
   git tag vX.Y.Z-xxx-obf && git push origin vX.Y.Z-xxx-obf
   # 换到本仓库（它会删 tools/nox/、同步登记表、跑回归）：
   cd ../artifact-pipeline
   bash scripts/tools/release-nox.sh --zip <nox-vX.Y.Z-xxx-obf.zip> [--auto]
   ```
   ⚠️ **不要手工 `cp tools/nox.zip` + `rm -rf tools/nox`** ——
   那 7 步（混淆在位/来源可追溯/删解压产物/登记表/回归/commit/tag）脚本都写死了，
   手工做总会漏。详见 `AGENTS.md` §1.1「换包只跑 release-nox.sh」。
4. **两个 tag 陷阱**：tag 总数与最新值一直在涨，**别抄具体值**（取数：`cd ../../nox && git tag --list --sort=-v:refname | head -3`）。`v0.4.2` 始终不存在；
   CI clone nox 用的是 `ref: main`，不是 tag。详见 `上游仓库-nox.md` §8。

---

## 2. 测试样本（**别自己造样本**）

```
artifact-pipeline/scripts/样本.apk        ← 就是它，直接 git 跟踪了
```

- **它会被人手动替换**：作者偶尔会把最新打包的 APP 覆盖到这里。
  所以**不要**假设它对应某个固定版本，也不要拿 md5 去比对「哪个才是真的」。
- `*.apk` 在 `.gitignore` 里，这个文件靠 `!scripts/样本.apk` 白名单入库。
- **不要在 `/storage/emulated/0/Download/` 里翻样本**。那里是构建产物的下载目录，
  有几十个同名不同版的 apk，翻到旧版会得出完全错误的结论。

### 为什么这条要单独写

2026-11-02 接手时因为找不到样本，自己拉了一个「看起来对」的包做测试，
结果和作者的样本不是同一份（大小/证书/dex 数全一样，但内容差 454 万字节）。
后续用错样本排查了十几轮，得出了一堆错误结论。

---

## 3. 测试构建（远程 CI）

```bash
cd /data/data/com.termux/files/home/克隆仓库x/artifact-pipeline

# 最常用：标准档 + 自动签名（签名用仓库 Secrets 里的 keystore）
RELAY_TOKEN='zzgs219' python3 scripts/trigger_build.py scripts/样本.apk --so-max --sign

# 全模块（含 packer/antidiff/envcheck，慢）
RELAY_TOKEN='zzgs219' python3 scripts/trigger_build.py scripts/样本.apk --all

# 本地直跑（不经过网关，不需要 token）
export ANDROID_NDK_HOME=/data/data/com.termux/files/home/android-ndk-r29-aarch64/android-ndk-r29
bash scripts/pipelines/protect.sh scripts/样本.apk /tmp/out.apk --sigcheck --dex2c
```

### 关键信息

| 项 | 值 |
|---|---|
| **RELAY_TOKEN** | `zzgs219`（网关令牌；**不在环境变量里，GitHub Secrets 也只有 CI 能读**） |
| 网关地址 | `https://relay.614118.xyz` |
| 产物下载目录 | `/storage/emulated/0/Download/` |
| 产物命名 | `[App名]_signed_[HH_mm_ss].apk`（由 `trigger_build.py:artifact_filename` 生成） |

### ⚠️ token 的三个坑

1. **`RELAY_TOKEN` 存在 `artifact-pipeline` 的 GitHub Secrets 里，但 CI 根本不用它**
   —— 它的使用方是 EdgeRelay（Cloudflare Worker）。
2. **GitHub Secrets 只写不读**，连管理员也拿不到明文。
3. 所以本地要跑 `trigger_build.py` 时，**必须显式传 `--token` 或设环境变量**，
   否则会卡在 `getpass` 交互提示（非终端下抛 `EOFError`）。

### 产物名为什么长这样

```
输入 scripts/样本.apk  →  下载时改名 样本_signed_14_36_22.apk
```

`_clean_app_name()` 会剥掉 `-v2`/`_v2`/`·v2` 这类版本后缀。
所以**输入文件名决定产物名**——用 `scripts/样本.apk` 就会得到 `样本_signed_*.apk`，
这是正常的，不是 bug。

---

## 4. 真机验证（**最容易假阴性的地方**）

```bash
export PATH=/data/data/com.termux/files/home/android-sdk-tools-static-aarch64/platform-tools:$PATH

# ⚠️⚠️ 必须先卸载 + 清缓存，否则会误判
adb uninstall com.xixin.box >/dev/null 2>&1
adb install -r -g -t <产物.apk>
adb logcat -c
adb shell "monkey -p com.xixin.box -c android.intent.category.LAUNCHER 1" >/dev/null 2>&1
sleep 12
adb logcat -d | grep -E " nc *:"          # 看加固链路日志
adb shell "ps -A | grep xixin.box"        # 进程存活？
adb logcat -d | grep -iE "SIGILL|FATAL"   # 崩溃？
```

### ⚠️⚠️ 同包名反复装卸会污染 ART 缓存 —— 这是最大的假阴性来源

**现象**：同一个包，前一次装能跑，后面装就 SIGILL；或者反过来。

**根因**：反复 `adb install/uninstall` 同一个包名，ART 的
`/data/dalvik-cache`、`/data/app/<pkg>/oat/` 会残留旧状态。签名一换就触发
缓存重建，于是「重签一下就好了」——**看起来像签名问题，其实是缓存问题**。

**判断方法**：如果「同一份 apk 有时能跑有时崩」或「重签就好」，先怀疑缓存。

**处理**：`adb uninstall` 后加 `adb shell pm clear <pkg>`，或者换个包名测。

> 2026-11-02 因为不知道这条，把缓存污染误判成「签名工具问题」，连续排查了
> 十几轮，先后错误怀疑过：zipalign、apksigner 版本、签名别名、zip 条目顺序、
> APK Signing Block 结构。每次都被实测推翻但没怀疑到验证环境本身。

---

## 5. 签名

### 远程 CI 自动签（推荐）

```bash
python3 scripts/trigger_build.py scripts/样本.apk --so-max --sign
```

流程（`.github/workflows/protect-modules.yml`）：
```
zipalign -f -p 4 → apksigner sign → 上传 R2
```
用仓库 Secrets：`KEYSTORE_BASE64` / `KEYSTORE_PASSWORD` / `KEY_ALIAS` / `KEY_PASSWORD`。

⚠️ **keystore 必须与上传 APK 同源**，否则证书绑定失败（`k_so` 由证书 DER 派生，
换了证书密文解不开 → `-12` fail-closed → SIGILL）。

### 本地签

```bash
# 可用 keystore（原包签名密钥）
/data/data/com.termux/files/home/克隆仓库x/jian_box/熠小夕.keystore
  别名: 熠小夕    storepass: z2458181028    keypass: 245818
  证书 SHA-256: D82E48DA E7CE6268 EBCEFD61 FEB8128F DF1A55F5 74CB BBC7 88DB7BE4 491B689E

# ⚠️ 必须照 CI 的顺序：先 zipalign 再 apksigner
ZA=/data/data/com.termux/files/home/android-sdk-tools-static-aarch64/build-tools/zipalign
$ZA -f -p 4 in.apk aligned.apk
apksigner sign --ks jian_box/熠小夕.keystore --ks-pass pass:z2458181028 \
    --key-pass pass:245818 --ks-key-alias 熠小夕 --out out.apk aligned.apk
```

**apksigner 的三个位置**（都验证过可用，行为一致）：
```
/data/data/com.termux/files/usr/bin/apksigner                        ← Termux 包管理器
/data/data/com.termux/files/home/android-sdk/build-tools/37.0.0/apksigner
/data/data/com.termux/files/home/android-sdk/build-tools/35.0.0/apksigner
```

### CI 签名（可选，`sign=true` 才跑）

默认**不签名** —— 本仓库契约是「产出未签名包，开发者自行重签」。
只有显式请求 `sign=true` 时才用仓库 Secrets 里的 keystore 重签。

| 场景 | 是否需要签名 |
|---|---|
| App 正常流程 | ❌ 不需要，开发者自己重签（既有契约） |
| CLI 调试（`trigger_build.py --sign`） | ✅ 需要，省掉手工重签 |

**四个 Secrets**（Settings → Secrets and variables → Actions）：

| Secret 名 | 内容 | 怎么生成 |
|---|---|---|
| `KEYSTORE_BASE64` | keystore 文件 base64 | `base64 -w0 release.keystore` |
| `KEYSTORE_PASSWORD` | **store 密码**（keystore 容器密码） | 你自己的 |
| `KEY_ALIAS` | key 别名 | 你自己的 |
| `KEY_PASSWORD` | **key 密码**（该别名对应的私钥密码） | 你自己的 |

> ⚠️ **store 密码与 key 密码不一定相同。** 实测踩过：两个填成同一个 →
> `java.security.UnrecoverableKeyException: Cannot recover key`。
>
> 陷阱在于 `keytool -list -storepass <store密码>` **能通过** —— 它只校验
> store 密码、不校验 key 密码。所以「keystore 载入成功」不等于「密码正确」，
> 真正的失败要等到 `apksigner sign` 才暴露。
>
> 本地先验一次：`keytool -list -keystore release.keystore`（会分别问两个密码）。

**keystore 必须与上传 APK 同源**（本仓库最重要的一条签名约束）：
`libnc.so` 里 `k_so = HKDF(master, SHA256(certDER), ...)`，换证书重签 →
运行期派生失败 → 包起不来（返回 `-12`）。所以 Secrets 里的 keystore
必须就是签那个 APK 的同一个证书。

**用 CLI 存 Secrets**：

```bash
REPO=zzgs219G/artifact-pipeline
base64 -w0 release.keystore | gh secret set KEYSTORE_BASE64 --repo "$REPO"
gh secret set KEYSTORE_PASSWORD --repo "$REPO"   # 交互式提示，值不回显
gh secret set KEY_ALIAS         --repo "$REPO"
gh secret set KEY_PASSWORD      --repo "$REPO"
```

⚠️ `gh secret set` **不带 `--body`** 才安全（交互输入、不进 shell history）。
带 `--body` 传值会进 history，别用。

**签名相关报错对照**：

| 现象 | 原因 |
|---|---|
| `❌ 请求了 sign=true 但缺少 Secrets: ...` | 四个 secret 没配齐 |
| `❌ keystore 解密失败` | base64 截断（`base64` 没加 `-w0`，带换行）或密码错 |
| `Cannot recover key` | `KEY_PASSWORD` 与 `KEYSTORE_PASSWORD` 填成了不同/相同的错值 |
| 装上去启动即退出 / SIGILL | keystore 与上传 APK 不同源 → 证书绑定 fail-closed(`-12`) |

### 远程构建产物名与耗时

| 配置 | 耗时 | 备注 |
|---|---|---|
| `--sigcheck`（默认档） | ~54s | so 约 78KB |
| `--so-max`（sigcheck+dex2c+stringenc） | ~90s | 本轮实测 89s |
| `--all`（6 模块） | ~115s | so 约 328KB |

**耗时分布**（`--all` 的 87s 模块编排内）：

```
dex2c 转译                 20.0s   23%
NDK 编译                   10.3s   12%
解包 + stringenc + anti-diff 31.4s  36%
apktool 回编                9.7s   11%
dpt 加壳                   11.2s   13%
```

**结论**：NDK 编译不是瓶颈，优化空间有限。别为省 6 秒动编译参数。

---

## 6. 工具链位置

```
NDK r29 (aarch64 host):
  /data/data/com.termux/files/home/android-ndk-r29-aarch64/android-ndk-r29
  → 交叉编译器: toolchains/llvm/prebuilt/linux-aarch64/bin/aarch64-linux-android26-clang
  → llvm-readelf / llvm-objdump / llvm-objcopy / llvm-nm 都在同目录

Android SDK build-tools:
  /data/data/com.termux/files/home/android-sdk-tools-static-aarch64/build-tools/
  → aapt、aapt2、zipalign

其它 build-tools（含 apksigner / d8）:
  /data/data/com.termux/files/home/android-sdk/build-tools/{35,36,37}.0.0/

dex 工具:
  d8: /data/data/com.termux/files/home/android-sdk/build-tools/35.0.0/d8

adb:
  /data/data/com.termux/files/home/android-sdk-tools-static-aarch64/platform-tools/adb
```

⚠️ **`ANDROID_NDK_HOME` 默认未设置**，本地跑流水线必须自己 `export`。
⚠️ Termux 上 `/tmp` 不可写，**临时目录用 `mktemp -d`**，别写死 `/tmp/xxx`。

---

## 7. 真机

```
设备: Redmi 2602BRT18C
系统: Android 17 (SDK 37)
ABI:  arm64-v8a only（abilist32 为空 → **无法测 armeabi-v7a**）
包名: com.xixin.box
```

**32 位（v7a）只能靠离线验证**：用宿主机跑 ELF 解析逻辑去解真实 v7a 产物。
没有 qemu-arm，没有 32 位设备。

---

## 8. 这个项目的历史陷阱（每条都真实踩过）

### 8.1 「试过、崩过、回退过」的结论要核对崩在哪一行

`变更历史.md` 里 2026-10-21 记着「动态注册会崩」，挡了半年。实际崩的是
**`constructor(200)` 里调 `FindClass`**（动态链接器在 `dlopen` 内部执行，
classloader 未建立），而不是 `JNI_OnLoad` 里调（ART 主动回调，会切 classloader）。

**结论**：看历史结论时，去翻当时的 commit，确认失败的**具体形态**。

### 8.2 冻结模块不能随便改

**清单在 `AGENTS.md` §1，本文不抄**（抄一遍就是第二份真相，必然漂移）。
改之前必须在当次对话里**用户明确点名**，并跑完全部回归 + 在 `docs/变更历史/` 留痕。

### 8.3 改 `.c` 必须双 ABI 验证

`APP_ABI := armeabi-v7a arm64-v8a`。只测 arm64 会漏掉 ELF32 相关的问题
（2026-11-02 的 v7a SIGILL 就是这么漏了几个月）。

### 8.4 「失败但继续」等于「从来没生效」

`protect.sh` 里删 `.comment` 那步在 CI 上失败了**三个月无人发现**，因为：
```bash
echo "[strip] ⚠️ .comment 移除失败（objcopy 异常）——继续但不阻塞"
```
根因是 GH Actions 没有 GNU `objcopy`（只有 `llvm-objcopy`）。

**推论**：不能阻塞出包的步骤，**必须在产物侧有断言**（写进 `test.sh`），
不能只看日志有没有报错。

### 8.4.1 本地 Termux 构建的 so 装机必崩 —— 验证只能走云端（2026-11-09 血泪）

```
本地 Termux (NDK r29, linux-aarch64) 编译 → 装机 SIGILL
  且：连纯 --sigcheck（完全不含 stringenc-native 代码）也崩
  且：关掉段标记也崩
云端 CI (r27d / r29 都试过) → 全部正常
```

逐字节对比两边 `.text`：**大小完全相同（166772），只差 22 字节，
全是 SIMD 栈访问偏移**（`ldr q1,[x9,#0x290]` vs `#0x280`）——
高度怀疑与 nox VMP 对栈布局的隐含依赖有关（未证实）。

**教训：本地装机的"能跑/不能跑"结论一律不可采信。**
这一条不懂，会像我一样连续误判"锁箱失败""clang 版本不兼容"，
每次都要重跑云端才发现方向错了。

**正确姿势**：
```bash
RELAY_TOKEN=... python3 scripts/trigger_build.py --sigcheck --stringenc \
    --stringenc-rules '**' --sign
# → 下载 → adb install → 看 logcat
```

### 8.4.2 C 桩的五个必崩点（改这块前必读）

真机实测，每条都是硬崩溃：

| # | 症状 | 根因 | 修法 |
|---|---|---|---|
| 1 | `无法得知本次的随机桩名` | STEP3 编 so 早于 STEP5 注桩 | `emit-stub-decl` 只算名字不注入 |
| 2 | `library "libnc.so" not found` | STEP5 放 so 的条件漏了 `WANT_NATIVE_STUB` | 条件补上 |
| 3 | `JNI_ERR returned from JNI_OnLoad` | 桩 `<clinit>` 里 loadLibrary 时类正在初始化，`FindClass` 自己失败 | 删自建 OnLoad，改 JNI 短名绑定 |
| 4 | `NoSuchMethodError: ncSetKey([B)V` | ART 在**类链接阶段**解析 native 短名（早于 `<clinit>`） | 密钥编译进 so，不经 Java |
| 5 | App 起得来但功能全废（Room 报 `no table with name <密文>`） | `bootstrap` 只在 `JNI_OnLoad` 里调，纯 native 桩组合没有 OnLoad → **密钥永远没设** | `nc_ensure_key()` 惰性注入 |

**第 5 条最危险**：解密失败是静默的（返回原密文，不崩不报错）。
为此加了 `nc_strdec_fail_count()` —— **非 0 就说明加固在静默劣化**。

### 8.5 加密了内容 ≠ 隐藏了结构

六段 RC4+HMAC 把字节变成密文，但 `.eh_frame` 里 709 个 FDE 把每个函数的
精确起止地址全列出来了。**评估加密效果时要问「还有什么没加密但能推出结构」**。

### 8.6 报告结论要用实测复核

外部报告里凡是「推测」「应该」的措辞都要当待验证项。已知错误：
- 「`--strip-all` 会一并去掉 libc++ 源码路径」→ 错，那在 `.rodata`，`--strip-all` 不碰
- 「推测只加了 `-fvisibility=hidden`/`-Oz`/strip，需要新增 `-fno-ident`」→ `-fno-ident` 早已在
- 「`getauxval` 我们完全没有」→ 有，但用于 CRC32 能力探测，不是反 hook 自检

---

## 9. 改完必做

```bash
# nox 改了什么（在 nox 仓库）
cd ../../nox && ./test.sh          # 判据：最后一行「结果: N 通过, 0 失败」（N 会涨，别抄）

# 分发包要更新（artifact-pipeline 消费的是 zip，不是你的工作区）
# ⚠️⚠️ 2026-11-24 血的教训（v0.9.48-maps-fix 丢混淆事故）：
#   make-zip-lib.sh 【没设 AMICE_BUNDLE 就是不混淆的普通编译】——
#   上一手照旧流程直打，nox 设施层的 VMP/MBA 全部静默丢失，
#   全部测试照绿（test-so-lock 用源码编译，不消费 .a），装机也正常 ——
#   两个月后才发现生产包的解密链裸奔。
#   生产 zip 必须带混淆，二选一：
#   a)【推荐】nox 侧推 v0.9.48-maps-fix-obf 风格的 tag 走 release.yml（勾 obfuscate）
#   b) 本地打：先 export AMICE_BUNDLE=<amice-android-ndk-bundle 解压目录>
export ANDROID_NDK_HOME=/data/data/com.termux/files/home/android-ndk-r29-aarch64/android-ndk-r29
cd ../../nox && bash scripts/make-zip-lib.sh <版本号-obf>      # 静态库形态（生产用，版本名带 -obf）
cd ../../nox && bash scripts/make-zip-src.sh  <版本号>         # 源码形态（仅调试，不需混淆）

# 🔴 换到本仓库：跑一键脚本（别手工 cp + rm -rf）
#    它做 7 步：nox 状态 / test.sh / 混淆在位 / 来源可追溯 / 换包+删 tools/nox/ /
#    登记表同步 / 消费方回归（test-so-lock）/ commit+tag+push（--auto）
cd /path/to/artifact-pipeline
bash scripts/tools/release-nox.sh --zip ../../nox/dist/nox-<版本-obf>.zip [--auto]

# 回到本仓库：先跑不依赖 NDK 的
cd artifact-pipeline
python3 scripts/actions/tests/test-docs-paths.py
bash scripts/lib/tests/test-so-lock.sh   # T34 会断言 .a 混淆在位（无混淆必红）

# 端到端
RELAY_TOKEN='zzgs219' python3 scripts/trigger_build.py scripts/样本.apk --so-max --sign
# → 装真机验证（记得先 uninstall + pm clear）
```

⚠️ **`tools/nox.zip` 必须是静态库形态**（只有 `.h` + `.a`，没有 `.c`），
CI 的 `setup-toolchain` action 会校验，源码形态会直接失败：
```
❌ nox.zip 缺 arm64-v8a 静态库
❌ nox.zip 含 C 源码（应为静态库形态）
```

⚠️ **不要凭 `tools/nox.zip` 里的 `VERSION` 去写 CI 的 `ref`**——
那是包版本（形如 `2026.11.02-final`），不是 git tag。nox 仓库的 tag
当年凭 "v0.4.2" 猜 tag 导致 checkout 直接失败。要写就写取数命令，别抄具体 tag 名。
⚠️ **打 tag 时注意**：nox 的 `release.yml` 只在勾选 obfuscate 时用 Amice 混淆 .a；
不带混淆出的 .a 是普通编译版。**这条不只关乎"验证 VMP 改动"** ——
生产分发的 .a 一律要带混淆（混淆只能在 nox 打包时做，消费方拿到 .a 后
无法再补），语境不是"改 VMP 才需要"。2026-11-24 v0.9.48-maps-fix 事故
的根源之一就是本条原文把混淆说成"验证 VMP 改动时"的事，误导换包人跳过。

---

## 9.5 待办（仍没做的）

> 已完成的项已归档到 `docs/变更历史/01-架构演进-2026-11.md`。
> 这里只留**现在仍然没做**的 —— 写"已完成"的清单会一直过期。

> 📌 **另一份以「可跑判据」为准的清单：`docs/防御清册.md`**。
> 它每条防御都配一条能跑的验证命令（条数用 `grep -c '^| [0-9]' docs/防御清册.md`
> 取，别抄 —— 这个数 2026-12-15 一天内从 45 涨到 48，两处文档都抄漏了）；
> 末尾「说了但没做到」表
> 就是本节的一个子集。**两处不一致时以清册为准**（它带可执行判据）。
> 清册由 `scripts/actions/tests/test-defense-manifest.py` 守着
> （判据必须存在 + 已注册 CI + 不许删「说了但没做到」表）。

### ⚠️ 仓库体积守则（2026-12-13 瘦身后，防止再涨回去）

瘦身从 706MB 到 155MB（历史重写，详见变更历史 01）。**体积是会被无声
吃掉的**，加约束比事后清理便宜：

| 规则 | 理由 |
|---|---|
| **不要提交大文件的新版本**（`tools/*.zip`、`*.jar`、样本 APK） | 当前 `tools/` 里 5 个分发包 63.5MB 是**必要的**（保持现状，用户已决策）。但每换一次版就在历史里留一份：`dpt-shell.zip` 曾有 12 版占 175MB、`nox.zip` 98 版占 34MB。换版前先想「旧版还需要吗」 |
| **验证样本放仓库外** | 根 `lib/arm64-v8a/` 38 个 so（80MB）就是「一次验证的样本进了仓库」的代价。样本库在 `/storage/emulated/0/MT2/`，不属于版本控制 |
| **推完查垃圾** | `git count-objects -v` 的 `garbage:` 非 0 就是推送残骸（本项目出现过 114MB 与 578MB 两次）。`git gc --prune=now` 清 |
| **定期 `git gc`** | 松散对象曾累积 239MB。`git count-objects -vH` 看 `count:` 与 `size:` |
| **改完 `.gitignore` 要验证不误伤** | `/lib/` 锚定仓库根（不伤 `scripts/lib/`）；`git check-ignore -v scripts/lib/common.sh` 应无输出 |

⚠️ **历史重写（`filter-repo` + 强推）是不可逆操作**，会让所有旧克隆作废。
要做必须：① 先备份 `.git`；② **逐 tree 比对**证明除目标文件外无变化；
③ 保留被标签引用的 blob，否则标签语义失效；④ 通知所有人重新 clone。

| 项 | 状态 |
|---|---|
| **🟡 artifact-pipeline 已接 DexPatcher 字节层（提交 `4cf43f2`）** | **STEP5 已接线；端到端已在云端跑通**（job `09ttzrb2vs3-62845f45`，106s）。现状/下一步/实测数字/踩过的坑全部在 **`docs/待删除/待办-字节层接入.md`**（先读那份）。要点：`apktool d -r -s`（不反汇编）解包 0.36s + 回编 0.81s；注入类单独汇编成 `classes2.dex`（绕开 `DexClassBuilder` 不支持 tries）；⚠️ `-s` 模式 `--no-debug-info` 不生效（dex 仍有 887 个 debug_info）；stringenc/anti-diff 仍绑 smali，**不动** |
| **UI 层不拦 `dex2c_stub` × 纯 C 桩的互斥** | `dex2c_stub` 已从 UI 隐藏（`hidden: true`，2026-11-27），但若有人直传 CLI，仍靠 `trigger_build.py` / `protect.sh` 两层 fail-fast 兜底。schema 没有表达"互斥"的能力（`required.unless` 只能表达"必填豁免"） |
| `armeabi-v7a` 真机验证 | 本机只有 arm64 |
| 本地 Termux 产出坏 so 的根因 | 22 字节 SIMD 栈偏移差异，原因未查清。见 §8.4.1 |
| **ChaCha20 真机耗时** | 未单独测量。TotalTime 差异在噪声内 —— 只能说"没有可测的代价"，不能说"更快" |
| ChaCha20 SIMD | 未做。v7a 的 NEON 是可选扩展，且 §8.4.1 的 SIMD 栈布局问题未查清 |
| **壳的签名校验走弱路径（可被 hook）** | `JniBridge.clinit()` → `veritySignature()` → `verifyAppSignature()`（`dpt_risk.cpp`）经 `PackageManager.getPackageInfo` → `SigningInfo.getApkContentsSigners` 取证书，**全程 Java 接口**，hook 这三处即可绕过。⚠️ 同一个壳里已有强实现 `dpt_cert_first_signer()`（`dpt_cert.c`：`open` APK + 解析 EOCD/Signing Block/v2-v3，**只依赖 `open`/`pread`**，且已被 `dpt.cpp:1082`、`dpt_keyladder.c:1001` 使用）。改法：`veritySignature` 改用 `dpt_cert_first_signer` 取 DER + SHA256 比对，不需要 `JNIEnv`，也就不必依赖 1467 个 `<clinit>` 反射注入触发。**对比**：nox 侧 `sig_collect_fp()` 是 6 路直读 + 内联 svc 交叉比对（真机日志 `ok=6/6 mismatch=0`），那才是抗 hook 的 |
| **「删壳必崩」测不出干净结论**（2026-12-16 判定：不测，如实记录） | 不是因为难，是**变量混在一起**。脱壳后同时有多个崩溃源在场：① 壳 so 删了 → `MainActivity` 的 4 个方法（`attachBaseContext`/`onCreate`/`onConfigurationChanged`/`l۟`）实现没了 → 类加载/调用失败；② Java 层签名校验插桩（几乎每个类都插）→ 对方要批量删（正则 / 解密字符串找反射调用点）；③ **只要 nc 被加载，签名不对就必然闪退**。<br>三者**互相掩盖**：崩了 → 无法反推是哪个源。要控制变量就得同时改多件事，每改一件就破坏签名 → 又得重签 → 又被 sigcheck 杀 → 又回到 ③。<br>**结论：这条不是「待测」，是「测不了」** —— 不做，如实留这里。<br>⚠️ 另：「删 nc 必崩」是**结构性**的、静态可证（`Guard.java` 的 `catch (UnsatisfiedLinkError) { kill(); }` + `NcLink.ensureLoaded()` 抛 ULE），不需要真机 — 原来把两条混成一条写错了。见 `壳防御改造方案.md` §3.7 |
| **x86 / x86_64 的壳 so 未验证** | 当前构建用 `--exclude-abi` 只出 arm64 + arm。另两个 ABI 的产物从未在真机/模拟器验过 |
| **插桩脚本为何用 Python 正则而非 dexlib2** | 本轮做过评估，结论是**不换**：<br>① **构建速度**：插桩耗时含在「解包+stringenc+anti-diff 的 31.4s」里，瓶颈是 dex2c(20s) 与 anti-diff 遍历，不是插桩方式。<br>② **代码量**：`encrypt-strings.py` 2660 行里跟 smali 格式相关的约 20%，其余是加密规则/桩生成/排除逻辑 —— 换库只能减两成。<br>③ **bug**：历史 4 个插桩 bug 里只有 1 个（报错七，正则双重转义）属于「手写正则」类；更严重的报错三十五（anti-diff 拆散 wide 寄存器对）、报错四十二（多路取证书判定）与用什么库无关。<br>另：`dpt-shell` 侧生成新类用的是 **dexmaker**（成熟 Java 库），与这里的「改现有类」是两种场景，不必强行统一。<br>⚠️ androguard 只读、不支持写回 dex，`dpt-unpack.py` 那类要**写**的场景用不了它。 |
| **🔴 第五个加载点 `NcLink.ensureLoaded()` —— 清空方法体必崩** | 除四层外，签名校验模块自带 `NcLink.ensureLoaded()`（`System.loadLibrary("nc")`），由 `Guard.c()` 第一行调用。**不受任何开关控制**。<br>**实测（2026-12-12 用户）：只清空它的方法体 → 闪退**。死因不是心跳（心跳早已关闭，见下），是 `Guard.c()` 的 `catch (UnsatisfiedLinkError) { kill(); }` —— 后面 `ncguardSelftest` / `heartbeat` / `ncVerify` 全抛 ULE → fail-closed 自杀。<br>**正确做法**：连 `NativeGuard.c(ctx)` 的调用点一起删（`xiApplication.onCreate` + `MainActivity` 各一处），整个 `Guard.c()` 不执行。<br>**不要给它加开关**：关掉必然触发那个 `kill()`，除非连整条调用链摘掉 —— 那就等于关掉签名校验模块。做成开关的误用风险 > 收益。<br>详见 `流程文档.md` §3.12.12「第五个加载点」。 |
| **易误解：`DT_NEEDED` 加载了 so ≠ Java 能调它的 native 方法** | `libnc.so` 被第②层 `DT_NEEDED` 映射进进程后，`/proc/self/maps` 里有它，但 **`JNI_OnLoad` 不会被 ART 回调**（那是 `System.loadLibrary` 时才触发的），所以 `RegisterNatives` 没执行 → `ncVerify`/`heartbeat` 全是 `UnsatisfiedLinkError`。<br>⚠️ **这会让 `LoaderInit.isNativeReady()` 误判**：它只读 maps 找 `/libnc.so` 行，看到有就返回 true，第③层因此跳过 `System.load()`（而那本来能触发 `JNI_OnLoad`）。当前不出事（nc 的 constructor 已把签名校验做完），但若有代码依赖 Java 侧调 native 方法，这个跳过会让方法永远未注册。<br>**判据区分**：`src=needed` + `ra_delta≈0x188` = linker；`src=direct` + `ra_delta≈0xbb88` = Java 主动。 |
| **易误解：心跳默认是关的，别把「删代码后闪退」归因到它** | `NC_ENABLE_HEARTBEAT` **默认不定义**（2026-12-09 关闭，`nc_link.c` 顶部有完整论证）。关闭时 `nc_heartbeat_expired()` 恒返回 0 = 永不超时，`arm_constructor()` 直接 return。<br>构建侧 `lib-ndk.sh:65` 同样默认不定义，恢复需 `export NC_ENABLE_HEARTBEAT=1`（两侧必须同开）。<br>**关闭理由**：它堵不住「删 `loadLibrary` → so 不加载」（`armed==0` 直接放行），却会造成后台冻结/doze/GC 停顿 > 8s 就 SIGABRT —— 是唯一的「用一会后闪退」来源。<br>⚠️ `docs/` 里此前**完全没有这条记录**（2026-12-12 补）。 |
| **第②层 `DT_NEEDED` 全挂 38 个 so → 实例数由 namespace 决定（实测 1~2 份，非 38 份）** | **先纠正一个曾经的误判**：曾据「logcat 里 `nc0` 出现 2 次」推断「挂 38 个就有 38 份实例、38 次解锁」。**实测证明这是错的**。<br>**实测数据（2026-12-11，囧次元 1.0.17，加探针 U17/U18/U19 后取得）**：<br>· APK 内业务 so 38 个，`DT_NEEDED libnc.so` **38/38 全部注入**<br>· 一次运行实际加载 13 个带 `DT_NEEDED` 的 so，**`nc0` 只出现 1 次** → 只解锁 1 次<br>· 另一次运行出现 2 次 → 探针显示**两组不同虚拟基址**（`0x70db2aa000` / `0x7478c4f000`），`inodes=1`（同一文件）<br>**规律**：linker 按 **namespace** 判断复用，不按 so 个数。<br>```<br>同一 namespace（clns-10）+ 不同 caller dex（classes7/11/15.dex）→ 复用同一份实例 → 解锁 1 次<br>不同 ClassLoader → 落在不同 namespace → 新建实例 → 再解锁 1 次<br>```<br>**所以真实代价**：实例数 = 加载它的 **namespace 数**（本包 1~2），**不是 so 个数（38）**。先前担心的「38 倍开销」不成立。<br>**⚠️ 但仍不是零风险**：① 插件化 / 多 ClassLoader / 动态加载 jar 的 App 会产生更多 namespace → 实例数随之增长，无上限保证；② 每份实例仍要完整解锁（读 98 MB APK 的 EOCD/签名块 + 派生 k_so + 逐段 `mprotect`/解密 + 起一个 25 秒轮询的 watchdog 线程）；③ 解锁时机由第三方 SDK 决定（实测启动后 4 秒），可能落在主线程跑 UI 时。<br>**已核实不成立的风险（此前的猜测，已用静态分析推翻）**：<br>· ❌ **页权限竞态** —— `.ncx` 与 `.text` 确实同页（`.text` 结束 = `.ncx` 开始 = `0x88814`），但 `mprotect` 改的是调用进程的页表，两份实例是**两套独立虚拟映射**（基址不同），互不影响。<br>· ❌ **VMP 解释器互踩** —— `.ncs`（3376 B）运行期确实被写（熵 6.15→7.13），但它有 **147 条重定位** → loader 必须给 COW 私有页 → 两份实例各写各的副本。<br>**是否需要优化**：本包实测只有 1~2 份，开销可接受。**建议先不改架构**，改为：① 探针保留（U17/U18/U19 已进产物，任何包都能一眼看出实例数）；② 若将来遇到 namespace 多的 App（插件化/多 dex 动态加载）实测实例数偏大，再做「后续实例复用首实例解密结果」（可行性已核实：`.ncx`/`.ncxr` **零重定位**，解密内容与地址无关，可跨实例拷贝；且实测 `inodes=1`，同一文件可做共享公告板）。<br>**当前判断**：功能正确（真机 75 秒+ 无崩溃），只在本机（Redmi 2602BRT18C / Android 17 / arm64）验证，armv7 无设备。 |
| **🟡 存档：防御清册 `docs/防御清册.md` 里的「说了但没做到」表** | 该表 7 条即本节的子集。**清册不许删这张表**（`test-defense-manifest.py` T4 断言它在）。两处不一致时以清册为准（它带可执行判据，本节是叙述）。 |
| **🟡 架构：四层注入器接口风格不统一（技术债，实测已部分一致）** | **2026-12-12 实测四个注入器的真实签名**：<br>· `inject-loadlib.py` —— flag 风格（`--launcher --entrypoints --so-name`），无位置参数<br>· `inject-needed.py` —— 位置参数 `libnc.so *.so`，无 `--apk`<br>· `inject-direct-load.py` —— `decompiled_dir` + `--apk` + `--dry-run`<br>· `inject-provider-load.py` —— `decompiled_dir` + `--apk` + `--dry-run`（**与上一个完全一致**）<br>**结论**：后两个已经统一，前两个各有各的理由（loadlib 需要 entrypoints 列表；inject-needed 改的是 ELF 不是 smali，不需要解包目录）。<br>**为什么不强改**：属历史演进，强行统一会牵动 4 个注入器 + 各自测试（73 / 64 / 45 / 15 断言）＋ protect.sh 调用点。收益（一致性）小于成本。<br>**新增注入器时**：跟 `inject-direct-load.py` 的风格走（位置参数 + `--apk` + `--dry-run`）。 |
| **🟡 架构：`LoaderInit.java` 行数偏多（但 68% 是注释）** | **2026-12-12 实测**：462 行，其中 **314 行是注释（68%）**，真实代码约 148 行。旧描述写的「427 行」已过时，而且用总行数判断「职责过多」本身不准确 —— 这个仓库的风格是重注释。<br>它承担的职责：加载（`load`）/ 探针（`isNativeReady`）/ 写日志（`logLayer`）/ 判来源（`logEarlyLayers`）/ 解密（`decode`）。<br>**为什么不拆**：① 被第④层 `ProviderInit` 复用，拆成多个类会让 dex 里多几个类名（隐蔽性变差）② 真实代码仅约 148 行，不属于"过大"③ 拆分的收益（可读性）小于成本（多类、多引用、多测试）。<br>**若将来一定要拆**：按「加载 + 探针」和「日志」分成两个类，别再细化。 |
| **🟢 架构：`ProviderInit` 依赖 `LoaderInit`（已兜底）** | 第④层复用第③层的 `LoaderInit.load(ctx, fromLayer)`，不重复实现加载逻辑。若没勾第③层（`--no-reflect-load`），`inject-provider-load.py` 会**自动从 `stub-src/` 补装 `LoaderInit.smali`**（`do_inject` 的 ① 步），所以不会出现 `NoClassDefFoundError`。<br>**风险已消除**，记录在此避免以后误判成 bug。 |
| **易误解：`--vmp` ≠ 「有没有 VMP」** | 产物里**始终有两套独立的 VMP**：<br>① **nox VMP**——`nox/scripts/make-zip-lib.sh` 编译 nox 自己的 `nc_guard_*.c`（锁箱解锁链），解释器段 `.ncr`、字节码 `.ncq`+`.ncs`。**随 `libnox.a` 一起发**，由 nox 发版 tag 的 `-obf` 后缀决定（当前 `v0.9.83-dssalt-obf` 已开）。不勾任何参数它也**一直在**。<br>② **消费方 VMP**——`protect.sh` 编译 `scripts/guard/src/*.c`（签名校验判定点：`derive_expected` / `sig_compare_fp` / `nc_verify_t1` / `nc_link_judge` / `g2_verify`），解释器段 `.nct`、字节码 `.ncv`+`.ncw`。**这才是 `--vmp` 控制的**。<br>→ 所以「不勾 `--vmp`」= 少了第二套，不是「没有 VMP」。给第三方 App（尤其自带壳/播放器的影视类）加固时，不勾第二套是降低转译风险的合理取舍，但别误以为裸奔。完整清单见 [`VMP覆盖清单.md`](VMP覆盖清单.md) |

### ✅ 已完成（留档，别再当待办）

> 下面这些曾经挂在「待办」表里 —— 但它们**已经做完**（`~~删除线~~` + ✅）。
> 2026-12-16 拆出来：一条「已修 2026-12-15」混在「仍没做的」里，读的人会以为还没做。
> 完整叙述见 `docs/变更历史/`。

| 已完成的项 | 结论 |
|---|---|
| ~~🔴 P0：`libnc.so` 可被替换成空 so~~ → **✅ 已实现（2026-12-09），真机验证通过** | **实测结论：把 1.2 MB 的 `lib/arm64-v8a/libnc.so` 换成 5 KB 的空 so（只导出 `JNI_OnLoad` + `l9.ir`），App 照常启动。** 四道潜在检测全部不工作：① 壳主动加载 `load_peer_lib("nc")` 必然失败（APEX namespace）；② `dpt_peer_verify_nc` 是空实现（`DPT_EXPECT_NC` 从没传过）；③ nc 的构造器防御壳触发不到；④ 业务侧 `Lx3/ax/zo/l9;` 与 `ir()` **无任何外部引用**（`l9` 只在自身 smali 里出现 2 次，业务 dex 里只有 1 个字符串池条目）。后果：nc 的全部防御（6 路取证书 / 段解密 / `sig_check`）消失，壳的签名校验仍照常跑 → **看起来一切正常**。<br>**修复需三件事，缺一不可**：① 壳拿到 nc 的真实路径（`dladdr` 壳自身路径推 `<dataDir>/../lib/<abi>/libnc.so`，或 Java 侧传 `ApplicationInfo.nativeLibraryDir`）—— ⚠️ 注意壳在 `dpt-libs/<abi>/`、nc 在 `lib/<abi>/`，**目录不同**，现在 `dpt_peer_verify.c` 的"so 同目录回落"根本找不到；② 打开 `DPT_EXPECT_NC` + 把 nc 的 SHA256 编进壳（**需两阶段构建**：先编 nc → 算哈希 → 再编壳，存在循环依赖）；③ 校验失败 fail-closed（`_exit(1)` 逻辑已有，接上即可）<br>**✅ 2026-12-09 完成**：`protect.sh` 逐 ABI 把 nc 的 SHA256 编进壳（壳在 `JNI_OnLoad` 里校验，不符则 `_exit(1)`）。真机验证通过（192.168.1.7）。⚠️ 首版曾因**哈希算早了 568 字节**（objcopy 去 .comment + 一级锁箱会改 nc）导致正常包被误杀闪退 —— 修法是把 STEP3.5（编壳 so）挪到锁箱之后。详见 `../../dpt-shell/docs/踩坑与根因.md` 第七节。⚠️ 「换空 so 后拒绝运行」这一步未实测（用户选择理论检查）。⚠️ x86/x86_64 仍敞着 —— 那两个 ABI 没有 nc。 |
| ~~`load_peer_lib("nc")` 必然失败~~ → **✅ 已改绝对路径 dlopen（v1.7.0-apath）** | 壳 `JNI_OnLoad` 里 `System.loadLibrary("nc")` 的调用栈只有 `core-oj.jar`，走 ART 的 APEX namespace → `dlopen failed`。nc 实际是被业务 dex 带起来的（`caller=code_cache/xixin_dexes.zip`）。两个可行修法见 `壳防御改造方案.md` §3.5：绝对路径 dlopen / 推迟到 attachBaseContext 之后。⚠️ 由此 `dpt_peer_verify_nc` 即使打开 `DPT_EXPECT_NC` 也无效（那时 nc 还没加载） |
| ~~**🔴 纯 dex 组合（只勾 anti-diff / 只勾 packer）流水线必失败**~~ → **✅ 已修（2026-12-14）** | 原现象：`protect.sh in.apk out.apk --anti-diff` 报 `❌ 不是目录: $WORK/decompiled` → `inject-direct-load.py` 抛 `RuntimeError: AndroidManifest.xml 不存在或解析失败`。<br>**根因**：STEP5 的 `repack_unpack` 被包在「有 so 需求」的 `if` 里（那句注释写的是「有 so 需求的组合才执行 STEP 3/4」——**但 STEP5 一起被包进去了**），而四层注入段在那个 if **外面**。<br>**修法（三件事，缺一不可）**：<br>① 新增 `_core_needs_so()` —— 把散落 6 处、字面完全相同的「有 so」4 元组判据收成一个函数（唯一真相；散着写已经因此漏过 `--envcheck` 一次，见该函数头注）；<br>② **给 ③④ 层加 `&& _core_needs_so` 守卫** —— 这是解包能提前的**前提**：此前它们靠「解包还没发生 → 注入器报不是目录 → rc=2 → 走跳过分支」侥幸躲过。解包一旦提前，注入器 rc 变 0 → 真的把 `LoaderInit` / `ProviderInit` 写进 dex，却没有 `libnc.so`（**反向验证已确认：删掉守卫，脏包真的出现**）；<br>③ 把 STEP5 解包段（`STEP5_APK` 计算 + `log_step 5` + `repack_unpack`）提到「有 so」条件之外，其后用 `if _core_needs_so; then` 重新接上。<br>**验证**：· 纯 `--anti-diff` rc=0（此前 rc=1）· 纯 `--anti-diff --packer` 真实 dpt 加壳 rc=0 · 产物**无** `LoaderInit/ProviderInit/ncinit` · `test-protect-packer-wiring.sh` **从 8 项红 → 全绿**（它就是为这个 bug 写的）· 反向验证 B：把解包放回 if 内 → 重新 rc=1 · 有 so 组合（`--sigcheck` 真出包）4 层注入全在、证书指纹不变。<br>⚠️ **不是把 6 处判据都换掉** —— 另有 3 处（`SIGCHECK\|ENVCHECK\|TRANSPILE`、`SIGCHECK\|TRANSPILE`、`SIGCHECK\|ENVCHECK`）**刻意少了某项**，属有意，不许为「整齐」也换掉。 |
| **✅ 共用模块已重整（2026-12-13）：10 个模块，重复清零** | 判据与完整判断表见 `AGENTS.md` §2.9。本轮把「换个调用方答案一样」的重复全部合并：<br>· `SMALI_DIR_RE` 6 份 → `apk-common.py`（注释里曾写着「改动须 grep 三处」）<br>· `find_smali_file` 4 份 · `_ensure_dcc_dir` 3 份 → 同上<br>· AXML 解析 3 份 → `axml-read.py`（+ `set_boolean_attr` 消掉 patch-* 的 16 块）<br>· ZIP 底层序列化 10 块 → `zip-format.py`（与标准库 zipfile 逐字段对拍）<br>· APK 签名块解析 3 份 → `apk-signing.py`（三实现 DER 逐字节一致）<br>· manifest 解析 4 块 → `manifest.py`（零依赖兜底 vs androguard 结果一致）<br>· 注入器 CLI 2 块 → `apk-common.build_inject_parser`<br>**统一入口**：`from scripts.lib import dex, apk` 一行（`__init__.py` 别名表桥接连字符文件名）。<br>**11 份 bootstrap 从 6 行降到 2 行** —— 复用成本降下来，才不会再长出副本。<br>⚠️ **判断错过一次要记住**：`patch-debuggable`/`patch-extractnativelibs` 我最初判「缺省语义相反→不该合并」，错在**只看差异没看共同的 52 行核心**。「有差异」≠「不该合并」，要看差异能否参数化。<br>⚠️ **第二条边界**：风险等级不同的代码即使算法相似也不合并 —— `axml-read`（读，错了是结论错）与 `axml_edit`（写，错了是产物坏）刻意分开。 |
| **✅ 已解决：手写 dex 解析 → 统一到 `scripts/lib/lib-dex.py`** | 2026-12-12 抽出（`header_counts` / `strings_of` / `has_string`），2026-12-13 全量核实：**已无任何文件再手写 `struct.unpack_from(..., 0x38)`**。<br>**当初的代价（记下来）**：散在 9+ 个文件里时，`protect.sh` 又新写了一份 `strings_of()` —— 而那份**带真实 bug**：把 ULEB128 读出的「UTF-16 字符数」当「字节长度」用，中文串被截断，导致误判「中文日志没进产物」，白查了半天产物。<br>**教训**：这类「读错偏移也不报错、只是结论错」的代码，必须有单一真相 + 独立测试（`test_lib_dex.py` 34 断言，专门钉中文串长度）。 |
| ~~**🔴 终止方式仍是 Debug 取向：`SIG_IGN` ×2 可绕过**~~ → **✅ 已修（2026-12-15）** | `sig_raw_die()`（`sig_check.c`）= `svc` 直投 `tgkill(SIGABRT)` + `__builtin_trap()` 兜底。**PLT 这条路已堵死**（不用 `abort`/`_exit`/`raise`/`syscall`，全内联 `svc`），但信号这条路敞着：① `signal(SIGABRT, SIG_IGN)` → `__builtin_trap()` 生成 `brk #1` → 信号兜底；② 再 `SIG_IGN` 掉它 → **进程存活，防御失效**。<br>**已加第三层 `svc exit_group(139)`**（内核销毁，不生成信号、无 handler 可注册 → `SIG_IGN` 无效）。顺序：`LSGD` 日志（**在 tgkill 之前**，之后进程随时可能已死）→ `tgkill(SIGABRT)`（留 tombstone）→ `nanosleep(200ms)`（给 debuggerd 落盘）→ `exit_group(139)` → `__builtin_trap()` 兜底。<br>**⚠️ 本次顺带修掉两个文档没写的问题**：<br>① **`sig_raw_die` 原来不在加密段**（`nm` 段索引 15 = `.text`，而三个 `delayed_kill_N` 在 17 = `.ncx`）—— 它既是**明文**、又是三者**共用**点。已补 `SIG_KILL_SECTION`，与变体同段。<br>② **它调 `getpid()` → 生成 `getpid@plt`**（与 `gettid()` 同一条「不经 libc」的理由那里漏了）→ 攻击者改 4 字节让 tgkill 收错 pid。已改 `svc __NR_getpid`。反汇编验收：本函数体内只剩 `bl siglog_c`。<br>**⚠️ 文档纠错**：`__builtin_trap()` 在 aarch64 是 **`brk #1` → SIGTRAP（133）**，**不是 SIGILL（132）** —— 旧注释写的「SIGILL 也会留 tombstone」是错的（已实测）。<br>**为什么仍保留 SIGABRT**（刻意的，别随手改）：SIGABRT → debuggerd → `/data/tombstones/` 有完整 backtrace，2026-12-09 靠它直接读出加载链（`#00 libnc.so` → `#15 xcrash.NativeHandler`）；且 3.12.11 的验收就是「长驻驱动 + 断言退出码 **134**」。`exit_group` 是**兜底**不是替代。<br>**回归**：`scripts/guard/tests/test-die-layer3.sh`（**9 断言**，已挂 CI）。T4 是真跑：SIG_IGN ×3 后仍被 `exit_group` 杀死（rc=139）+ 对照「tgkill 确实被绕过」。三条反向验证都做过（删 exit_group / 去段标记 / 换回 getpid → 各自精确变红）。 |
| **✅ 四层逐层独立兜底全部验证通过（2026-12-12）** | 四层各有关闭开关（`NC_LOADLIB` / `NC_HIDE_LOAD` / `NC_DIRECT_LOAD` / `NC_PROVIDER_LOAD`，默认全 1），逐层关掉其它三层后出包装机，**每层都能单独把 `libnc.so` 拉起来**。<br>**⚠️ 第③层必须直接调用 `System.load`，不能反射**：反射时栈顶是 `java.lang.reflect.Method`（`core-oj.jar` 的类）→ ART 选 APEX ns → `JNI_OnLoad` 找不到 `NcLink` → `JNI_ERR` → `kill()`。直接调用时栈顶是本类 → App 的 `clns-*` ns → 成功。<br>**⚠️ 验证 L3 时必须处理第五个加载点 `NcLink.ensureLoaded()`**（它硬编码 `System.loadLibrary("nc")`，由 `Guard.c()` 调，不受任何开关控制）—— **且必须连 `NativeGuard.c()` 调用点一起摘**，只清空方法体会命中 `catch(UnsatisfiedLinkError){kill()}` 直接闪退。见 `流程文档.md` §3.12.12。<br>**⚠️ 2026-12-10 文档里「System.load namespace 无关」是错的** —— 那时栈是「nc 已被加载后的重复调用」，看不出 ns 问题。详见 `流程文档.md` §3.12.12。<br>详见 `变更历史/01` 2026-12-12 条目。 |
| ~~**✅ 四层加载路径全部落地（2026-12-11）**~~ | ①dex插桩 ②DT_NEEDED ③反射 ④AXML Provider，四层在产物里都在（真机 `dumpsys` + `[layer]` 日志双重确认）。<br>**怎么看出是哪层加载的**：`files/sigcheck_log.txt` 的 `[layer]` 行 + `files/ncguard_log.md` 的 `U20` 行，配合判定（详见 `流程文档.md` §3.12.12）。<br>⚠️ **U20 判据 2026-12-17~12-19 坏过两个月**：nox `ncg_load_origin` 加 `noinline` 后 `fa[1]` 跨模块 → 恒判 `direct`（原始差值 `0x2e6…`~`0x373…`，正常应是 `0x188`/`0xbb88`）。**看 U20 一定要看原始差值**；nox `v0.9.99-origin-obf` 已修，`nox/test.sh` 的 V24 钉住。<br>**实测顺序**：`L2 DT_NEEDED` → `L4 Provider` → `L1 <clinit>` → `L3 反射`。<br>⚠️ **L1 的日志只在 L2 关掉时出现** —— L2 抢先加载的话 `<clinit>` 没机会跑，看不到不是 bug。<br>⚠️ **第④层的坑**：`<provider>` 的属性必须按 resourceId **升序**（`name`→`exported`→`authorities`），否则 AOSP 的 PackageParser 遇降序就 break，**系统静默不注册**（而 androguard 解析正常，看不出问题）。 |
| **✅ 已解决：`_load_module` 曾有 5 份实现 → 现已统一到 `scripts/lib/lib-loader.py`** | 2026-12-10 抽成单一真相，提供 `import_by_path` / `import_by_relpath` / `repo_root_from` 三个 API，**统一 fail-fast**（文件不存在抛 `FileNotFoundError`，绝不返回 `None`）。调用方现有 4 处，每处仍保留 3~6 行 `_load_by_path_bootstrap` —— 那是「加载器无法自举」的**唯一允许的重复**（见 lib-loader.py 文末「自举说明」），不是技术债。<br>**本轮核实（2026-12-12）**：`encrypt-strings.py` / `inject-loadlib.py` / `inject-provider-load.py` / `inject-direct-load.py` 全部走 `lib-loader.py`，无一处再自写路径算法。其中 `inject-provider-load.py` 用了动态模块名（其余固定 `lib_loader`），行为等价。<br>**没有独立测试**，靠 5 个调用方的测试间接覆盖（inject-loadlib 73 / inject-direct-load 45 / inject-provider-load 15 / stringenc 冒烟 / uncheck resolve 17）。 |
| ~~🔴 第②层 `DT_NEEDED` 只覆盖 14/38 个 so~~ → **✅ 已突破（S6 新增 PT_LOAD）** | 见上一条。原「24 个主动拒绝」的原因保留在此备查：S5（小位移 <1 页）能安全注入 13 个；S4（大位移）前查 `adrp→BSS`，为 0 才放行（1 个）；其余 24 个的 BSS 位移必跨页 → `.text` 里的 `adrp` 失效 → SIGSEGV（`libaddressing_ffi.so` 79 处、`libjnidispatch.so` 41 处、`libzhuque.so` 4636 处）。<br>**S6 如何绕开**：不扩任何现有 `PT_LOAD` 的 `p_filesz` → **BSS 零位移** → `adrp` 与重定位全都不用动，新数据放进新增的 `PT_LOAD`（槽位从 `PT_NOTE` 借）。 | `inject-needed.py` 的 S5（小位移 <1页）能安全注入 13 个；S4（大位移）前查 `adrp→BSS`，为 0 才放行（1 个）。其余 **24 个主动拒绝** —— 它们的 BSS 位移必跨页 → `.text` 里的 `adrp` 失效 → 运行期 SIGSEGV（`libaddressing_ffi.so` 79 处、`libjnidispatch.so` 41 处、`libzhuque.so` 4636 处）。<br>**能不能突破 14/38**：理论上有两条路（未做）—— ① 改写 `.text` 里的 `adrp` 立即数（要反汇编 + 重编码 ARM64 指令，风险高）；② 把新数据塞进 `.dynstr` 后的空隙以做到"零位移"（实测 38 个里只有 2 个有空隙 ≥ 所需）。<br>**当前行为是正确的**：拒绝注入不会产出坏包，日志用 `⏭️` 与 `❌` 区分。详见 `变更历史/01` 2026-12-10 条目。 |
| ~~**🔴 `sig_raw_die` 仍是单点（三个 `delayed_kill_N` 共用它）**~~ → **✅ 已修（2026-12-15）** | 3.12.11 的设计意图是「多个独立出口，patch 一个不影响其他」——`delayed_kill_0/1/2` 确实写了三个独立函数体（`test-so-lock.sh` T13 断言地址不同），**但三者最后都调同一个 `sig_raw_die()`** → patch 它一处，三个变体全废。<br>**修法**：拆成 `sig_raw_die_0/1/2` 三个独立函数体（各 232 B / 都在 `.ncx` / 各带自己的 `LSG_KILL_LAYER3_V0/V1/V2` 日志 id 与不同 nanosleep 时长 200/240/280ms）。<br>**⚠️ 坑**：三份文本若相同，`-Oz` 的 machine outliner 会抽成 `OUTLINED_FUNCTION_N` → 换了个地方的单点（实测 116 B ×3 全 bl 同一块）。所以「三份有差异」是**载荷**不是修辞，`test-die-layer3.sh` T3b/T3c 钉住（反向验证：改回相同 → T3c 精确变红）。<br>**同日还发现**：`sig_verify` 里 `sig_collect_fp` 的返回码被压成 `killvar = 0` → **variant 1 走不到**、`-2`（确认重签/被劫持）也掉进 variant 0（最轻）。已按返回码映射修好。 |

### 千万别做的事

| 别做 | 原因 |
|---|---|
| **用「体积变了」判断「功能进去了」** | 2026-12-09 实例：给壳传 `-DDPT_EXPECT_NC_SHA256` 后 so 涨了 8 KB，我据此认为 nc 校验生效。实际那 8 KB 是**路径探测代码**，哈希根本没进产物（逐字节搜索 0 次命中）。<br>**根因**：`.a` 里的 `.o` 是在 dpt-shell 自己的 CMake 编好的，消费方 CMake 传宏只影响**编译**，不影响**链接已编好的 `.o`** → 那份永远是旧宏状态。<br>**正确验法**：在产物里找那个字节序列。<br>`python3 -c "d=open('x.so','rb').read(); print(d.count(bytes.fromhex('5412da0a')))"`<br>凡「编译期常量/宏控制的行为」，都必须这样验 —— 因为宏的生效范围是编译单元，不是链接产物。 |

| 别做 | 原因 |
|---|---|
| **删壳 dex 里的「垃圾类」（随机包名，如 `CGrt/LDm/lwVhG-N`）** | 它们**不是无用代码**，是壳的完整性哨兵：`dpt_risk.cpp:216` 的 `junkCodeDexProtect()` 在壳初始化时 `FindClass(g_shell_config.junk_cls_name)`，**找不到就 `dpt_die_3()`**。看着像诱饵（类里全是 `throw NPE`/`System.exit`，必然无调用者），但删了 App 直接起不来。名称由 `JunkCodeGenerator`（dpt 上游 `ecad43e` 2025-05-05 引入）在加壳时随机生成，每次构建不同 —— 别按上一次的包名去 grep |
| **本地 Termux 构建后装机验证** | 产物必 SIGILL，连纯 sigcheck 也崩。见 §8.4.1 |
| 删 Java 桩代码 | **已归档**（2026-11-22，`docs/备份/java桩-归档-2026-11-22/`），`stub_impl` 选项已从 schema 删除。`--dex2c-stub` 联动实现保留给将来的 Java 插桩模块 |
| 给 `nc_strdec.c` 加计算量来"提升强度" | 加轮数不解决可逆性，白慢 |
| **跨 so 的 dlsym 契约只验一侧** | 符号名必须两侧用同一份字面量核对。壳侧漏 `extern "C"` → mangling 成 `_Z10ncg_strkeyv` → dlsym 静默失败，全程没有任何报错（v1.6.0 实测） |
| **改宿主测试覆盖不到的文件后只跑宿主测试** | `nc_strdec_jni.c`（JNI 层）宿主编不到。2026-11-10 精简注释时误删一个 `#define`，346 项宿主测试全绿、NDK 编译直接炸。**改到这类文件必须补一次真实编译** |
| **「包壳时也留编译期常量」** | 常量与壳两条密钥来源同时存在 → 去掉壳 so 会回退到常量 → 照样能解 → 「去不掉壳」失效。`protect.sh` 按 `WANT_PACKER` 分支就是为了这个 |
| 抄具体 tag 名/版本号/断言数进文档 | 这些一直在涨，没有任何机制保证文档跟着变。一律给取数命令。<br>⚠️ **2026-12-15 补**：AGENTS.md 已经抄了 10 处 `**N 断言**` 且**漂过 5 次**。现在有 `scripts/actions/tests/test-doc-assert-counts.py` 守着（文档写数 vs 实测 → 漂移就红，已挂 CI）。**新增抄数仍不建议** —— 有这条断言也只是"能发现"，不是"不用改" |

### 跨仓库速查（2026-11-10）

联动已达 8 条、跨 3 个仓库，**要查「某参数谁传给谁」，直接看**：

```
docs/技术专题/模块联动关系.md  §1.0 跨仓库参数总表
```

11 行，每行：参数 / 谁生成 / 谁消费 / 存在哪 / 丢失会怎样。
按数据实际流向排序，不按模块排序。表后还列了「最容易误解的三处」。

## 10. 一句话交接

**先看源码，再看文档。** 这个项目的文档写得很细（`流程文档.md` 2300 行、
`变更历史.md` 150+ 条报错），但它们**描述的是当时的代码**。改之前先
`grep` 一下源码，确认文档说的还在不在。

反过来，**踩坑经验一定要写回 `docs/变更历史/`** —— 这个项目靠它避免了大量重复劳动。
