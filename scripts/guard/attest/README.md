# scripts/guard/attest — Key Attestation（C/C++ 直连 keystore2）

新模块（不改冻结的 `scripts/guard/src/*.c`）。目标：在 `libnc.so` 内完成
Android Key Attestation：

1. C++ 通过 `libbinder_ndk` + AIDL 生成代码直连
   `android.system.keystore2.IKeystoreService/default`；
2. 生成带随机 challenge 的 EC P-256 key（attach attestation challenge）；
3. 取回证书链 DER（`KeyMetadata.certificateChain` / `getKeyEntry`）；
4. C 侧 mbedTLS 验证书链到内嵌 Google Root，解析
   OID `1.3.6.1.4.1.11129.2.1.17` 的 KeyDescription：
   - `attestationChallenge` == 本次 challenge；
   - `attestationSecurityLevel` / `keymasterSecurityLevel` >= TEE；
   - `attestationApplicationId`：包名 + 原始证书 SHA-256 匹配；
5. 判定函数标记 `.ncx` + Amice VMP；**只有 verify 判 TAMPER（如签名摘要
   不含原证书）才杀进程；`gr<0` / NA / ERR 降级不杀**（防误杀底线，详见
   `docs/技术专题/AI接手文档-2027-01-01.md`）。无 TEE/无 keystore2
   （Android < 12）返回 NA 降级。

## 预编译静态库（2027-01-01，省 NDK 编译时间）

- 与每包参数无关的 **57/65 个编译单元**（每个 ABI）提前编成静态库：
  `third_party/mbedtls/library/*.c`（24）+ `aidl_gen/src/*.cpp`（27）+
  `src/{attest_verify.c,attest_retry.c,attest_keystore2.cpp,attest_binder_shim.cpp,attest_cxx_stubs.c,ndk_shims.cpp}`（6）。
- 产物：`prebuilt/<abi>/libnc_attest_pre.a` + `BUILD_INFO`（源码/标志指纹/NDK r29），
  已 `llvm-strip --strip-debug` 缩体积；`protect.sh` 普通构建校验指纹后只现场编
  `attest_entry.c`（含每包生成的 `attest_expected.h`）与 guard 每包源，并链接该 `.a`。
- 混淆/VMP（Amice 插件要处理全部编译单元）或预编译指纹过期时自动回落全源码编译。
- 重新生成：`bash scripts/guard/attest/build-prebuilt.sh`（必须官方 Linux x86_64 NDK r29；
  本地 Termux aarch64 NDK 有已知产物 SIGILL 问题，不要用于入库）或在 GitHub Actions
  手动跑 `Build attest prebuilt static lib` workflow 下载 artifact；改了覆盖源文件或
  `lib-ndk.sh` 的编译 flags 后必须重跑，并同步 `prebuilt_hash.py` 的 `FLAGS_VERSION`。
  回归：`python3 scripts/guard/attest/tests/test-attest-prebuilt.py`（已接入 CI）。
- 设计/影响/维护细节见 `docs/技术专题/预编译静态库与NDK编译优化.md`。

## 重试与降级（M5，2027-01-01）

- 仅对瞬态错误在**后台 attest 线程**内重试：`ResponseCode` 22/24/25/27（RKP 池临时空/AAID 临时失败）
  与 Binder `EX_TRANSACTION_FAILED` 的 `STATUS_DEAD_OBJECT` / `STATUS_TIMED_OUT`。
  每次重试重新 `checkService`/`fromBinder`/`getSecurityLevel`（keystore2 重启后旧代理已死）。
- 退避 200ms/500ms，最多 3 次尝试（首次 + 2 次重试），总预算 1400ms（<1.5s），
  预算不足立即停止；`23/26`（需系统升级/永久不可 provisioning）明确归 NA 不重试。
- 其余服务/解析错误仍归 ERR 不杀（防误杀）；只有证书字段校验判 TAMPER 才杀。
- **残余风险**：能 hook 本进程 Binder/seccomp 的攻击者仍可让本模块降级（fail-open），
  本模块不因此改回全杀。

## 目录

- `src/attest_keystore2.cpp/.h` — C++ keystore2 客户端
- `src/attest_retry.c/.h` — 瞬态错误短退避策略（宿主可注入时钟）
- `src/attest_verify.c/.h` — ASN.1/X.509 解析 + mbedTLS 验链
- `src/attest_entry.c` — constructor 编排 + 随机 challenge + fail-closed
- `aidl/` / `aidl_gen/` — AOSP keystore2 + keymint AIDL 源/生成头
- `third_party/mbedtls/` — 裁剪 mbedTLS
- `roots/` — 内嵌 Google Attestation Root 证书
- `tests/` — 宿主解析/验链测试 + 真机对拍说明

## aidl_gen 手工补丁清单（重新生成 AIDL 会覆盖，必须重新打上）

`aidl --lang=ndk` 重新生成 `aidl_gen/src/*.cpp` 后，下面 3 个文件的补丁会丢失；
丢失后表现为 `fromBinder` 在 `APP_PLATFORM=android-21` 下全部返回 null →
attest 静默失效（不杀也不报错）。改动或重生成后请核对：

文件：`aidl_gen/src/IKeystoreOperation.cpp`、`IKeystoreSecurityLevel.cpp`、
`IKeystoreService.cpp`，每个文件三处：

1. 顶部 `#include <pthread.h>`（手加，生成代码默认没有）。
2. `_g_aidl_android_system_keystore2_<接口>_clazz`：
   - 文件级定义改为 `static AIBinder_Class* ..._clazz = nullptr;`（不要生成期
     `defineClass` 初始化，失败会静默固化 null）。
   - `fromBinder()` 用 `pthread_mutex_t` + 非空缓存惰性 `defineClass`（**不用
     `pthread_once`**：首次失败会永久固化）；`AIBinder_associateClass` 失败返回
     `nullptr`。
3. `readFromParcel(const AParcel*, std::shared_ptr<I>* instance)`：
   `AParcel_readStrongBinder` 后若 `binder.get() == nullptr`，置 `*instance =
   nullptr` 并返回 `STATUS_OK`（wire null 是合法 nullable 值）；其余情况
   `fromBinder` 失败仍返回 `STATUS_UNEXPECTED_NULL`。

校验命令（宿主编译全部 AIDL cpp 必须通过）：

```bash
A=scripts/guard/attest
NDKC=$HOME/android-sdk/ndk/29.0.0/toolchains/llvm/prebuilt/linux-aarch64/bin/clang
$NDKC --target=aarch64-linux-android21 -std=c++17 -fno-exceptions -fno-rtti -c \
  -I $A/aidl_gen/include $A/aidl_gen/src/IKeystoreOperation.cpp -o /tmp/iop.o
```

（同一补丁在前两个接口文件里逐字出现，搜索 `手工补丁：AIDL 重新生成会覆盖`
可快速定位。）
