# scripts/guard/attest — Key Attestation（C/C++ 直连 keystore2）

新模块（不改冻结的 `scripts/guard/src/*.c`）。目标：在 `libnc.so` 内完成 Android
Key Attestation，作为 `--sigcheck` 的硬件级锚点，抵抗 libc hook / seccomp 路径重定向。

## 已验证状态（2026-12-31）

- 原签名探针包（`probe-harness_sigcheck-attest-fix2.apk`，299,688 B）：
  ```
  ctor run start
  keystore2 ok: certs=4 pkg=com.nc.probe
  verify vr=0 reason=
  ```
- SRPatch 强度 4 去签后的包（`probe-harness_sigcheck-attest-fix2_kill_SRPatch.apk`，2,311,107 B）：
  ```
  ctor run start
  keystore2 ok: certs=4 pkg=com.nc.probe
  verify vr=-1 reason=attestation signature digest mismatch
  TAMPER -> kill
  ```
  → 启动即闪退。TEE `attestationApplicationId` 的签名摘要变成重签证书 `4926…`，
  与内嵌原证书摘要 `839875…` 不一致。
- 真机 Android 17 / StrongBox 4 级证书链验证通过。
- 当前 HEAD 在 fix2 基础上又做了：非阻塞 `AServiceManager_checkService`、staging
  fail-fast、调试日志默认关闭（`NC_ATTEST_DEBUG`）；**这些收尾改动尚未重新过网关构建/真机复测**。

## 数据流

```
libnc.so constructor（attest_entry.c）
  ├─ 跳过：expected 全零 / isolated uid>=99000 / 读不到包名 / getrandom 失败
  ├─ 随机 challenge（内联 svc getrandom，不经 libc）
  ├─ attest_keystore2.cpp（C++，AIDL NDK 生成客户端）
  │    ├─ dlopen("libbinder_ndk.so") + dlsym 全部 C API（不新增 DT_NEEDED）
  │    ├─ AServiceManager_checkService(
  │    │    "android.system.keystore2.IKeystoreService/default")
  │    ├─ getSecurityLevel(TRUSTED_ENVIRONMENT)
  │    ├─ generateKey(KeyDescriptor{APP, uid, alias},
  │    │    KeyParameter: ALGORITHM=EC, KEY_SIZE=256, PURPOSE=SIGN|VERIFY,
  │    │    DIGEST=SHA_256, EC_CURVE=P_256, NO_AUTH_REQUIRED=true,
  │    │    ATTESTATION_CHALLENGE=challenge)
  │    ├─ 取 KeyMetadata.certificate(leaf) + certificateChain(其余 DER 拼接)
  │    └─ deleteKey(临时 alias)
  ├─ attest_verify.c（mbedTLS + 手写 DER 解析）
  │    ├─ 证书链验到内嵌 Google Root（RSA + ECDSA；PQC ML-DSA root 暂不支持）
  │    ├─ 从根往下找第一张带 OID 1.3.6.1.4.1.11129.2.1.17 的证书
  │    ├─ KeyDescription: attestationChallenge == challenge；
  │    │    attestationSecurityLevel / keymasterSecurityLevel >= TEE
  │    ├─ tag 709 attestationApplicationId：包名 + 签名证书 SHA-256 匹配
  │    └─ 返回 OK / NA / TAMPER / ERR
  └─ TAMPER → 内联 svc tgkill(SIGABRT) / exit_group；NA 降级放行
```

## 目录

- `src/attest_entry.c/.h` — constructor、challenge、kill、fail-closed
- `src/attest_keystore2.cpp/.h` — C++ keystore2 客户端 + 证书链拆分
- `src/attest_verify.c/.h` — DER/X.509 解析 + mbedTLS 验链
- `src/attest_roots.h` + `roots/google_attestation_roots.pem` — 内嵌 Google Root
- `src/attest_binder_shim.cpp` — 39 个 `AIBinder_*/AParcel_*/AStatus_*` 运行期 dlsym 转发
- `src/ndk_shims.cpp` — `AParcel_markSensitive` 转发
- `src/attest_cxx_stubs.c` — hidden `abort/syscall` 覆盖（避免 T9 未定义 PLT 符号）
- `aidl/` — 27 个 AOSP keystore2/keymint AIDL 源
- `aidl_gen/include/` — `aidl --lang=ndk` 生成头 + 16 个 AOSP binder 头（已去掉 `__INTRODUCED_IN` 以便 API21 编译）
- `aidl_gen/src/` — 27 个生成 `.cpp`（拍平），其中 `IKeystore{Service,SecurityLevel,Operation}.cpp`
  的 `fromBinder` 有手工补丁：延迟 defineClass + associateClass + 直接构造 Bp
- `third_party/mbedtls/` — mbedTLS 3.6.8 裁剪（24 个 `.c` + 最小 config + 头 + LICENSE）
- `tests/test-attest-verify.sh` — 宿主测试：正例 / challenge 篡改 / 摘要篡改
- `tests/fixtures/` — 自签测试链 + 合成 attestation 扩展
- `docs_keystore2_findings.md` — AIDL 拉取/生成/API 调研记录

## AIDL 重新生成（会覆盖手工补丁，需重打）

```bash
AIDL=$HOME/android-sdk/build-tools/35.0.0/aidl   # 35 是 aarch64 可执行；36/37 是 x86-64
$AIDL --lang=ndk --structured --stability=vintf \
  -I aidl -o aidl_gen/src -h aidl_gen/include $(cat minimal_files.txt)
```

生成后必须：
1. `sed -i 's/__INTRODUCED_IN([^)]*)//g' aidl_gen/include/android/*.h`（API21 编译）；
2. 把三个 `IKeystore*.cpp` 的 `fromBinder` 改为：
   ```cpp
   if (binder.get() == nullptr) return nullptr;
   if (_g_aidl_android_system_keystore2_<X>_clazz == nullptr) {
     _g_aidl_android_system_keystore2_<X>_clazz =
         ::ndk::ICInterface::defineClass(descriptor, <onTransact>);
   }
   if (_g_aidl_android_system_keystore2_<X>_clazz != nullptr) {
     (void)AIBinder_associateClass(binder.get(), _g_aidl_android_system_keystore2_<X>_clazz);
   }
   return ::ndk::SharedRefBase::make<Bp<X>>(binder);
   ```
   原因：`AIBinder_prepareTransaction` 要求 binder 已关联 class；静态初始化阶段
   `dlopen` 可能失败导致 class 指针为 null，必须运行期惰性重建；`associateClass`
   失败会导致 `prepareTransaction` 返回 INVALID_OPERATION（真机日志 `binder error -129`）。

## 构建接线

- `scripts/guard/hash/make-sig-hash.sh` 第 4 个可选参数生成 `attest_expected.h`
  （原始签名证书 DER SHA-256，用于 appId 比对）。
- `scripts/pipelines/protect.sh`：
  - STEP1 调用 make-sig-hash 时传 `$WORK/attest_expected.h`；
  - `WANT_SIGCHECK=1` 时拷 `attest/src/*.{c,cpp,h}` 到 `$SIG_DST`；
    `attest_expected.h` 缺失直接 exit 1（拒绝 fail-open）；
  - AIDL 头/`.cpp` 拷到 `$WORK/project/jni/attest_aidl/`；
  - mbedTLS 整目录拷到 `$WORK/project/jni/mbedtls/`。
- `scripts/lib/lib-ndk.sh`：
  - `APP_CFLAGS` 加 `-DMBEDTLS_CONFIG_FILE=\"nc_mbedtls_config.h\"`；
  - `LOCAL_LDLIBS := -llog -ldl`（**不链 `-lbinder_ndk`**，避免 Android<10 无该库导致
    `libnc.so` 加载失败）；
  - `SOURCES`/`LOCAL_C_INCLUDES` 增加 `mbedtls/library/*.c`、`attest_aidl/*.cpp` 及对应 include。

## 体积（fix2 构建实测）

| ABI | 原 sigcheck libnc | 加 attest 后 |
|---|---:|---:|
| arm64-v8a | 75,408 B | 311,304 B |
| armeabi-v7a | 50,676 B | 185,072 B |

APK：108,473 B → 299,688 B（未签名 293,585 B）。

## 兼容/调试/已知边界

- `APP_PLATFORM=android-21`；`libbinder_ndk.so` 用 `dlopen` 运行期解析，Android<10/无
  keystore2 时返回 NA 降级；`AServiceManager_checkService` 非阻塞（fix2 之前用
  `waitForService`，旧设备可能挂启动，已改）。
- **调试日志**：`NC_ATTEST_DEBUG` 宏默认未定义（`nc_dbg` 编译为空）；定义后会写
  logcat tag `NCATTEST` + `/storage/emulated/0/Android/media/com.nc.probe/ncattest.log`
  （仅探针排障用，路径硬编码 com.nc.probe，正式版不要开）。
- Google Root：内嵌 RSA + ECDSA 两张；**PQC ML-DSA-87 root 被 mbedTLS 3.6.8 拒绝解析，
  已从 roots PEM 删除**；若未来设备链根在 PQC root，验链会失败。
- 吊销列表未检查（离线无网络；可按需内嵌快照）。
- `mbedtls_x509_crt_verify` 会检查有效期（设备时间错误可能误报）。
- `attest_verify.c` 判定函数在 `.ncx`（无 VMP）；`attest_entry.c` 的 `nc_attest_run_once`
  有 `+vm_virtualize` 注解（是否被 Amice VMP 生效需看构建日志）。
- 审查遗留（未修）：
  - `aidl_gen/include/android/*` 覆盖 NDK sysroot binder 头，NDK 升级需复核；
  - 生成文件注释残留本地 Termux SDK 绝对路径；
  - `third_party/mbedtls` 4.7 MB/188 文件，每构建 `cp -r`；可裁剪头/改预编译静态库；
  - 缺第三方 NOTICE（mbedTLS 3.6.8 Apache-2.0、AOSP AIDL/binder 头 Apache-2.0）；
  - `test-so-lock.sh` T9 未覆盖新 C++/AIDL/mbedtls 符号；现有 `sig_guard2.c` 自身仍有
    `_exit/raise` 未定义符号（旧问题，非本模块引入）；
  - 宿主测试未接 CI，仅测 `attest_verify.c`，未覆盖 keystore2/entry/构建。
- 现有回归：`test-attest-verify.sh` 全绿；`test-stage-functions.sh` 29 通过/1 失败
  （T6b 为既有 `pipefail` + `readelf | grep -q` SIGPIPE 问题，与 attest 无关）。
