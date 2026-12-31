# Key Attestation（C++ 直连 keystore2）模块交接（2026-12-31）

> 上下文压缩后的入口文档。模块源码：`scripts/guard/attest/`（详细 README 在模块内）。
> 关联文档：`docs/技术专题/23项探针工作交接快照.md`、`docs/技术专题/23项探针与去签名校验对照.md`。

## 目标与结果

- 给加固 `libnc.so` 增加硬件级 Key Attestation（`--sigcheck` 自动生效），抵抗
  libc hook / SRPatch 强度 4 seccomp 路径重定向。
- **已完成真机验证**（2026-12-31，Android 17 / StrongBox 4 级链）：
  - 原签名探针包 `probe-harness_sigcheck-attest-fix2.apk`（299,688 B）：
    `keystore2 ok: certs=4` → `verify vr=0` → 正常进 UI；
  - SRPatch 强度 4 去签包 `probe-harness_sigcheck-attest-fix2_kill_SRPatch.apk`（2,311,107 B）：
    `verify vr=-1 reason=attestation signature digest mismatch` → `TAMPER -> kill` → 启动闪退。
  - 原因：SRPatch 重签证书 `4926…` 被 TEE 写进 `attestationApplicationId`，
    与内嵌原证书 SHA-256 `839875…` 不一致。

## 架构（无 Java 层/JNI 桥）

```
libnc.so constructor
  → attest_keystore2.cpp：dlopen libbinder_ndk.so + dlsym 39 个 C API
     → AServiceManager_checkService("android.system.keystore2.IKeystoreService/default")
     → getSecurityLevel(TEE) → generateKey(EC P-256 + ATTESTATION_CHALLENGE)
     → KeyMetadata.certificate + certificateChain → deleteKey
  → attest_verify.c：mbedTLS 验链到内嵌 Google Root + 解析
     OID 1.3.6.1.4.1.11129.2.1.17 → challenge / securityLevel>=TEE /
     attestationApplicationId(包名 + 证书 SHA-256)
  → TAMPER：内联 svc tgkill(SIGABRT)/exit_group；NA：跳过降级
```

- 不新增 Java 类、不注册 JNI 方法、无 `DT_NEEDED libbinder_ndk.so`（兼容 Android<10）。
- `APP_PLATFORM=android-21`；AIDL NDK 生成头去掉 `__INTRODUCED_IN`；
  `fromBinder` 手工补丁：惰性 `defineClass` + `associateClass` + 直接构造 Bp
  （否则 `prepareTransaction` 报 `binder error -129`）。
- 判定/入口函数在 `.ncx`；`nc_attest_run_once` 带 `+vm_virtualize` 注解。

## 关键文件

- 模块：`scripts/guard/attest/`
  - `src/attest_entry.c/.h`、`src/attest_keystore2.cpp/.h`、`src/attest_verify.c/.h`
  - `src/attest_binder_shim.cpp`、`src/ndk_shims.cpp`、`src/attest_cxx_stubs.c`
  - `src/attest_roots.h` + `roots/google_attestation_roots.pem`（RSA+ECDSA；PQC ML-DSA root 未支持）
  - `aidl/`（27 AIDL）、`aidl_gen/`（生成头/cpp）、`third_party/mbedtls/`（3.6.8 裁剪）
  - `tests/test-attest-verify.sh` + `tests/fixtures/`
- 接线：
  - `scripts/pipelines/protect.sh`：make-sig-hash 第4参数；attest 源/头/expected/AIDL/mbedtls staging；expected 缺失 fail-fast
  - `scripts/lib/lib-ndk.sh`：`MBEDTLS_CONFIG_FILE`、`-ldl`、mbedtls/AIDL wildcard+include
  - `scripts/guard/hash/make-sig-hash.sh`：可选第4输出 `attest_expected.h`（证书 DER SHA-256）

## 提交历史

- `580fad7` feat：新增模块（C++ keystore2 + mbedTLS + AIDL + shim）
- `a1dc1ed` debug：NCATTEST logcat
- `1d11b4e` debug：同时写 Android/media/com.nc.probe/ncattest.log
- `f809baf` fix：fromBinder 直接构造 Bp（API21 编掉 API31 回退）
- `c874f48` fix：延迟 defineClass + associateClass + dlopen 重试（修 `binder error -129`）
- 工作区收尾（本次提交）：调试日志改 `NC_ATTEST_DEBUG` 默认关闭；`waitForService`→非阻塞
  `checkService`；删除占位 `attest_expected.h` 并 fail-fast；文档更新

## 真机调试方法

- 需要日志时在编译参数加 `-DNC_ATTEST_DEBUG`（当前 protect 未自动传，可临时加），会输出：
  - logcat tag `NCATTEST`
  - 文件 `/storage/emulated/0/Android/media/com.nc.probe/ncattest.log`（Termux 可直接读）
- 当前默认构建**不含**调试日志。
- 构建入口：`python3 scripts/trigger_build.py '/storage/emulated/0/常用/工作台😡/probe-harness.apk' --sigcheck --no-nox --token zzgs219`
- 产物签名用 `scripts/guard/probe/out/probe-harness.keystore`（alias probe / pass android）。

## 已知遗留/待审查（用户后续会让检查代码/兼容性/其他 bug）

1. 最新收尾改动（checkService/调试关闭/fail-fast）**尚未重新过网关构建+真机复测**；
2. `attest_keystore2.cpp`：`generateKey` 同步调用阻塞启动 ~100ms；未做超时/后台线程；
3. 未检查证书吊销列表；`mbedtls` 有效期检查依赖设备时间；
4. PQC ML-DSA root 未支持（当前只 RSA+ECDSA root）；
5. `aidl_gen/include/android/*` 覆盖 NDK sysroot binder 头，NDK 升级需复核；
   生成文件注释含 Termux 绝对路径；AIDL 重新生成会覆盖 `fromBinder` 手工补丁（见 README）；
6. `third_party/mbedtls` 4.7MB/188 文件每次构建复制，可裁剪；缺第三方 NOTICE；
7. `attest_cxx_stubs.c` 只隐藏 abort/syscall，不隐藏 _exit/raise（既有 sig_guard2 仍有）；
   `syscall` 变参总是读 6 个参数（技术上 UB）；
8. 测试未接 CI，仅覆盖 `attest_verify.c`；`test-stage-functions.sh` T6b 为既有失败
   （`protect.sh` `readelf | grep -q` 在 pipefail 下 SIGPIPE，非本模块）；
9. 生产 APK 体积增量：libnc arm64 75,408→311,304 B，v7a 50,676→185,072 B；
10. 若要进一步降低 JNI/Java 暴露：当前已是纯 C++ 直连 keystore2，无 Java 桥。
