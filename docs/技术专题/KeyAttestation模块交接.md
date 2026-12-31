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

## 运行时代码审查结果（2026-12-31，待修）

> 只读审查 `7a89b06`；宿主测试通过；AIDL/shim 符号覆盖通过。以下为未修问题，按优先级：

### P0（可能绕过/设备兼容问题）
1. **几乎全部运行时错误都 fail-open 成 NA**：`dlopen/dlsym/checkService/getSecurityLevel/generateKey/getKeyEntry/getrandom/cmdline` 任一失败都 `NA` 不杀；攻击者可 hook `dlsym/dlopen/getuid/open(cmdline)` 或让一次 binder 调用失败跳过校验。需区分“真正平台不支持（无 keystore2）”与“有服务但失败（fail-closed）”；`getuid`/cmdline 读也应改 raw syscall；`NC_ATTEST_ERR` 未处理。
2. **Google Root 不完整/PQC 链策略错误**：只内嵌 RSA+ECDSA 根，Android 17 PQC ML-DSA 根不支持；ML-DSA 证书 parse 失败返回 ERR→不杀（绕过）；未知根返回 TAMPER→误杀合法设备。需补全 Google 当前 roots，支持/显式识别 ML-DSA，并把“未知根/不支持算法”与字段篡改分开（未知/不支持降级 NA，不杀）。
3. **包名取自 `/proc/self/cmdline` 首段会误杀**：`android:process="com.example.remote"`、长进程名截断、shared-uid 等与 manifest 包名不同 → appId 包名不匹配 → TAMPER 误杀。应从 `/data/app/.../<pkg>-.../base.apk` 或 `dladdr(libnc.so)` 推导包名（同 `sig_check.c`）。
4. **constructor 同步阻塞主线程做 binder IPC + TEE keygen（无超时）**：~100ms+，keystore2 忙/挂时可能启动挂起/ANR；每个进程都跑。应后台线程/超时/延迟；超时策略明确（NA）。
5. **ARMv7 内联 svc 参数未固定 r0-r5**：`attest_entry.c` 与 `attest_cxx_stubs.c` 的 `__arm__` 分支用普通 `"+r"` 局部变量，asm 未引用 `%0..%5`，编译器可分配到任意寄存器 → armeabi-v7a getrandom/tgkill/exit_group 参数错误。应 `register long r0 asm("r0") ... r5` + r7 push/pop（参考 env_check.c）。
6. **短 challenge 越界读**：`attest_keystore2.cpp` 只拒绝 0/>128，但 alias 格式化无条件读 `challenge[0..5]`，1–5 字节调用会越界。要求 `>=6` 或按实际长度取字节。

### P1
7. `nc_attest_kill` 在 `.text` 明文、未标 `noreturn/noinline`，`for(;;){}` 可能被优化掉；应放 `.ncx` + noreturn + volatile/asm 死循环。
8. `make-sig-hash.sh` 取第一个 SHA-256 digest，v3 轮换/多签名者可能选错证书 → appId 不匹配误杀；需显式取当前 signer/接受 lineage 中匹配。
9. 无功能开关：所有 `--sigcheck` 构建强制启用 attestation，体积 +236KB arm64、启动 TEE 开销/误杀风险；应加 opt-in 配置开关（并 gate staging/constructor）。
10. `attest_verify.c` fail-open/closed 不对称：空链/根 parse/证书 parse 返回 ERR（不杀），链签名失败返回 TAMPER（杀）；需统一策略（有 keystore2 时 malformed/不支持应 fail-closed 或明确 NA 并说明）。
11. SecurityLevel 校验过松：只判 `>=1`，未校验 len==1、值 ∈ {1,2}；未校验 KeyDescription 字段类型/字段数/尾随字节。
12. “离根最近”按数组倒序假设 leaf→root；若 OEM 返回 root-first/重复证书会选错；应沿 mbedTLS verified chain 从 trust anchor 下走。
13. `fromBinder` 忽略 `AIBinder_associateClass` 返回值；`_g_clazz` 惰性初始化非线程安全（once_flag/atomic）。
14. `NC_ATTEST_DEBUG` 当前默认关闭；确保任何 release 路径不定义；启用时硬编码 com.nc.probe 路径/日志会泄露且构造函数做 FUSE I/O。

### P2
15. `attest_cxx_stubs.c` 变参 `syscall` 总是读 6 个参数（UB，armv7 尤甚）；abort 退出码 131 vs 134。
16. 删除 `attest_expected.h` 占位后，任何独立/严格编译 `attest_entry.c` 都会缺头；需测试专用生成头或明确占位。
17. 临时 alias 只有 6 字节随机（48-bit）；deleteKey 失败忽略，异常退出可能累积占 TEE key 槽。
18. 通过项：binder 符号覆盖完整；`AServiceManager_checkService` 非阻塞；fromBinder class 关联必要且已补；host verify 测试通过；shim hidden。
