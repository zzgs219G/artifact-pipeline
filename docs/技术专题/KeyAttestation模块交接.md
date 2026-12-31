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
- 判定/入口函数在 `.ncx`；`nc_attest_run_once` 带 `+vm_virtualize` 注解；
  `nc_attest_kill` 也在 `.ncx` 且 `noreturn/noinline`。
- 2026-12-31 第二轮修复（最终形态，真机验证 `verify vr=0`、无白屏/ANR）：
  ARMv7 内联 svc 物理寄存器绑定、kill 进 `.ncx`+`noreturn`、`gr<0` fail-closed 杀、
  challenge>=6、未知根/不支持算法/时间错误归 ERR 不杀、SecurityLevel 严格校验
  （len==1 且∈{1,2}、KeyDescription 恰好 8 字段无尾随）、v3 多签名摘要集合、
  fromBinder 检查 associateClass 返回值 + pthread_once、binder shim 不缓存失败 +
  原子化句柄/函数指针（std::atomic）、`AServiceManager_checkService` 非阻塞探测、
  staging 缺 aidl/mbedtls fail-fast、`--no-attest` 开关、宿主测试 4 例。
- **启动路径（最终）**：`constructor` 只 `pthread_create` + `detach` 立即返回，
  主线程不被 `System.load` 阻塞；完整 attestation 在后台线程执行，TAMPER 由线程
  `tgkill` 杀进程。**已删除 fix3 的「主线程 nanosleep 等 8s 超时」写法**——真机
  实测该写法把主线程堵在 `nativeLoad` 里 → `APP_SCOUT_HANG`/ANR/白屏（Step 6 复现）。
  线程创建失败（OOM）退回同步，不静默跳过。
- 兼容性：`APP_PLATFORM=android-21`、无 `DT_NEEDED libbinder_ndk.so`（`dlopen` 运行时
  解析）；Android<10 无 libbinder_ndk → NA；Android<12 无 keystore2 → `checkService`
  返回 null → NA（不阻塞、不误杀）；arm64-v8a + armeabi-v7a 双编；PQC/未知根 →
  ERR 不杀（不误杀合法新设备）。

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
> **2026-12-31 第二轮已修 14 条 + 新增项，详见本节末尾“修复状态”。**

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

### 第二轮修复状态（2026-12-31，工作区改动，待网关构建+真机复测）

| # | 状态 | 改法 |
|---|---|---|
| 1 fail-open NA | ✅ | `gr>0`（无 libbinder_ndk/无 keystore2）→ NA；`gr<0`（有服务但 fromBinder/getSecurityLevel/generateKey/getKeyEntry/解析失败/超时）→ 立即 kill；getuid/cmdline 改 raw svc；getrandom/包名读取失败也 kill；shim 不缓存 dlopen/dlsym 失败 |
| 2 roots/PQC | ✅ 兼容性 | 链验失败区分：NOT_TRUSTED/BAD_KEY/BAD_PK/BAD_MD/EXPIRED/FUTURE → ERR（不杀）；其余 → TAMPER；PQC 根仍不支持，PQC-only 链降级 ERR（暂不提供认证保护） |
| 3 cmdline 包名 | ✅ | 优先 so 路径反推（dladdr + `/lib/` 前 `pkg-`），cmdline 作第二候选，verify 逐个匹配 |
| 4 constructor 阻塞 | ✅ | keystore2 生成移入后台线程（私有缓冲，超时 detach），主线程最多等 8s；平台探测（checkService）仍同步但非阻塞 |
| 5 ARMv7 svc | ✅ | r0-r5 用 `register asm` 固定物理寄存器，r7 push/pop；objdump 实测 getrandom/tgkill 参数正确 |
| 6 短 challenge | ✅ | 要求 `challenge_len >= 6` |
| 7 kill 明文 | ✅ | `nc_attest_kill` 进 `NC_SEC_CODE`（.ncx）+ `noreturn/noinline` + `__builtin_trap()` |
| 8 v3 轮换摘要 | ✅ | `attest_expected.h` 改为 `ATTEST_EXPECTED_CERT_SHA256[][32]` + COUNT；make-sig-hash 收集全部 signer SHA-256（apksigner 全部行 / python 全部 v2/v3 signer）；verify 逐个试 |
| 9 功能开关 | ✅ | `protect.sh --no-attest/--without-attest`（默认启用）；关闭时跳过 attest_expected 生成与 staging |
| 10 fail-open/closed | ✅ | verify ERR 不再混淆：空链/根解析失败 → TAMPER（内嵌根损坏 fail-closed）；证书 DER parse 失败 → ERR；链验按 flags 分流（见 #2） |
| 11 SecurityLevel 校验 | ✅ | KeyDescription 必须恰好 8 字段无尾随；0/2 必须 INTEGER、5 必须 OCTET STRING；ENUMERATED len==1 且值 ∈{1,2} |
| 12 链顺序 | 不成立 | 实测 mbedTLS 不依赖数组顺序（root-first/重复都验链通过）；保持原选择顺序（离根最近带扩展证书） |
| 13 fromBinder | ✅ | `pthread_once` 惰性 defineClass；`AIBinder_associateClass` 返回 false → 返回 nullptr（上层按失败处理）；shim 用 pthread_mutex 不缓存失败 |
| 14 DEBUG | ✅ 已默认关闭 | release 产物 strings 无 NCATTEST（未加构建期断言） |
| 15 syscall stub | ✅ 部分 | abort exit_group 131→134 + `__builtin_trap`；armv7 寄存器同 #5；`syscall()` 变参仍读 6 个（保留，当前调用方参数为常量折叠） |
| 16 expected.h 占位 | 保持 fail-fast | 独立编译需自备头；protect 构建路径已 fail-fast |
| 17 alias/deleteKey | 未改 | 48-bit alias 可忽略；deleteKey 失败仍忽略 |
| 18 通过项 | 保持 | 符号覆盖/checkService 非阻塞/fromBinder 关联/host test/shim hidden |
| 漏报 L2/L3 | ✅ | chain 解析失败 → gr<0 → kill；时间错误 flags → ERR 不杀 |
| 漏报 L4 | ✅ | 尾随字节/字段数严格校验 |
| 漏报 L5 | 不成立 | release 下 `nc_dbg(...)` 空宏不吞参数（无副作用） |
| 构建 staging | ✅ | aidl_gen/mbedtls 缺失 fail-fast；`--no-attest` 可跳过 |
| 兼容性复查 | ✅ | aidl_gen 17 头必须保留（12 个 sysroot 无 + 5 个去 `__INTRODUCED_IN`）；README 计数更正；T6b 根因改文档（Termux shebang，非 SIGPIPE） |

**本地验证（第二轮）**：
- `bash scripts/guard/attest/tests/test-attest-verify.sh` → 4 例通过（mode3 链篡改 → ERR，非 OK/NA）。
- 独立 ndk-build（NDK r29，arm64-v8a + armeabi-v7a，`APP_PLATFORM=android-21`，`-fno-exceptions -fno-rtti`）编译通过；`nm -D -u` 无 `abort/_exit/raise/syscall`；`NEEDED` 仅 liblog/libdl/libc/libm；`.ncx` 段存在。
- ARMv7 objdump 实测：getrandom 序列 r0=buf, r1=len, r2=0, r6=0x180→r7；abort 的 tgkill r0=pid r1=tid r2=6；`nc_attest_kill` 位于 `.ncx`。
- `test-stage-functions.sh`：Termux 下 29/30 是假 readelf shebang 问题，修 shebang 后 30/30（文档已更正）。

**仍未做/未验证**：
- 网关构建 + 真机复测（原签名 `verify vr=0` 不杀；SRPatch 强度 4 `signature digest mismatch` → kill；主线程 8s 超时后 `gr=-2` → kill 的行为未真机验证）。
- **安全/验证注意**：`attest_expected.h` 的证书 SHA-256 是明文常量（不在 `.ncxr`
  加密段）；构建期未加 `NC_ATTEST_DEBUG` 产物断言（靠默认不传宏）。
- 第二轮改动未提交/未推送；`attest_expected.h` 的 32 字节摘要仍是明文常量（不在加密段）。
- PQC ML-DSA 链、未知根、设备时间错误目前降级 ERR（不杀）——即暂时不提供认证保护。
- 宿主测试只覆盖 `attest_verify.c`；未加 `attest_entry`/`attest_keystore2` 宿主测试，未接 CI。
- 第三方 NOTICE、mbedTLS 体积裁剪、`syscall()` 变参 stub 未处理。
