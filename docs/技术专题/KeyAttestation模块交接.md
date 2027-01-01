# Key Attestation（C++ 直连 keystore2）模块交接（2026-12-31）

> **⚠️ 2027-01-01 状态更新（阅读本文前先读这段）**：
> 本文下半部（含第二轮表与审查记录）保留了各历史阶段的表述，部分已过时/互相矛盾
> （如「`gr<0` fail-closed 杀」「主线程 8s 超时」「已改 dladdr」「fail-closed」等）。
> **当前代码真相与最新修复（`51f0594`/`a4666bd`/`3ae0212`）以
> `docs/技术专题/AI接手文档-2027-01-01.md` 为准**，审查总证据见 `docs/AI审核/00-总汇总与主代理交叉验证.md`。
> 关键现行口径：**只有 verify 判 TAMPER（签名摘要不含原证书等值不符）才 kill；`gr<0`、链 NOT_TRUSTED/签名坏、Software 安全级、KeyDescription 结构/类型解析错均返回 NA/ERR 不杀**；
> P0-1（`[内嵌根 R, 自签伪造 F]` 返回 OK）与包名误杀已修；「已拦 SRPatch 强度4」仅属旧 `fix6` 包历史记录，`73e10ae` 后未做 attest 归因复测。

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
- 产物签名：`build-probe-apk.sh` 现默认用 jian_box 的 `~/克隆仓库x/jian_box/熠小夕.keystore`（alias `熠小夕`，密码见 `jian_box/release.properties`；cert `D82E48DA…`）；旧 `probe-harness.keystore`（alias probe / pass android）为历史基线。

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

## C++ 稳定性审查记录（2026-12-31，只读子代理审查）

> 审查对象：`scripts/guard/attest/src/*.c|*.cpp|*.h` + `aidl_gen/src/IKeystore*.cpp` 的
> fromBinder 补丁（当前 HEAD：`01b7cbe`）。只读审查，未改代码。以下为原样记录。

### 结论（最严重 5 条）

1. **P0｜`attest_entry.c:138-153, 183-187, 218-219`** — 包名只从 `/proc/self/cmdline`
   首段截取，遇到非 `:` 的自定义进程名（如 `android:process="com.foo.remote"`、
   instrumentation、共享 uid 场景）会与 attestationApplicationId 中的 manifest 包名不一致，
   `check_app_id` 返回 `TAMPER`，`nc_attest_run_once` 直接 kill 进程。
   **合法 App 在 Android 12+ 启动即闪退（误杀）。**
2. **P0｜`attest_keystore2.cpp:201-207, 240-247, 252-259` + `attest_entry.c:200-207`** —
   `getSecurityLevel` / `generateKey` / `getKeyEntry` 任一失败都返回 `kServiceFailed(-2)`
   或 `kInternalError(-1)`，调用方一律 kill。keystore2/TEE 忙、超时、服务重启、
   `OUT_OF_KEYS`、无 TEE 设备等瞬态/环境问题都会杀掉正常 App（误杀/启动崩溃）。
3. **P1｜`attest_entry.c:252-261` + `aidl_gen/src/IKeystoreService.cpp:238`（及
   `IKeystoreSecurityLevel.cpp:189`、`IKeystoreOperation.cpp:90`）** — constructor 立即
   `pthread_create` 启动异步线程，但 AIDL 的 `_g_clazz` 仍是文件级静态初始化，在
   `.init_array` 中按链接顺序晚于 `attest_entry.o`；后台线程可能先跑 `fromBinder`
   并与主线程的静态初始化并发写 `_g_clazz`，造成数据竞争/重复 `defineClass` 泄漏；
   同时加载期就在主线程 `dlopen("libbinder_ndk.so")`。
4. **P1｜`attest_entry.c:176, 139-143, 82-90, 183-193`** — `getuid()`、
   `open/read("/proc/self/cmdline")` 走 libc PLT，且失败统一返回 `NC_ATTEST_NA` 降级；
   hook `getuid` 返回 99000+ 或让 `/proc/self/cmdline` 读失败即可跳过校验；
   `getrandom` 的 `-EINTR`/失败也降级 NA。**fail-open 绕过。**
5. **P1｜`attest_verify.c:288-303`** — `attestationSecurityLevel`/`keymasterSecurityLevel`
   只接受 1/2，遇到 Software=0（无 TEE 设备、模拟器、部分 OEM 软件 KeyMint）返回
   `TAMPER` 并 kill，属于**兼容性误杀**；应作为平台不支持降级 `NA` 或明确策略。

### 完整清单

#### P0

- **P0-1 `attest_entry.c:138-153, 183-187, 218-219`**：包名只取 `/proc/self/cmdline`
  第一个 `:` 之前的部分，未从 APK 路径/`dladdr` 反推，也未把 cmdline 作为候选之一。
  触发：自定义进程名（`android:process="com.example.remote"`）、instrumentation、
  测试进程等；后果：`TAMPER` → `tgkill(SIGABRT)`，合法 App 启动闪退。修复：优先用
  `dladdr` 从 `libnc.so`/APK 路径反推包名，或收集 `[so路径推导包名, cmdline首段]`
  多候选逐个匹配，不要只信 cmdline。
- **P0-2 `attest_keystore2.cpp:201-207, 240-247, 252-259` + `attest_entry.c:200-207`**：
  有 keystore2 服务时任何 `getSecurityLevel`/`generateKey`/`getKeyEntry`/证书解析错误
  都按 fail-closed 直接 kill，未区分瞬态服务错误与篡改证据。触发：TEE/keystore2 忙、
  超时、`BACKEND_BUSY`、`OUT_OF_KEYS`、服务重启、无 TEE/仅软件实现、OOM。后果：正常
  设备偶发或特定机型启动即崩溃。修复：对 `KEYSTORE_BUSY`/`BACKEND_BUSY`/`TIMEOUT`/
  服务不可用等做有限重试或降级 `NA`；只有明确的证书/扩展字段不一致才 kill，对
  `HARDWARE_TYPE_UNAVAILABLE`/Software 安全级降级处理。

#### P1

- **P1-1 `attest_entry.c:252-261` + `aidl_gen/...`（`IKeystoreService.cpp:238,678-699`、
  `IKeystoreSecurityLevel.cpp:189,495-516`、`IKeystoreOperation.cpp:90,269-290`）**：
  AIDL 文件级 `static AIBinder_Class* ... = defineClass(...)` 仍在，`fromBinder` 里的
  `pthread_once` 惰性初始化没有真正延迟 `defineClass`；静态初始化在加载期执行，且与
  constructor 启动的异步线程存在初始化顺序竞争。修复：把三个文件级 `_g_clazz` 改为
  `= nullptr` 零初始化，只在 `pthread_once`/互斥保护下 `defineClass`；失败时不要用
  一次性 `pthread_once` 永久缓存 null，改用可重试的 atomic+mutex 状态。
- **P1-2 `attest_entry.c:176, 139-143, 82-90, 183-193`**：`getuid()`、
  `open/read("/proc/self/cmdline")` 走 libc PLT，失败统一返回 `NC_ATTEST_NA`；
  `getrandom` 把 `-EINTR` 或任何 `r<=0` 当致命并降级 NA。修复：uid/cmdline 改内联 raw
  syscall（或 `__NR_openat/read`），失败不降级为 NA 而按有服务 fail-closed 处理；
  `getrandom` 对 `-EINTR` 重试，仅明确 `ENOSYS` 才考虑兼容降级。
- **P1-3 `attest_verify.c:288-303`**：SecurityLevel 严格只接受 1/2，Software=0 归为
  `TAMPER`。触发：无硬件 TEE 的设备/模拟器/仅软件 KeyMint。后果：合法设备启动崩溃。
  修复：Software 安全级返回 `NC_ATTEST_NA` 而不是 `TAMPER`；仅 TEE/StrongBox 算通过。
- **P1-4 `attest_verify.c:380-401`**：`compat_bits` 包含 `MBEDTLS_X509_BADCERT_NOT_TRUSTED`，
  而 mbedTLS 链验中签名错误/未知根都置该位；当前链验失败标志几乎全部落入 `compat_bits`
  → 返回 `NC_ATTEST_ERR` 不杀，`else ret = NC_ATTEST_TAMPER` 对链验基本不可达。触发：
  替换为自签/伪造根链，或篡改链上签名。后果：链签名篡改/伪造根不触发 kill（fail-open
  漏判）。修复：用 verify callback 或显式信任锚匹配区分「未知根/不支持算法」与「已找到
  父证书但签名验证失败」，后者应归 `TAMPER`；时间错误单独归 `ERR/NA`。
- **P1-5 `attest_verify.c:355-360`**：`mbedtls_x509_crt_parse` 对多张 PEM 根，若有部分
  失败会返回正数 `total_failed`；代码用 `!= 0` 当作全部失败，返回 `TAMPER`。触发：往
  `ATTEST_ROOTS_PEM` 追加 mbedTLS 3.6.8 无法解析的根（如 ML-DSA/PQC 根）或某张根格式
  异常。后果：`TAMPER` → 所有设备启动即被杀（全量误杀）。修复：仅当没有任何根解析成功
  （返回负值或 roots 链为空）才失败；正数 `total_failed` 应记录/忽略坏根。
- **P1-6 `attest_verify.c:261-284`（KeyDescription 严格解析）**：要求恰好 8 个字段、
  无尾随字节，并对类型/长度严格校验。触发：未来/OEM 在 KeyDescription 增加字段或使用
  等价但不同编码的扩展结构。后果：解析失败返回 `TAMPER` → kill 合法设备。修复：对
  「字段数多于 8/尾随字节」按 `ERR` 或 `NA` 处理而不是 `TAMPER`，仅对关键字段值
  （challenge/securityLevel/appId）不符才 `TAMPER`。
- **P1-7 `attest_verify.c:342-348, 234-239` + `attest_keystore2.cpp:58-68, 175-180`**：
  `snprintf(reason, reason_len, ...)` 未判断 `reason == NULL`（仅入口判断
  `if (reason && reason_len)`），`nc_attest_check_cert` 未判断
  `cert_der == NULL && cert_len > 0`；`nc_attest_keystore2_generate` 对非空 `out` 直接
  `memset`。触发：公共 API 以 `reason=NULL, reason_len>0`、空证书指针或已有 chain 的
  `out` 调用。后果：空指针解引用崩溃；已有 `out` 证书指针泄漏。修复：统一用
  `if (reason && reason_len)` 包裹所有 `snprintf`，入口校验指针/长度，`memset(out)` 前
  先确保 `out` 为空或先释放。

#### P2

- **P2-1 `attest_entry.c:17-37`**：`nc_dbg` 没有 `NC_ATTEST_DEBUG` 编译期开关，release 也
  始终写 logcat（tag `NCATTEST`）并尝试写
  `/storage/emulated/0/Android/media/com.nc.probe/ncattest.log`；Android 11+ 跨包路径
  必然 EACCES。后果：release 泄露模块/日志字符串，后台线程做无用 FUSE I/O；文档声称
  “默认关闭”与代码不符。修复：用编译期宏整体包住日志实现和调用，release 完全移除文件
  日志与固定包名路径。
- **P2-2 `attest_entry.c:246-261`**：异步线程 `pthread_detach` 后不等待；
  `pthread_create` 失败时回退为 constructor 内同步 `nc_attest_run_once()`。触发：短命
  进程/子进程在后台线程完成前退出、fork 场景；或线程创建失败（OOM）。后果：短命进程
  可能未完成校验即退出（漏判）；fork 时继承线程持有的锁；回退同步路径会阻塞主线程。
  修复：明确启动/退出同步策略（至少用 atomic 完成标志并避免 constructor 主线程同步
  跑 binder）；对 fork/短命进程场景评估 `pthread_atfork` 或同步兜底策略。
- **P2-3 `attest_entry.c:169`**：`nc_attest_run_once` 无 `pthread_once`/atomic 重入保护
  （当前唯一调用点是 constructor 的线程或同步二选一，未发现 double-run，但函数非
  static）。触发：后续任何 JNI/其他模块直接调用，或构造路径被重复触发。后果：重复生成
  临时 key、重复校验、重复 kill/资源泄漏。修复：加 atomic 状态或 `pthread_once` 保证
  单次执行，并把入口符号限制为内部可见。
- **P2-4 `attest_entry.c:82-90`**：`nc_fill_random` 只调用一次 `getrandom` 序列，
  `r <= 0` 直接返回 -1（`-EINTR` 未重试）；flags=0 可能阻塞。触发：信号中断、早期启动
  熵未就绪、seccomp/内核兼容问题。后果：校验降级 NA（漏判），或后台线程长时间阻塞。
  修复：对 `-EINTR` 重试，必要时 `GRND_NONBLOCK` + `/dev/urandom` 兜底并记录原因。
- **P2-5 `attest_cxx_stubs.c:57-69`**：`syscall(long, ...)` 无条件 `va_arg` 读 6 个
  `long`，调用方实际传参不足时是 UB（armv7 越界读调用方栈参数区）；且不模拟 libc 的
  `-1 + errno` 语义。修复：按实际调用点提供固定参数个数的内联/包装函数，或至少补齐
  `errno`/`-1` 语义。
- **P2-6 `attest_cxx_stubs.c:11-45` / `attest_entry.c:43-80`（armv7 内联 svc）**：
  armv7 分支用 `register long nr asm("r6")` 存 syscall 号，r7 显式 push/pop，但 r6 是
  callee-saved 且未显式保存/恢复，依赖编译器为局部 register 变量生成保存代码；同时
  `push {r7}` 期间 SP 为 4 字节对齐。触发：编译器优化/版本变化未保存 r6；或 svc 期间
  收到信号/异常。后果：可能破坏调用方 r6（ABI 违规）；信号栈对齐边界风险。修复：asm 中
  同时 `push {r6, r7}`/`pop {r6, r7}`，保持 SP 8 字节对齐。
- **P2-7 `ndk_shims.cpp:8-16`**：`AParcel_markSensitive` 静态 lambda 初始化本身 C++11
  线程安全，但 ① 失败（dlopen/dlsym 返回 null）永久缓存且不重试，dlopen 句柄未
  `dlclose`；② 转发时未判 `parcel == NULL`，生成的 AIDL 代码在 `AIBinder_prepareTransaction`
  失败后仍会先调用 `AParcel_markSensitive(_aidl_in.get())`。后果：空指针解引用 SIGSEGV；
  后续调用永久 no-op。修复：入口加 `if (!parcel) return;`；失败不缓存或可重试，并保存/
  释放 dlopen 句柄。
- **P2-8 `attest_keystore2.cpp:140-160`**：`get_wait_for_service` 中 `dlopen` 成功但
  `dlsym("AServiceManager_checkService")` 失败时局部 `lib` 句柄未保存也未 `dlclose`；
  每次调用重复 `dlopen` 泄漏引用。触发：Android 10/11（有 libbinder_ndk 但无
  `AServiceManager_checkService`）或符号缺失。修复：`dlsym` 失败时 `dlclose(lib)`；
  成功时按句柄缓存或明确保持进程级单例。
- **P2-9 `attest_keystore2.cpp:277-278`**：`ks->deleteKey(key)` 返回值完全忽略。触发：
  deleteKey 失败。后果：临时 alias 残留，反复启动/异常退出累积占用 TEE key 槽，最终
  `OUT_OF_KEYS` → `kServiceFailed` → kill（与 P0-2 联动）。修复：检查 deleteKey 状态
  并记录；失败时在下次启动尝试清理旧 alias，或生成前检测/覆盖旧 alias。
- **P2-10 `attest_keystore2.cpp:249-259`**：只有 `leaf` 为空时才调用 `getKeyEntry` 取
  metadata；若 `md.certificate` 有值但 `md.certificateChain` 为空/缺失，不会回退
  `getKeyEntry`。后果：链验 `NOT_TRUSTED` → `ERR` 不杀，但 attestation 实际被静默跳过。
  修复：`leaf` 或 `rest` 任一缺失时都调用 `getKeyEntry` 补全证书链。
- **P2-11 `aidl_gen/src/IKeystoreService.cpp:704-710`（及 `IKeystoreSecurityLevel.cpp:521-527`、
  `IKeystoreOperation.cpp:295-301`）**：`readFromParcel` 在 `fromBinder` 返回 `nullptr`
  时仍返回 `STATUS_OK`，`*instance` 为 null。后果：嵌套 parcelable 或未来调用方可能
  拿到“status OK + null 对象”后解引用崩溃。修复：`readFromParcel` 中
  `if (!*instance) return STATUS_UNEXPECTED_NULL;`（或返回明确 binder 错误）。
- **P2-12 `attest_verify.c:31-66` / `130-155`（DER 解析器边界）**：`der_read` 高标签号
  5 字节左移可能溢出 `uint32_t d.tag`；`find_ext_in_extensions`/`find_cert_attestation_ext`
  对非法内部结构直接返回 -1 → 上层归 `TAMPER`。后果：潜在解析歧义/误判 TAMPER。修复：
  高标签号累加前检查 `d.tag > (UINT32_MAX >> 7)` 溢出；对「证书结构非法」和
  「attestation 字段篡改」区分错误码。
- **P2-13 `attest_keystore2.cpp:88-115`（`append_cert` 复核）**：当前实现先
  `realloc(certs)` 再 `realloc(cert_lens)`，第二个失败时 `cert_count` 未增、`certs` 指针
  已更新但旧条目仍有效，未发现 UAF/泄漏；仅 `n * sizeof(...)` 无溢出保护（当前
  `cert_count` 来自 keystore2 响应，实际不可达），低优先级加固。
- **P2-14 `attest_keystore2.cpp:162-181`（`out` 预存内容）**：函数入口直接
  `memset(out, 0, sizeof(*out))`，若调用方传入已有证书链的 `out`，原指针被清零泄漏。
  触发：公共 API 被复用 `out` 调用。修复：入口要求 `out` 为空或先调用
  `nc_attest_chain_free(out)` 再清零。

### 已检查未发现问题的项

- `attest_binder_shim.cpp:20-65`：`nc_binder_lock` → `nc_lib_lock` 锁序无反向路径，未
  发现死锁；`nc_binder_lib_handle`/`NC_WRAP` 的 acquire/release 原子发布正确，`dlopen`
  失败不缓存、成功缓存符合注释。
- `attest_keystore2.cpp:88-136`：`append_cert`/`append_cert_concat`/`nc_attest_chain_free`
  的失败清理路径在 `nc_attest_keystore2_generate` 的 `rc != 0` 分支下完整，未发现越界
  或重复释放。
- `attest_verify.c:361-424`：mbedTLS `crt_parse_der`/`crt_verify`/`crt_free` 的
  `goto out` 释放完整，无泄漏；`cert_count` 倒序遍历边界正确。
- `attest_entry.c:169-239`：当前未发现 double-run（constructor 成功线程/失败同步二选一）；
  `nc_attest_kill` 的 raw syscall + `__builtin_trap` 兜底路径完整（除 P1-2/P2-6 的
  入口与汇编健壮性问题）。
