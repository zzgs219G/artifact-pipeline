# AGENTS.md — 本仓库的 AI 协作契约

> 给要改这个仓库的 AI（以及人类）。**动手前先读完这一节（不到 80 行）**，
> 具体条文按需查下面各节。违反其中任何一条，改动视为无效，必须回滚。
>
> 这份文档的编号（`§1.0` / `§1.1` / `§2.2` / `§2.9` / `§4` …）被 30+ 处
> 代码注释和文档引用。**改章节编号会打断这些引用** —— 重排内容可以，
> 改编号必须 `grep -rn "AGENTS" .` 把引用一并改掉。

## 0. 十条铁律（这一节看完就能干活）

| # | 铁律 | 违反的代价 |
|---|---|---|
| 1 | **冻结模块不许"顺手改"**（§1）。改冻结 = 用户当次点名 + 全回归绿 + 变更历史留痕 | 真机闪退 / 静默失效（历史 4 次） |
| 2 | **不许手写 smali**（§2.0）。smali 是 `build-*.sh` 的产物，改 Java 后必须重跑构建 | 汇编器不校验 invoke 参数个数，真机 `VerifyError` |
| 3 | **改完必须跑回归**（§3）。`-Werror` 三档编 + 对应套件 + 反向验证 | 告警/断言存在但没人看 = 没有 |
| 4 | **测试必须能红**（§2.2）。改坏生产代码它还绿 = 假防线；写完必做反向验证 | 测试"替生产保密"，漂移永远发现不了 |
| 5 | **`skip` 的测试 = 没有这个测试**。CI 上 `success` 也可能是被 `if` 跳过 | 2026-11-05 起有整批测试**从没跑过** |
| 6 | **文档抄的数字会漂**（§4 尾）。能用取数命令就别抄值；抄了要挂对拍 | 断言数漂过 5 次，每次都在骗人 |
| 7 | **改完某处 → `grep` 同构实现**。零共享是设计（双线），同一 bug 要修两遍 | 2026-12-10 同一漏洞 3 份实现各漏修 |
| 8 | **"日志有输出 ≠ 防护生效"**。要在**产物上**断言，不能只看日志 | `sig_raw_die` 在 .text 明文三个月没人发现 |
| 9 | **换 nox 包只跑 `scripts/tools/release-nox.sh`**（§1.1）。不许手工 `cp`+`rm -rf` | 手工流程漏 7 步里的任意一步 = 静默事故 |
| 10 | **没验证的事要如实写"未验证"**，不许推断成结论 | 编造的机制会把下一个人带进错误方向 |

## 0.1 这个仓库是什么

Android APK 加固流水线（`protect.sh`）：签名校验（两条独立线）→ 字符串加密
→ anti-diff → 环境检测 → 加壳（dpt-shell）→ so 段锁箱（nox 上游）。
产物保护靠三层：**Java 层 + native so + 段锁箱**。

```
scripts/
  pipelines/protect.sh        总控（4000+ 行，线性执行：勾几个跑几个）
  guard/src/*.c               libnc.so 的 C 源（签名校验 + 环境检测）
  inject/*.py                 四层 so 加载注入器
  repack/*.py                 重打包（mark-native / DT_NEEDED / 部分数据复用）
  lib/*.py                    公共能力（10 个模块，§2.9 的边界）
  */tests/                    回归测试（Python 为主，纯 stdlib）
docs/                         文档（流程 / 报错 / 变更历史 / 防御清册）
tools/                        分发包（nox.zip / apktool / dex2c / dpt-shell）
configs/v1/config-schema.json 参数 schema（唯一真相，App 读它渲染 UI）
```

**两个上游仓库**（不在这里）：`../nox`（so 段加密设施 · 消费方是
`tools/nox.zip`）、dpt-shell / Dex2C（打进了 `tools/*.zip`）。
跨仓库边界见 §1.1 与 `docs/技术专题/上游仓库-nox.md`。

## 0.2 入口速查（想改 X → 读哪节）

| 你要做的事 | 先读 |
|---|---|
| 改 `scripts/guard/src/*.c`（签名校验 / 环境检测） | §1.0 冻结表 + 该文件头注 |
| 加 / 改一个注入器（`scripts/inject/`） | §2.1（真机才算完成）+ §4 |
| 改 `protect.sh`（流水线步序） | §3.1（阶段函数）+ §2.9 |
| 写 / 改测试 | §2.2（不许替生产保密）+ §3（跑什么） |
| 改 `docs/` 或本文件 | §4 尾（数字会漂）+ 跑 `test-docs-paths.py` |
| 换一个 `tools/*.zip` | §1.1（只跑 `release-nox.sh`） |
| 想统一重复代码 | §2.9（换调用方答案一样吗） |
| 量 anti-diff 防对比效果（近似 MT 忽略） | `scripts/anti-diff/tools/normdiff.py`（说明见 `scripts/anti-diff/README.md`） |
| **要写 smali 文本解析 / 参数槽 / 找 smali 文件 / 读 dex** | **`scripts/lib/README.md` 的「先找有没有现成的」表**（20 项：该用哪个库，别自己写） |
| **要用 scripts/lib 里的东西** | 同上（A/B 两类边界 + `_ALIASES` 别名表） |
| **要改/看 23 项签名探针或去签名校验对抗** | `scripts/guard/probe/README.md` → `docs/技术专题/23项探针与去签名校验对照.md`（探针源码 + 对照 + 现状 21/2） |
| **要改/看 Key Attestation（guard 硬件证明）或最新会话状态** | `docs/技术专题/AI接手文档-2027-01-01.md`（最新接手入口）→ `scripts/guard/attest/README.md`（C++ 直连 keystore2，仅 verify 值 TAMPER 杀、NA/ERR 不杀，fail-open 边界见接手文档） |
| **读二进制 AXML / AndroidManifest** | `scripts/lib/README.md` 的表 → **`manifest.axml_to_text`**（不要用 androguard 的 `AXMLPrinter`，它要 lxml） |
| 接 / 改 **字节层（DexPatcher，跳过 smali 往返）** | `docs/技术专题/字节层接入记录.md`（实测数字 + 踩过的坑）+ `docs/待办.md` §1（未完成项） |
| **不知道该读哪份文档** | **`docs/README.md`**（文档总索引：我要干什么 → 读哪份） |
| **想知道「还有什么没做」** | **`docs/待办.md`**（唯一待办文档：所有未完成项汇总） |
| 不知道"为什么这么写" | `docs/变更历史/`（按时间）+ 源码注释 |

## 0.3 工作方式（沿用上一版的四条，留着因为确实有用）

1. **先质疑需求**：推演真实场景。需求不合理（"把所有日志改成 Debug"）就
   说清理由 + 给替代建议，别盲目执行。**用户指令优先于测试**（§2.4 有一次
   我把"测试才是真相"当成判据，回滚了用户要的配置）。
2. **多路径对比**：至少两种方案，比复杂度 / 维护成本 / 风险差异。
3. **逆向审查四问**：① 能否快速回滚？② 外部依赖挂了怎么降级？
   ③ 多步写入失败会留脏数据吗？④ schema 变了老客户端兼容吗？
4. **交付 = diff + 判据**：代码只是落地产物 —— 每条改动都要配能红的断言，
   否则下一个人（或下一个 AI）会把它改回去。

---

## 1. 冻结模块清单(⛔ 禁止修改,除非用户在当次对话中明确点名)

以下模块经过真机/宿主端反复验证,是**已收敛的稳定资产**。
AI 不得"顺手优化"、"重构"、"重命名"、"整理格式"。它们的正确性靠
回归测试钉死(若 `tests/` 目录存在)——**测试红了 = 你改坏了,立即回滚**。

> ⚠️ **2026-11 更正**：so 段加密设施的 C 源码已整体迁到上游仓库
> `zzgs219G/nox`（2026-10-30 独立化），本仓库**不再保存副本**。
> 本表此前列的一批本仓库内路径（原来在 `scripts/so-guard/`、`scripts/lib/`
> 与 `scripts/guard/src/` 下的 nc_guard_* 与 so-section 脚本）
> 均已不存在。跨仓库边界见 §1.1，冻结契约随源码一起搬到 nox 的 `AGENTS.md`。
>
> 📖 **上游仓库 nox 的完整说明（结构 / CLI / 23 项自测 / 两种分发形态 /
> 加密契约 / 改法与发版流程）见 `docs/技术专题/上游仓库-nox.md`**。

### 1.0 本仓库内的冻结清单

| 冻结模块 | 职责 | 钉死的回归测试 |
|---|---|---|
| `scripts/guard/src/sig_check.c` | 签名校验 native 实现(APK 定位、Signing Block 解析、SHA-256)。**2026-11-22 重构**：`find_apk_path` 从 205 行 / 25 分支拆成 4 个探测器（`apk_locate_env`/`_maps`/`_so_dir`/`_scan`）+ 1 个 8 行调度器。⚠️ 拆分纪律：每个探测器必须带 `SIG_SEC_MARKED_NOVMP`（漏标=掉出加密段）；调度顺序不能变（maps 与 so_dir 有依赖）；**日志标记的源码顺序 = 枚举编号，拆分/搬迁不得改变其先后**（1c97531 闪退根因）。契约由 `test-apk-locate-split.py` 钉住。**2026-12-10 maps 定位必须校验包名（安全修复）**：`apk_locate_maps` 原本只认「maps 里第一个含 `base.apk` 的行」，不校验归属 → 第三方 SDK 在自己进程里映射别人的 APK（实测撞到 `com.youdao.dict` / `com.google.android.webview` / `com.azure.authenticator` / `com.netease.cloudmusic` / `com.android.fileexplorer` / `com.android.browser`）→ 读到别人的证书 → `k_so` 错 → MAC 失败 → `.ncx` 不解 → 执行密文 SIGILL。⚠️ **这不只是兼容问题，是安全漏洞**：攻击者 `mmap` 任意同证书 APK 即可让校验放行。修法 = 新增 `sig_apk_is_self(path, self_pkg)`，判据是路径里出现 `/<自己的包名>-`（Android 安装目录命名固定 `/data/app/~~<b64>/<包名>-<b64>/base.apk`）。⚠️ 三条纪律：① 不能裸 `strstr(path, pkg)` —— 包名可能互为前缀（`com.p1` 与 `com.p10`），必须同时要求左边 `/` 与右边 `-`；② `self_pkg` 为空时**放行**（退回旧行为，宁可弱一点也不让正常包全 fail-closed）；③ 四路定位里只有 maps 这一路有洞 —— `apk_locate_so_dir` 用 `dladdr` 取自身路径反推天生正确，`apk_locate_scan` 已用包名匹配。契约由 `test-apk-locate-pkg-filter.py`（13 断言）钉住。**2026-12-11 加载来源日志**：
`sig_verify` 里打 `[layer] L1/L2/L3/L4` 行到 `sigcheck_log.txt`（不是 logcat —— 后者几秒被冲掉）。
L4（Provider）查 `isNativeReady()` 判定是否 L2；L3 用「L4时未加载+L3时已加载」反推 L1。
⚠️ 判据不能放 `sig_verify` 里取帧 —— 必须由 `sig_check_entry`（constructor）传进来，
且 `-Oz` 下 `__builtin_return_address(1)` 不可靠（帧指针被省），所以最终没用帧判据。**2026-11-24 多路取证书**：`sig_collect_fp()` 改为 6 条互不依赖的路径各拿一次证书（`open`/`openat`/`openat64`/`sig_raw_syscall`/内联 `svc`/`/proc/self/fd` 复用系统 fd），交叉比对；成功 ≥2 路且指纹不一致 → `return -2` fail-closed。⚠️ 三条纪律：① 任何新增读 APK 的路径**必须走 `sig_raw_syscall`（内联 svc）**，不得用 libc `syscall()` —— 否则把 `syscall@plt` 拉回产物，`test-so-lock.sh` 的 T9 立刻变红（2026-11-24 实测踩过）；② "哪一路是诱饵"按**多数派**判定，不能按"第一个成功的"（被劫持的往往正是最先成功的 `open()`）；③ armv7 的 r7 是保留寄存器，内联 svc 必须 push/pop 保存恢复（同 `env_check.c:env_raw_syscall`）**2026-11-25 判据重写（🔴 最容易改回错的）**：原判据「任意两路不一致 → `return -2` 杀」有致命盲区 —— 加固+去校验组合包里，3 路 libc 被重定向到 origin.apk（诱饵证书）、3 路内联 svc 读到真 base.apk → 3:3 分裂 → **主人自己签的包也闪退**；更糟的是这成了攻击面（让任意一路读错即可触发 fail-closed）。现改为**可信路线优先**：`svc`/`syscall`/`sysfd` 三条（inline hook 够不到）有结果时，用它与 `SIG_HASH_STORED` 比对 —— 一致放行、不一致才杀；三条全失败才退回旧判据。**纪律：`return -2` 绝不能出现在可信路线判定之前**（`test-trusted-route.py` 的 T3 钉住，反向验证已做）。完整比喻与论证见 `scripts/guard/docs/多路取证书判定逻辑.md`。**2026-11-25 同日续修（Java 层）**：新增 `nc_trusted_fp_publish()` 把可信实测指纹发布给 `nc_link.c` 的 `ncVerify` —— 因为 Java 侧 `Guard.c()` 用 `PackageManager` 测证书，而那正是去校验在 `IPackageManager` 代理层撒谎的地方（结构性测不准：读文件走被 hook 的 libc `open`，问 PM 又被代理篡改，只有内联 svc 干净而 svc 只能在 native 用）。⚠️ **发布点必须在可信路线比对之前、无条件执行** —— 若挪进 `diff==0` 分支，"可信路线读到陌生证书"时槽位为空 → 回退到被污染的 PM 值 → 攻击者让 PM 报基准值即通关。**存实测事实，不存比对结论**（存"过了"这个标志会让第二道防线退化成恒真）。**2026-11-25 同日补漏 + 去重**：① `sig_find_apk_fd()`（sysfd 路线）原先只有"找路"用内联 svc，"确认大小/真正拿 fd"两处写的是 `openat()` —— 反汇编是 `bl openat@plt`，可被 hook，只是当时去校验的重定向判据（dirfd==AT_FDCWD 且 path 精确等于 base.apk）恰好不匹配才没被利用；现全程内联 svc。⚠️ **验收判据：反汇编本函数体内不得出现 `openat@plt`/`open@plt`/`close@plt`/`lseek@plt` 调用**。② 日志去重：`extract_cert_der`/`sig_check_block_magic`/`sig_scan_pairs` 三个内部函数原各打日志，被 6 路各调一次 → 24 行无归属噪声（占 27%）；现内部静默、统一由 `sig_collect_fp_route` 的 `route=` 日志呈现。⚠️ **但失败原因不能一起删** —— 改为返回 `EXTRACT_E_*` 原因码（`-1`..`-5`），日志为 `route=xxx reason=-2`，一条同时给出"哪条路 + 什么原因"。**纪律：去重可以删 INFO，删 ERROR 前必须确认失败可归因** | `scripts/guard/tests/test-sig-verify.sh`(完整校验链路,真实 APK) + `scripts/guard/javalink/tests/test-javacheck.sh`(11 阶段,host 编译+对拍+三角裁决) + `scripts/guard/tests/test-lsgs-strings.sh`(密文零泄漏)。**2026-11-17**: 段标记拆成两个宏 —— `SIG_SEC_MARKED`（段 + `annotate("+vm_virtualize")`，只给**判定点** `derive_expected`/`sig_compare_fp`）+ `SIG_SEC_MARKED_NOVMP`（只有段，给解析函数，让它们吃混淆）。理由：链式依赖里改解析函数只会失败不会绕过；而"标了 VMP 但被跳过"的函数连混淆也吃不到（`TMP_VMP_ONLY` 分流语义），主动去掉 VMP 反而更强 |
| `scripts/guard/src/env_check.c` | 环境检测(15 探针,2026-11-28 实测含 env_probes.c;反调试抢占/so 自校验/心跳检查端) | `test-lsgs-strings.sh`(特征串密文化) + `test-mem-readable.sh`(跨映射判定) + `test-javacheck.sh`(心跳语义)。**2026-10-19**:`env_delayed_kill` 进加密段(段名已中性化,见 §1.2);`safe_syscall` 改内联 `svc`(arm64 `x8`/armv7 `r7`)、新增 `env_raw_die`——**`syscall()` 本身也是 PLT 表项**,验收必查 `nm -D -u \| grep -wE "abort\|syscall\|_exit\|raise"` 为空。**kill 函数标段、调用方(`env_fail`)不标段**(后者是 unlock 使用者,标了即死锁)。**2026-12-17 去掉 .bss 可变静态状态**（`env_probes.c` 原有 5 处：CRC32 表 1KB / `g_lr_bounds` / `g_trap_ctx` / 两个 ready 标志）：CRC 改逐位算（与 zlib 对拍 cbf43926）、`lr_bounds` 挪栈上、`trap_ctx` 挪栈上（**2026-12-19 再改**：handler 改 `SA_SIGINFO` 签名 + `rt_tgsigqueueinfo` 把 ctx 指针随 `si_value` 送进去 → **连 TLS 也不要了**。原先的 `_Thread_local` 在 Android 走 emutls → emutls 调 `abort()` → 产物出现 `abort@plt` → T9「kill 链无 PLT 软目标」变红（12-17 引入 12-19 发现））、`cached` 删。判据：`test-no-static-buffers.py`（8 断言，含反向验证）—— 「可变 static = 一条『我们是防御方』的线索」 |
| `scripts/guard/src/nc_log.c` + `.h` | **文件日志唯一实现**（2026-11-25 抽取）。此前 `sig_check.c` 与 `env_check.c` 各有一份几乎相同的日志，改 bug 只改一半就漏（实测：修"首次启动没日志"时 `envlog_ready = 0` 仍在）。 | `test-siglog-retry.py`（11 断言 + 2 组反向验证）。⚠️ **三条硬纪律**：① **本模块任何函数都不许 sleep** —— `nc_log_open()` 由 constructor 里的 `sig_verify()` 调用，而 constructor 跑在 App 主线程上，在那里 sleep 会把启动卡住（2026-11-25 真机事故：App 点了图标进不去）。"等 2 秒"只能放在 `nc_log_later()` 的后台线程里（T2b 钉住）。② **不缓冲日志文本** —— 明文常驻 `.bss` 会被 Frida `Memory.scan` 整块读走，与"字符串必须密文化"冲突（T7 钉住）。③ **不耦合其它模块的线程** —— 曾把重试挂到 `env_check` 看门狗上，结果只勾 `--sigcheck` 不勾 `--envcheck` 时该线程根本不存在 → 永不重试（T4 钉住）。⚠️ 目录何时就绪不可预测（实测 2 秒 ~ 104 秒），所以"2 秒后重试一次"是**尽力而为**：失败则把该条日志打到 logcat 并标 `[no-file]`，排障信息不丢 |
| `scripts/guard/src/nc_link.c` | Java↔Native 判决核心 `nc_verify_t1` + 三角裁决 `nc_link_judge` + 心跳记录侧 + `ncVerify`/`heartbeat` 两个 JNI 入口 | `test-javacheck.sh`(判决对拍/心跳语义/**三角裁决 6 断言**)。**2026-10-19**:`nc_verify_t1` 进 `.ncx` 段,两张签名表进 `.ncxr`——**`ncVerify`/`heartbeat` 两个 JNI 入口绝不能标段**(它们是 unlock 调用方,标了即死锁);段标记必须条件化 `NC_GUARD_SECTIONED && !NCLINK_HOST_TEST`(否则宿主测试读到密文假红)。**2026-11-25 三角裁决**：`ncVerify` 改调 `nc_link_judge()`，**不再采信 Java 传来的 t1**（它唯一来源是 `PackageManager`，正是去校验在 `IPackageManager` 代理层撒谎的地方）→ 改用 `sig_check.c` 的 `nc_trusted_fp_publish()` 发布的可信实测值裁决；边界：① 可信=基准 → 放行（PM 报什么都不影响）；② 可信≠基准 → 拒，**刻意不采信 PM 申辩**（否则攻击者让 PM 报基准值即通关，正是本次修的洞）；③ 可信未测到 → 退回旧语义。⚠️ **发布点必须在比对之前、无条件执行** —— 若挪进 `diff==0` 分支，"可信路线读到陌生证书"时槽位为空 → 回退被污染的 PM 值。⚠️ `Guard.java` 的 `catch(UnsatisfiedLinkError) → kill()` **不可删**（so 缺失 = fail-closed 承重墙）—— 这就是「清空 `ensureLoaded()` 必闪退」的直接死因。**心跳默认关闭**（`NC_ENABLE_HEARTBEAT` 不定义，`nc_heartbeat_expired()` 恒返回 0，2026-12-09 起；理由见该文件顶部论证）。**2026-11-25 同日增补**：新增 `lastJudge()I` 只读探针（返回 `NC_JUDGE_*` 结果码 0拒/1正常/2 PM污染但主人在场/3旧语义），供 Java 侧 `reportJudge()` 打风控日志 —— 之前 boolean 返回值把这个区分在 JNI 边界折掉了。⚠️ 两条纪律：① `lastJudge` 只读最近一次结果，**不重新裁决、不影响任何判定**；② 加 native 方法只需在 `kBinds[]` 加一行（表驱动，槽位=i，结构上不可能错位），但**必须同步 `test_nclink_dynreg.py` 的注册行断言**（它查 `kBinds` 而非密文表定义 —— 只查定义的话"定义了不注册"照样绿） |
| `scripts/guard/src/sig_guard2.c` | 签名校验**第二独立线**:独立派生(`sig_guard2.h`)/独立处置路径(`syscall(tgkill)` + watchdog),与 `sig_check.c` **零代码共享**。⚠️ **但两线共用 APK 定位这一单点**（都靠 `dladdr` + `/proc/self/maps` 找 base.apk）—— 这不是缺陷（Android 11+ 下 `/data/app` 扫描被 SELinux 拒，没有第二套可行方案），但**不能说"完全独立"**：让 maps 返回假内容的攻击者能同时影响两线。见 `scripts/guard/tests/test-dual-line.py` 的 D7。**2026-12-10 同款安全修复**：`g2_locate_maps` 也要校验包名（与 `sig_check.c` 同一漏洞的第二份实现 —— 「零共享」的代价就是同一逻辑要修两遍）。新增 `g2_pkg_from_so_path`（从 `dladdr` 的 so 路径反推包名，不用 `/proc/self/cmdline`）+ `g2_apk_is_self`。⚠️ 取**第一个** `-` 不是最后一个：`com.dskiow.cjsq.p1-8cyny5iPBtbLpSxJ-D4E3A==` 里有两个 `-`（第二个在 base64 段内部），而 Android 包名只允许 `[A-Za-z0-9_.]`、不含 `-`。契约由 `test-apk-locate-pkg-filter.py` 第 8 组钉住 | `scripts/guard/tests/test-sig-guard2.sh`(`g2_derive()` 与 `make-sig-hash.sh` 的 python 生成侧逐字节对拍)。**2026-11-17~18**: ① `G2_SEC_MARKED` 拆成两个宏（判定点 `g2_derive`/`g2_verify` 带 `+vm_virtualize`，支撑函数走 `G2_SEC_MARKED_NOVMP`）；② `g2_verify` 里 `open()` 改成 `g2_open_ro()` 隔离层（bionic 的 `__open_2` 被 amice 误判为 intrinsic → VMP 跳过）；③ 抽出 `g2_collect_fp()` 降寄存器压力（13+6 → 通过）。**⚠️ `g2_entry` 是 constructor，绝不能标段**（unlock 调用方）。**2026-12-17 处置分级对齐第一线**：`g2_fail()` 从「一条立杀路径」改成三档（`G2_KILL_ENVINT`/`_MALFORMED`/`_TAMPER` → `g2_kill_hard_0/1/2` 三个独立函数体，缺省 = 最重）= 第一线 `killvar` 的同构；三份函数体必须文本互不相同（否则 `-Oz` 的 machine outliner 抽回单点），由 `test-die-layer3.sh` **T3g** 钉住 |
| `scripts/guard/hash/extract-cert-fp.py` | 证书指纹提取(纯 stdlib 解析 APK Signing Block,v3 优先退 v2)。**2026-12-13 起核心解析委托 `scripts/lib/apk-signing.py`**，但保留自己的 `find_eocd` 作为独立复核路径（报错五十八就是差 1 字节） | `scripts/guard/tests/test-extract-cert-fp.py`（**23 断言**，含报错五十八回归 E5/E8）✅CI。⚠️ **此前本条记「无独立测试」是过时的** —— 测试 2026-11 就补了，文档没同步（2026-12-13 更正） |
| `scripts/lib/lib-smali.py` | **smali 文本操作的底部原语**（2026-12-10）。`REGS_RE` / `METHOD_HDR_RE` / `parse_method_header` / `find_regs_line` / `method_body_range` / `iter_methods` / `class_desc_to_rel` / `normalize_class_desc`。 | `scripts/lib/tests/test_lib_smali.py`（**43 断言**，纯 stdlib；覆盖整行锚定（`.locals 3` vs `.locals 30`）、方法名边界（`<init>`/`<clinit>`/R8 混淆名/含 `$`）、`find_regs_line` 白名单扫描、方法体切分无重叠）。可选 `REAL_SMALI=<path>` 做真实文件冒烟 ✅CI。**全量验证：6934 个真实 smali / 32539 个方法，方法头解析 0 失败、范围 0 异常**。⚠️ **两条纪律**：① 改 smali 正则/解析**必须改这里**，不要在调用方再写一份（`.registers/.locals` 正则曾有 3 份、`.method` 头解析曾有 5 份且语义各不相同）；② **只放"文本结构"，不放"业务策略"** —— 「找 smali 文件」有 5 份，差异是必要策略（容错无分号 / 全树生成器 / …），刻意不统一，强行合并会让某模块失去它需要的容错 |
| `scripts/lib/lib-loader.py` | **按文件路径导入模块的唯一实现**（2026-12-10）。本仓库脚本名带连字符（`inject-loadlib.py`），Python `import` 语法不认，只能按路径加载。三个 API：`import_by_path` / `import_by_relpath` / `repo_root_from`。**统一 fail-fast**：文件不存在一律 `FileNotFoundError`，绝不返回 `None`。 | 无独立测试（被 5 个调用方的测试间接覆盖：stringenc 冒烟、anti-diff 冒烟、inject-loadlib 73、inject-reflect-load 26、uncheck resolve 17）。⚠️ **两条纪律**：① 加载器无法自举，每个调用方必须写 3~6 行 bootstrap（见模块 docstring 文末，这是**唯一允许的重复**，不是技术债）；② **不要再写第 6 份 `_load_module`** —— 2026-12-10 之前有 5 份各写各的（路径算法 4 种、失败行为 3 种），"消失的依赖"这类 bug 只在装机器上暴露 |
| `scripts/lib/apk-common.py` | **APK 解包目录操作的单一真相**（2026-12-13）。`SMALI_DIR_RE` / `iter_smali_dirs` / `smali_dir_to_dex_name` / `find_smali_file` / `read_manifest_text` / `ensure_dcc_dir` / `install_smali_class` / `build_inject_parser` | `scripts/lib/tests/test_apk_common.py`（**35 断言**）✅CI。⚠️ **合并记录**：`SMALI_DIR_RE` 曾有 6 份副本（注释里写着「改动须 grep 三处」）、`find_smali_file` 4 份、`_ensure_dcc_dir` 3 份。判据见 §2.9 |
| `scripts/lib/axml-read.py` | **二进制 AXML 读取 + boolean 属性原位改写**（2026-12-13）。`iter_chunks` / `read_string_pool` / `iter_start_elements` / `set_boolean_attr` | `scripts/lib/tests/test_axml_read.py`（**29 断言**）+ `scripts/repack/tests/test_patch_axml_attr.py`（18 断言，用真实 manifest）✅CI。⚠️ **只放读取与"原位等尺寸改写"**：重建 AXML（改结构/加属性）留在 `uncheck/axml_edit.py` —— 读写风险等级不同，不合并。<br>**2026-12-19 接 Rust 核心（候选①）**：结构读取层接 `scripts/uncheck/axmlcore/`（**复用 axml_edit 那份，零新增 Rust**），`_AC.ENABLED` → Rust，否则回落纯 Python（逐字节一致，T17a–e 对拍）。⚠️⚠️ **属性元组语义两边不同**：本模块 `attrs[3]` 是 **dataType**（0x12=BOOLEAN / 0x03=STRING），而 `axml_edit.read_attrs` 的 vtype 是 `data[p+12]`（`Res_value.size`，恒 8）→ 所以用 `axmlcore.read_attrs_full()`（第 6 列 dtype），**不能用 `read_attrs()`**；用错列 `set_boolean_attr` 会把全部属性判成「类型异常」。实测样本 apk 70 个元素里 61 个两边不一致（这就是证据）。⚠️ `iter_chunks(strict=False)` **仍走纯 Python**——Rust 的 `axn_iter_chunks` 是「先全解析成 Vec，任一 chunk 坏就整体 Err」，而 strict=False 要的是「**边给边停**」（前面好的 chunk 要照给）→ 语义不同，不能把它的调用方改成 fail-closed |

**2026-12-19：`axml_edit.py` 的 AXML 结构读写层接 Rust 核心**（`scripts/uncheck/axmlcore/` + `axmlcore.py` ctypes + `build-axmlcore.sh`）。`StringPool` / `iter_chunks` / `read_attrs` / `find_application_element` 走 Rust（`_AC.ENABLED`）；无 `libaxmlcore.so` 回落纯 Python（逐字节一致，test-axml.py T16 对拍）。改写策略（set_app_name / add_provider / `_rewrite` 的 resourceId 升序插入）仍在 Python。**2026-12-22：`add_provider` / `set_app_name` 不再要求属性名已在字符串池里** —— 云端 `com.yanben.App` 的 manifest 池只有 47 条 / res map 14 项（从没写过 `<provider>`）→ aapt2 不放用不到的属性名 → 旧实现 fail-closed → `NC_PROVIDER_LOAD=1` 注入失败 → 整条流水线终止。现「缺就补」：属性名追加进池 + **同 index 写进 resource map**（`_extend_res_map()`，不够长就扩、空位填 0＝无 resourceId），元素名与 NS URI 不要 rid。唯一仍 fail-closed：同名串已映射到别的 rid。回归 = `scripts/uncheck/tests/test-axml-pool-extend.py`（32 断言，自带合成夹具；`test-axml.py` 要真实 manifest，CI 上会 skip）。<br>**2026-12-19 晚：`axml-read.py` 也接它（候选①）** — `_AC.ENABLED` → Rust；⚠️ 两边 attrs 语义不同：`axml-read` 的 attrs[3] 是 **dataType**(0x12=BOOLEAN)，而 `axml_edit.read_attrs` 的 vtype 是 `data[p+12]`(size 低字节,恒8) → 用 `axmlcore.read_attrs_full()`(第6列 dtype)，**不能用 read_attrs()**。`iter_chunks(strict=False)` 仍走纯 Python（语义不同：要「边给边停」）。**构建缓存**：`build-*.sh` 有源码哈希 stamp —— 命中就跳过 cargo，CI 实测 8.0s → 0.25s（四个坑见 `docs/技术专题/Rust核心重构记录.md` §7b）。
| `scripts/lib/zip-format.py` | **ZIP 格式常量与序列化**（2026-12-13）。`LFH_SIG`/`CD_SIG`/`EOCD_SIG` / `build_lfh` / `build_cd` / `find_eocd` / `read_eocd_summary` / `iter_central_directory` | `scripts/lib/tests/test_zip_format.py`（**54 断言**，与 Python 标准库 zipfile 逐字段对拍）✅CI。★ `find_eocd` 处理「comment 里含假 EOCD 签名」—— 朴素 `rfind` 会中招，两个 reuse 脚本历史实现都踩过 |

**2026-12-19：`zip-format.py` 的纯函数接 Rust 核心**（`scripts/lib/zipformat/` + `zipformat_core.py` ctypes + `build-zipformat.sh`）：`find_eocd` / `read_eocd_summary` / `iter_central_directory` / `build_lfh` / `build_cd` 走 Rust（`_ZF.ENABLED`）；无 `libzipformat.so` 回落纯 Python（逐字节一致，test_zip_format.py T11 对拍）。**两个 reuse 脚本的业务不在 Rust**（各自上游 ZIP 结构不同）。
| `scripts/lib/manifest.py` | **AndroidManifest 解析**（2026-12-13）。`parse` / `parse_text` / `read_manifest_bytes`。**零第三方依赖**：AXML 解码由调用方注入 `axml_to_text` 回调，不传则走纯 stdlib 兜底 | `scripts/lib/tests/test_manifest.py`（**38 断言**；装 androguard 时 42 条，缺它则跳过 4 条对照断言）✅CI。**2026-12-22 修「3 条回归在 CI 上从没跑过」**：rw/dt 那 3 条原靠 `subprocess` 跑 `mk_manifest.py`，而它的 `self_check()` 要 `import androguard` → CI 在 docs-only push 时跳过 setup-toolchain（没有 tools/Dex2C）→ rc=1 → `if rc == 0` 静默跳过（文档就写了 37/41，实测 34）。现改成直接 `import` 它的纯 stdlib 函数 `build_manifest()`，不经 self_check → 任何环境都真的跑（并多了一条「夹具是二进制 AXML」断言）。2026-12-21：加 `axml_to_text` 公开 API 断言 + **STRING 取 rawValue**（rw/dt）夹具判据（那份夹具 rw != dt，读错 dt 会得到 `package="manifest"`）。★ 核心断言：**纯 stdlib 兜底 与 androguard 在真实 manifest 上必须给出完全相同结果** —— 这是「可复用」的硬指标 |
| `scripts/lib/apk-signing.py` | **APK 签名块解析**（2026-12-13）。`find_signing_block` / `iter_id_value_pairs` / `read_len_prefixed` / `parse_signer_certs` / `extract_apk_cert`（含可选 v1 兜底） | `scripts/lib/tests/test_apk_signing.py`（**23 断言**）✅CI。★ 核心断言：**与两份历史实现在真实 APK 上 DER 逐字节一致** —— 指纹变一字节，已发布 so 里的标准答案就全量失效 |
| `scripts/inject/inject-direct-load.py` | **第③层 so 加载兜底**：方法内字符串加密加载 nc。dex 字符串池里搜不到 `"nc"` / `"loadLibrary"` / `"java.lang.System"`，只剩 `System.load` 的符号引用（要反汇编才看得到）。注入 `Application.onCreate` + `Activity.onCreate` 的**每一个** `return-void` 前。 | `scripts/inject/tests/test_inject_direct_load.py`（**45 断言**，纯 stdlib） ✅CI。⚠️ **四条纪律**：① **必须【直接调用】`System.load(绝对路径)`**：反射调时栈顶是 `java.lang.reflect.Method`（`core-oj.jar` 的类）→ ART 选 **APEX ns** → `JNI_ERR from JNI_OnLoad` → `Guard` 的 catch → `kill()` → 崩；直接调用时栈顶是本类 → App 的 `clns-*` ns → `RegisterNatives` 成功。**2026-12-12 真机逐层验证**（关掉 L1/L2/L4 + 手工摘掉 `NcLink.ensureLoaded()` 与 `NativeGuard.c()` 调用点）：`[layer] L3 ✅ 本层正在加载 nc` + `caller=base.apk` + 进程存活 ✅。⚠️ **摘 `ensureLoaded` 必须连 `NativeGuard.c()` 调用点一起摘** —— 只清空方法体会命中 `Guard.c()` 的 `catch(UnsatisfiedLinkError){kill()}` 直接闪退（详见 `流程文档.md` §3.12.12「第五个加载点」）；② **密文不能手算**（手算错过三次；现由 `build-guard.sh` 编译期自检兜住，7 个常量全验）；③ **每个 `return-void` 前都要插**（Compose 的 `onCreate` 有多条返回路径）；④ **日志 tag 不能是明文 `"nc"`**（会进 dex 字符串池）。 |
| `scripts/inject/inject-provider-load.py` | **第④层 so 加载兜底**：AXML 注册 `ContentProvider`（`com.android.support.loader.ProviderInit`）。前三层全在 dex 里（删几条 invoke 就没了），本层在 `AndroidManifest.xml` 里 —— 删它必须动 manifest，且删不干净会留下可检测的不一致。**执行时机**：早于 `Application.onCreate`（`installContentProviders` 在 `callApplicationOnCreate` 之前），但**晚于** `Application.<clinit>` —— 旧描述写「最早」是错的（2026-12-12 按 AOSP 源码更正）。 | `scripts/inject/tests/test_inject_provider_load.py`（**15 断言**；**CI 上 7 条** —— 端到端那 8 条要真实 AXML 夹具，CI 无样本 APK → 明说跳过） ✅CI。⚠️ **两条硬纪律**：① **`<provider>` 属性必须按 resourceId 升序**（`name` 0x01010003 → `exported` 0x01010010 → `authorities` 0x01010018）—— AOSP 的 PackageParser 遇降序就 `break`，**系统静默不注册**（而 androguard 解析正常，看不出问题；用 `cmd package dump` 的 Registered ContentProviders 才能发现）；② **onCreate 复用 `LoaderInit.load(ctx, "L4")`**，不重复实现加载逻辑。⚠️ 四层各有关闭开关（`NC_LOADLIB`/`NC_HIDE_LOAD`/`NC_DIRECT_LOAD`/`NC_PROVIDER_LOAD`），逐层已验证都能独立兜底。**但还有第五个加载点 `NcLink.ensureLoaded()` 不受任何开关控制**（签名校验模块自带，见 §3.12.12）。 |
| `scripts/repack/inject-needed.py` | **第②层 so 加载兜底**：给已编好的 so 追加 `DT_NEEDED libnc.so`。dex 里不出现加载动作，改由 linker 在读业务 so 的依赖表时自动带起 nc。 | `scripts/repack/tests/test_inject_needed.py`（**89 断言**，纯 stdlib） ✅CI。⚠️ **不要用 `patchelf`**：它重排全部段，实测 `libandroidx.graphics.path.so` 9,952→68,009 B（**+583%**）；本脚本只往文件尾追加（+452~1,416 B）。**六条纪律**：① 不能让 so 依赖自己（按 `DT_SONAME` 拒绝）；② 逐 ABI 配对；③ 改完必须重跑 `zipalign -f -p 4`；④ 幂等靠 `--check` 先判；⑤ 真机验证看 constructor 是否执行，不能只看 `readelf -d`；⑥ 删掉 `libnc.so` 必须能复现 fail-closed。兼容性实测 **758 个真实 so：可处理 746（98.4%）**，段偏移被改 **0/454**，新增 warning **0/454**<br>**2026-12-10 真机四轮定位**：① `p_memsz` 用 `max()` 吃 BSS → 同步增长；② 新数据压 BSS 虚拟地址 → 位移到 BSS 之后；③ 段名抹零时 `.dynamic` 段头不同步 → 按类型反查（否则 linker 报 "PT_DYNAMIC 与 .dynamic 不一致"）；④ **BSS 位移跨页 → `.text` 的 `adrp` 失效**（`adrp` 编码的是页号差，位移 <4096 才安全）→ 新增 S5 卡小位移 + S4 前查 `adrp→BSS` 计数，>0 就拒绝注入。<br>⚠️ **「拒绝注入」不是失败**：24/38 个 so 注入必崩，主动拒绝才对；走 `⏭️` 且不计退出码（否则 `protect.sh` 的 `set -e` 会杀掉流水线）。<br>**覆盖 14/38**：S5 小位移 13 个 + 无 adrp 的 S4 1 个。测试 37 断言（含 ELF32/64、幂等、自依赖、段名抹零、BSS 位移、重定位修正、7 类边界）。 |

**2026-12-27：anti-diff 字节层接 Rust 核心（`scripts/anti-diff/antidiff/` + `build-antidiff.sh` → `rust-antidiff` 可执行文件，非 .so）**：默认优先 Rust，直接改 dex 二进制（池子表原样保留，只重写 code_item/class_data + map/hash）；无二进制/不支持的 dex 版本/失败自动回落 `AntiDiffBridge.java`（同步修了 Java 侧 invoke 宽参数未算 receiver 偏移的锁寄存器 bug）。实测 97MB 包 anti-diff 3–4s（Java ~75s），强度与 Java 字节层同档（normdiff 65.68% vs 65.67%），覆盖 6 包 49 dex 结构/分支/payload 0 错、真机启动无闪退。回归 `test-byte-smoke.sh`（含自动回落断言）+ Rust 16 条单测/集成（`cargo test --release --locked`，clippy `-D warnings` 全绿；模块化 lib/dex/transform/insn/util，`catch_unwind` 兜底畸形输入）。

**2026-12-19：读 ELF 的部分接 Rust 核心**（`scripts/repack/injectneeded/` + `injectneeded.py` ctypes + `build-injectneeded.sh`）。`Elf` 类优先走 Rust（`_IN.ENABLED`），没有 `libinjectneeded.so` 时回落本文件原来的纯 Python 实现（逐字节一致，T16 对拍）。Rust 侧：`FileOff`/`VirtAddr`/`ByteLen` newtype 互不可赋；有界 `read`/`write`；**按字段名写**（`set_ph_field(hdr, F_P_ALIGN, 0x1000)`）→ 不可能把 `p_align` 写 16 字节覆盖下一个程序头槽。注入策略（S0/S2/S3/S4/S5/S6）仍在 Python。
| `scripts/inject/inject-loadlib.py` | loadLibrary 插桩(幂等、多 dex、AXMPrinter 解析二进制 Manifest) | `scripts/inject/tests/test_inject_loadlib.py`（**77 断言**，纯 stdlib；覆盖 SMALI_DIR_RE 多 dex/双重转义、寄存器策略、双保险互不连累、幂等、Manifest LAUNCHER 解析、CLI 参数） ✅CI。`SMALI_DIR_RE` 与 `inject-javacheck.py` / `encrypt-strings.py` 同源,改一处必须 grep 另外两处(报错七)——测试里已断言两份副本一致。**2026-11-05 实测更正：此前文档写 69，实跑 73** |
| `scripts/repack/mark-native.py` | native 壳替换 + loadLibrary 插桩 | `scripts/repack/tests/test_mark_native.py`（42 断言，纯 stdlib；覆盖 full_name 解析与 `->` 误写纠正、方法名非贪婪解析(报错十)、保留 `.end method`(报错十三)、构造器不 native 化、幂等、多 dex、exit 3 语义） ✅CI |
| `scripts/repack/dex-capacity.py` | dex 方法数容量检测 + 注入落点选择（读 header 的 method_ids_size，不反汇编） | `scripts/repack/tests/test_dex_capacity.py`（33 断言，纯 stdlib；覆盖 header 解析边界、目录名→dex 名映射(对齐 apktool 字节码)、n+1 命名(含不连续序号)、落点决策三分支、不捡现成空 dex、扫描路径 ×1.25 保守上浮、SMALI_DIR_RE 单一真相） ✅CI。**报错五十九**：注入类曾固定写 `smali/`，大型包 classes.dex 贴顶(65519/65536)导致回编 `Unsigned short value out of range: 65536`，且报错类名随机无诊断价值 |
| `scripts/repack/inject-needed.py` | **给已编译好的 so 追加一条 `DT_NEEDED`**（ELF32/ELF64 通用）。用途：隐藏「加载 so」这个动作 —— 业务 dex 里不出现 `loadLibrary("nc")`，改由 linker 在加载业务 so 时自动带起 `libnc.so`。**只往文件尾追加**（新 `.dynstr` + 新 `.dynamic` + 改 `PT_DYNAMIC`/最后一个 `PT_LOAD`），原有段一个字节不动 → `.text`/`.rodata`/`.dynsym` 偏移零变化。⚠️ **不要用 `patchelf --add-needed`**：它原地扩容 `.dynstr` 并重排全部段，实测样本包 `libandroidx.graphics.path.so` **9,952 → 68,009 B（+583%）**、`libxcrash.so` +77%，且破坏 `extractNativeLibs=false` 的 4 KB 页映射前提；本脚本同样改法只涨 **+452~+1,416 B**。**六条纪律**：① **不能让目标 so 依赖自己**（`libnc.so` 本身不加）；② 逐 ABI 配对（arm64 的 so 只能 NEEDED arm64 的 nc）；③ 改完必须重跑 `zipalign -f -p 4`（体积变了，不改回编后装不上）；④ 幂等靠 `--check` 先判 `DT_NEEDED` 是否已存在，重复加会在 `.dynamic` 里出现两条；⑤ 真机验证用 `dlopen(<改过的 so>)` 看 nc 的 constructor 是否执行，**不能只看 `readelf -d`**；⑥ 删掉 `libnc.so` 后必须能复现 `library "libnc.so" not found: needed by ...`（fail-closed 的唯一证据）。 | 实测（2026-12-09，样本包双 ABI 六个 so）：`.text`/`.rodata`/`.dynsym` 段偏移逐个比对零变化；arm64 三个 so 真机 `dlopen` 全部 `[NC-CTOR] loaded and executed!`；删 `libnc.so` 后六个 so 全部加载失败。⚠️ ~~**未接入流水线**（`protect.sh` 尚未调用），当前为手工后处理工具~~ → **✅ 已接入**（2026-12-13 起：`protect.sh:3840` 调它，第②层 DT_NEEDED）。 |
| `scripts/repack/partial-reuse.py` | **部分数据复用**：`apktool b` 用 `java.util.zip` 重写 ZIP，把 `origin.apk` 从「共享字节」拆成实体副本 → 加固+去校验产物 119MB。本脚本在 zipalign 之后手写 ZIP，让与 origin.apk 内部条目 `(method,CRC,csize,fsize)` 全同的条目指向 `origin_data_start + 内部offset` → 69MB（省 42%） | `scripts/repack/tests/test-partial-reuse.py`（18 断言 + 9 组反向验证，纯 stdlib；每条断言都验证过「改坏则红」） ✅CI。⚠️ **五条硬纪律**：① **必须在 zipalign 之后、keep-sig-block 之前** —— zipalign 重写整个 ZIP 会拆平共享布局（体积回到 119MB）。② **产物之后绝不能再跑 apksigner** —— 它同样展开重叠条目；签名必须用 MT 管理器（手写 ZIP，保重叠）。③ **验收不能用 `zipfile.testzip()`** —— 数据复用本身就是条目重叠，Python 的 zip-bomb 防护会报 `origin.apk`，那是**预期行为**（T8 钉住）。④ **对齐判据看数据起始**（`lfh+30+name_len+extra_len`），不是 LFH offset（实测 `resources.arsc` 的 LFH offset 7,794,185 非 4 倍数但数据起始 7,794,232 对齐）。⑤ **任何条目共享失败就放弃它、正常存** —— 宁可少省几 MB，也不要产出装不上的包。能力边界：**做不到 64MB**（origin 内容 60.95MB 是去校验包，产物本体 63.78MB 是加固包，内容不同，69MB 是物理下限）；只支持 ZIP32（产物约 72MB，远小于 4GB） |
| `scripts/string-enc/csrc/nc_strdec_jni.c` 的 `nc_fnv1a` 与热路径小函数 | L1 缓存的哈希函数（同文件里的 `nc_strdec_jni_decrypt` / `nc_cache_get` / `nc_cache_put` / `nc_jstr_chars` / `nc_jni_fail` / `nc_ensure_key` 一并）。**不在 `+no_obf` 白名单里就会毁掉性能** —— `nc_fnv1a` 按每字节做 64 位乘法、是**循环**结构，密文 60~200B → 单次 120~400 条指令；被混淆后单次从 0.04μs 涨到 70μs（实测 11.5 万次调用累计 8 秒）。⚠️ 机制如实：mba **不处理 Mul**（上游 mba/region.rs:24 只有 Add/Sub/And/Or/Xor），放大它的是 vm_flatten 的块分发（每轮循环过一次 dispatcher），但 70μs 这个量级我无法从源码精确推出 —— 修法是实测 A/B 定的，不是理论推导的 | `scripts/string-enc/tests/test-cstrdec.sh` 的「性能：缓存命中路径零 JNI」段（含白名单成员断言）。⚠️ **两条硬纪律**：① **白名单要按「调用链」列，不能只列入函数口** —— `decrypt`/`cache_get`/`cache_put` 都豁免了、漏掉被调 22 万次的 `nc_fnv1a`，等于没豁免（2026-11-26 主页卡 8 秒的唯一根因）。② **埋点只能证明「包住的那段」快** —— 哈希在 `nc_cache_get` 第一行之前，永在埋点圈外，所以实测「探测 1.46 槽却有 64μs」无法解释。判定手段：把 `nc_cache_get` 改 `return NULL` 看窗口时间，比任何 profiler 都可靠（不可能被测量污染） |
| `tools/apktool.jar` | 解包/重打包工具(apktool 3.0.3,git 跟踪独立文件) | 严禁替换版本(历史: 报错四/五)。升级必须回归「解包后 manifest 头 4 字节仍是 `03 00 08 00`」 |
| `scripts/guard/archive/nc_guard_unlock.c` | `.ncx` 段运行期自解密的**旧实现**(历史存档) | **不进 NDK 工程、不参与任何构建**。契约逐条过期(slot 80 字节/旧 XOR_KEY/`slot^XOR_KEY` 取钥),刻意保留旧段名——读到 `.ncguard` 说明那是旧版,不要照着改。现行实现见 §1.1 |

### 1.1 so 段加密设施的上游边界(2026-10-30 独立化后)

设施的**唯一真相源**是上游仓库 `zzgs219G/nox`，本仓库只是消费者：

```
../nox/scripts/so-guard/                 ← 源码真相源（开发机常态，两仓库并列）
  nc_guard_boot.c / nc_guard_probe.c / nc_guard_key.c(+.h)
  nc_guard_paths.c(+.h) / nc_guard_layout.h / nc_guard_jni.c
  so-section-lock.py / so_section_mark.py / gen-paths.py

tools/nox.zip → tools/nox/so-guard/      ← 生产分发形态（静态库）
  只有 *.h + *.py + lib/<abi>/libnox.a，【无 .c】
```

> 📖 **上游仓库的完整说明见 `docs/技术专题/上游仓库-nox.md`**（结构 / CLI / 23 项自测 /
> 两种分发形态 / 加密契约 / 改法与发版流程）。本节只讲跨仓库边界。

- **改设施 = 去 nox 仓库改**，冻结契约见该仓库的 `AGENTS.md`。本仓库对它的
  改动方式只有一种：换 `tools/nox.zip`（换版纪律见 `docs/流程文档.md` §3.13.5）。
  🔴 **换包不手工 —— 跑 `scripts/tools/release-nox.sh`**（见下条）。
  ⚠️ **换入的 .a 必须是混淆版**（`-obf` 通道 / 设 `AMICE_BUNDLE`）——
  Amice 混淆只能烧死在 nox 打包期，消费方无法事后补。2026-11-24
  v0.9.48-maps-fix 绕过该通道，nox 层 VMP 静默丢失两个月无人察觉
  （`test-so-lock.sh` 的 T34 现在会拦：无混淆必红）。
- **本仓库不得复制 vendored 源码副本**——双源头必然漂移。
- `nc_guard_layout.h` 仍是**加密契约的唯一真相源**（段名/slot 尺寸/偏移/magic
  seed/XOR 碎片表），但它现在位于 `tools/nox/so-guard/`（解压产物）与
  `../nox/scripts/so-guard/`（源码）。`protect.sh` 从 `GUARD_SRC` 拷它，
  `so-section-lock.py` 用 `_load_layout_contract()` 抽取，抽不到即抛错。
- 改布局常量的验收在 nox 侧：`test-so-lock.sh` 的 T20(跨语言对拍)/T21(段名登记)/
  T22(二进制等价)。该测试通过 `ensure_nox_src` 读源码形态，**必须 clone nox 仓库**。

#### 🔴 换包只跑 `scripts/tools/release-nox.sh`（2026-12-16 立 — 因为 AI 从不知道它）

> **这是硬规则。** 换 `tools/nox.zip` **一律**走这个脚本，**不许手工 `cp` + `rm -rf`**。

```bash
# ① nox 侧：提交 + 推 tag 走 CI 出混淆包（或本地 AMICE_BUNDLE 打）
# ② 消费方侧：
bash scripts/tools/release-nox.sh --zip <nox-vX.Y.Z-xxx-obf.zip> [--auto]
bash scripts/tools/release-nox.sh ../nox vX.Y.Z-xxx-obf        [--auto]
```

它把 7 件事串成一条命令，**少任何一步都是静默事故**（每条都有实证）：

| 步骤 | 漏了会怎样 |
|---|---|
| ① nox 工作区干净 | tag 打在脏树上，包与代码对不上 |
| ② nox `test.sh` 全绿 | 带病的包里出去 |
| ③ 分发产物 + **混淆在位**（.ncq ≥10KB） | v0.9.48 事故：VMP 静默丢了两个月（T34 才揭穿） |
| ③b 构建来源可追溯（BUILD_INFO commit ↔ tag） | 事后答不出「这个 zip 是哪个 commit 打的」 |
| ④ 换包 + **删 `tools/nox/`** | `ensure_nox` 幂等靠文件存在判 → 静默用旧解压产物 |
| ⑤ 登记表自动同步（`tools/工具包版本.md`） | 手工 sed 连错两次（2026-11-24）；漂过 25 个版本 |
| ⑥ 消费方回归（`test-so-lock.sh`，判据用**退出码** —— 别抄项数） | 换坏包进 main |
| ⑦ commit + tag `tools-nox-<VER>` + push（需 `--auto`） | 本地新的、CI 用的还是旧的 |

⚠️ **不加 `--auto` 只做到「文件改到位」并打印收尾命令** —— push/tag 是不可撤销动作。
⚠️ 2026-12-15 的教训：**我（AI）绕过了这个脚本，手工 `cp` + `rm -rf`** →
`tools/工具包版本.md` 得手改、tag 要自己打、回归得自己跑。**不是不能做，是不该做**
（脚本把 7 步的判定都写死了，手工做总会漏）。

**怎么让 AI 一定看到它（本节的来历，2026-12-16 用户点名）**：
`docs/` 多份文档（`发布与验证流程.md` §2.5 / `上游仓库-nox.md` §7.2 /
`docs/AI接手文档.md` §3、§9）里写的都是**手工 cp 流程**，**没有一处提到这个脚本**
→ AI 照着文档做就必然绕过它。现已在这些位置加指针。

### 1.2 段名中性化对照表(2026-10-19 改名,2026-10-20 补表；2026-12-27 对齐 `.xv3n`)

| 旧名 | 现行名 | 用途 |
|---|---|---|
| `.ncguard` | `.ncx` | 加密代码段(AXR,可执行) |
| `.ncguard_ro` | `.ncxr` | 加密常量表段(AWR,不可执行) |
| `.ncguard_head` → `.ncxh`(10-19 版) | `.xv3n`(12-07 起) | unlock 本体(二级锁箱对象)。⚠️ `.ncxh` 已在 2026-12-07 再次改名为 `.xv3n`，以免带 `nc` 前缀变成诱饵段里的路标；真源 `nc_guard_layout.h` 的 `NC_SEC_HEAD` |
| `.ncguard_head_ro` | `.ncxhr` | master 数据段(AWR,32B) |
| `.nckey` | `.nck` | 一级密钥槽 |
| `.nckey_stub` | `.ncks` | 二级 stub 密钥槽 |

改名的理由:旧名自解释(`ncguard`/`nckey` 一眼看出机制),`readelf -S`
即可列举出全部加固结构。现行名无语义，且尽量不带 `nc` 前缀以免在诱饵段里当路标。

⚠️ 例外:`scripts/guard/archive/nc_guard_unlock.c` 是历史存档(2026-10-20
已移出 src/),**刻意保留旧段名**——读到 `.ncguard` 说明那是旧版实现,不要照着改。
现行实现在上游 nox 仓库的 `nc_guard_boot.c`(用 `NC_SEC_HEAD` = `.xv3n` / `.ncxhr`),见 §1.1。

**契约常数的单一真相源是 `nc_guard_layout.h`**(2026-10-30 起位于上游 nox 仓库;
本仓库解压态在 `tools/nox/so-guard/`):
段名(6)、slot 尺寸(96/112)、偏移(8)、magic seed(2)、XOR 碎片表(1)全在那里,
带 `_Static_assert` 挡"偏移重叠/越界"类手误(上一轮 88→104 扩容最危险的错误模式)。

> ⚠️ 2026-11-05 更正：本文原写"slot 尺寸 96/104"，是**旧值**。
> 实测 `nc_guard_layout.h`：`NC_SLOT_SIZE=96`、`NC_STUB_SIZE=112`
> （`[104:112)` 是 XOR_KEY 的 4×uint16 碎片区）。以源码为准。

消费方(改契约前先看这张表会波及谁)：
  C:    nc_guard_boot.c / nc_guard_probe.c / nc_guard_key.c / nc_guard_paths.c
        (以上均在上游 nox) ; 本仓库的 nc_link.c / env_check.c / sig_check.c 也 include 它
  Py:   so-section-lock.py（上游 nox；`_load_layout_contract()` 抽取,抽不到即抛错）
  Sh:   make-sig-hash.sh（本仓库；sed 抽 NC_SEC_CONST,抽不到即 exit 1）
  构建: protect.sh 三个分支都拷它;test-so-lock.sh / test-javacheck.sh /
        test-lsgs-strings.sh 的编译也都需要它

⚠️ C 侧数组【符号名】刻意不跟着改(`NCG_MAGIC_SEED_SLOT` 等保持原样,
只把值换成 `NC_SEED_*_INIT`)：改名会改变 `.rodata` 布局,使 T22 的
二进制等价性验证失效。跨语言契约是"值",不是"C 变量叫什么"。

三项反向保险(`test-so-lock.sh`)：
  T20 C↔Python 跨语言对拍(双路抽取,防"抽取器本身写错也自洽通过")
  T21 全仓段名字面量登记检测(防手打错一个字母——那种编译链接全过,
      直到锁箱期才报"段不存在",且不告诉你是拼错了)
  T22 二进制等价性(需调用方传 NC_BASELINE_SO；不固定 sig_hash.h 时
      随机 salt 会让 cmp 永远不一致,见 make-sig-hash.sh 的 os.urandom)

### 1.3 LSGS 密文机制约束（改 sig_check.c/env_check.c 前必读）

- 上述两个 C 文件里的**所有功能语义字符串**(中文文案/检测特征串/外围串)
  一律走 `/*LSG:NAME|...*/` 或 `/*LSGS:NAME|...*/` 标记 → 构建期
  `scripts/guard/log/make-sig-log.py` 扫描加密 → so 里只有密文。
- **新增/修改标记必须重新生成** `sig_log_data.h`(protect.sh 自动做);
  直接写明文字符串 = 改坏了(strings 零泄漏断言会红)。
- 注释里**禁止书写 LSGS 标记的字面形态**(嵌套注释提前终结,编译炸,
  报错速查已留档)。
- `sig_log_data.h` 是构建中间产物,不进 git,不存在"改坏"一说。

### 1.4 冻结资产的能力边界（审查时知悉，不算 bug）

| 缺口 | 说明 |
|---|---|
| ~~`extract-cert-fp.py` 无独立测试~~ → **✅ 已有 23 断言** | `scripts/guard/tests/test-extract-cert-fp.py`（2026-11 补，2026-12-13 才发现文档没同步）。覆盖报错五十八回归：E5（cd_off==0）、E8（signer 长度虚报）等 14 个负向用例 |
| `test-javacheck.sh` / `test-protect-packer-wiring.sh` / `test-sig-verify.sh` **只在本地跑** | 前两套需真实 `ndk-build` / `zipalign`，CI 未接；`test-sig-verify.sh` 需一份已签名的真实 APK 作夹具，接进 CI 只剩 `skip + exit 0` = 假绿。其余套件（含 so-lock、stringenc 五套）已于 2026-11-01 接入 CI |

### 1.5 为什么"100% 正确"也必须冻结

历史事故(详见 `docs/变更历史/` 与 `docs/报错速查.md`)中,正确模块被改坏的原因**从来不是
逻辑错,而是 AI 在改别处时顺手重写了它们**:

- 报错三: 移动脚本目录时 `__file__` 路径少算一级 → `ModuleNotFoundError`
- 报错七: 改写文件时 `r'\d'` → `r'\\d'` 双重转义 → 静默收窄匹配
- 报错十一: 抽公共 mk 模板时丢了 dcc 原版 `nc/*.cpp` 子目录布局 → 空壳 so
- 报错十二: maps 定位分支被重写时截掉 `base.apk` 文件名 → 必闪退

**教训: 文字警告防不住文本级重写,只有回归测试能。**

## 2. 允许的改动方式

### 2.0 🔴 禁止手写 smali —— 一律由 Java 编译产出

**这条是硬约束，不是建议。** 2026-11-22 真机实证过代价：

```
手写 invoke-static {v1, v0}, Landroid/system/Os;->setenv(String,String,Z)V
             ↑ 少写一个参数
SmaliBuilder 真汇编 → ✅ 通过
本地全部测试      → ✅ 全绿
真机装机启动      → ❌ VerifyError: expected 2 argument registers,
                     signature has 3 or more
                   → 整个类加载失败 → App 直接 FATAL
```

**为什么本地测试拦不住**：汇编器只管语法，**不校验 invoke 实参个数**。
只有一个地方会校验 —— dalvik verifier，而它**只在真机上跑**。

#### 正确做法

```
stub-src/Xxx.java   ← 语义真相源（人读，改这里）
      ↓ build-*.sh（javac → d8 → apk 容器 → baksmali）
stub-src/Xxx.smali  ← 编译产物，入库，**永不手改**
      ↓ 注入器读它 + 做类名/占位符替换
```

现有两条这样的链：

| 模块 | 构建脚本 | 产物 |
|---|---|---|
| `scripts/string-enc/` | `build-stub.sh` | `stub-src/StrDec.smali` |
| `scripts/guard/javalink/` | `build-guard.sh` | `stub-src/{Guard,NcLink}.smali` |

#### 纪律

1. **改 Java，不改 smali**。smali 是产物，手改会在下次重跑构建脚本时被覆盖。
2. **改完 Java 必须重跑对应 `build-*.sh`**，否则源码与入库产物不一致
   （注入器读的是 .smali，不读 .java）。
3. **`render_*` 函数只做替换，不拼字节码**。历史教训：`inject-javacheck.py`
   曾经把 Guard/NcLink 的 smali 手写在 Python 字符串里（37 处指令），
   这正是上面那个 VerifyError 的来源。
4. **新加的注入类一律走编译链**。不要因为"只有几行"就手写 ——
   上面那个 bug 就是 15 行里的一个参数。

#### 为什么当年手写

`NcLink.java` 头注写的理由是「宿主无 d8」。该前提**已不成立**：
javac / `scripts/string-enc/tools/d8.jar` / `tools/apktool.jar` / `android.jar` 都在手边，
`build-guard.sh` 已实测跑通。


1. **新增模块**: 新建文件/目录,实现新功能(如 `packer` 模块),不动冻结区。
2. **改非冻结脚本**: `scripts/pipelines/*.sh`、`scripts/lib/*.sh`、workflow yml。
3. **修复冻结模块的真实 bug**: 必须满足——
   - 用户在当次对话明确报告了该模块的错误行为(附日志/复现);
   - 改动后回归测试全绿(若 `tests/` 目录存在);
   - 在 `docs/变更历史/` 对应分卷追加一行(报错 N)记录根因。
4. **扩展冻结模块**(加日志、加防御): 只允许**追加**,不允许改写已有逻辑行。

### 🔴 2.1 改 JNI / 注入类：真机跑通才算完成

**静态全绿 ≠ 能用。** 2026-11-22 的教训（详见 `docs/变更历史/01-*`）：

```
SmaliBuilder 真汇编   ✅
本地 52 + 42 项测试   ✅
CI 全绿              ✅
readelf / nm 符号正确 ✅
真机首次调用          ❌ No implementation found for ...ncVerify(byte[])
                     → Guard 的 catch(UnsatisfiedLinkError) → kill() → 闪退
```

**为什么所有静态检查都拦不住**：`RegisterNatives` 的 name/signature 与 Java 侧
对不上时，ART **静默跳过该表项**，返回值仍是 0。返回值不可信，就没有任何
静态手段能证明"方法真的绑上了"——只有一次真实调用能证明。

#### 硬约束

| 改动涉及 | 完成判据 |
|---|---|
| `nc_link_jni.c` / 任何 JNI 注册表 | **真机 `NcLink.ncVerify()` 可调用**，`am start -W` 返回 `Status: ok` 且进程存活 |
| `stub-src/*.java`（注入类） | 同上 + `adb logcat` 无 `VerifyError` / `UnsatisfiedLinkError` |
| `nc_link.c` 的 JNI 入口 | 同上 |
| 任何 `so` 的符号面改动 | `nm -D` 结果变化 **+** 功能真机可跑（**只看符号面变化不算验证**） |

#### 禁止作为"已验证"的证据

- ❌ `nm -D` / `readelf` 符号数变化（符号消失有两种可能：注册成功、或注册失败）
- ❌ 构建成功 / CI 绿 / 本地测试全绿
- ❌ "改动前也是这样，应该没影响"

> 这条与 §3 末尾「CI 绿仍不等于全绿」是同一件事的两个面：那里讲**测试**没跑够，
> 这里讲**跑了也证不了**的事只能靠真机。

#### 排查纪律（比修法更重要）

出问题时，**先完整检查接口输入，再猜内部行为**。2026-11-22 那次在
"我改了什么"里连续找了 7 个假设（setenv 时序 / 内部类漏产出 / 构造函数
private / `EnclosingClass` / annotation / 枚举偏移 / `nc_wipe` 时序），全部
证伪；真正该先做的是把 `RegisterNatives` 的 **rc + 类名 + 表项内容**打印
出来——`rc=0` 一出来，回源码看 `tab[]` 十分钟就定位了。

**顺序**：接口输入对不对（数据） → 接口返回值（行为） → 内部实现（代码）。
反过来做，就会一直在猜。

### 🔴 2.2 测试不许"替生产保密"

**测试里手抄生产公式/常量 = 该测试对生产的变化免疫。** 2026-11-22 实测：

```
test-sig-guard2.sh 里手抄了派生公式，注释写"与 make-sig-hash.sh 完全一致"
→ 把生成侧系数 0x5B 改成 0x5C
→ 该测试依旧 3/3 全绿
→ 而真实后果是"所有正常包被判失败" → tgkill watchdog → 全量闪退
```

**判据**：一个测试若删掉被它测的【生产逻辑】仍然通过，它就什么都没测。

#### 允许的写法

| ❌ 不要 | ✅ 要 |
|---|---|
| 在测试里重新实现一遍公式 | 从生产文件**抽取**公式再执行（如 `scripts/guard/hash/extract-derive.py`） |
| 断言里手写期望的常量值 | 从生产常量派生；或至少加一条"常量值 == 出处"的对拍 |
| `assert result == "hardcoded string"` | 链接**生产源码**（而非复制品）再断言行为 |
| 复制一份被测函数到测试文件 | `#include` 生产文件，或把被测逻辑抽成独立 TU |

#### 自检方法（改完测试必做）

**故意改坏生产侧，确认测试变红。** 不红就说明测试是假的。
本仓库多处测试已按此做了反向验证，见各提交信息里的「反向验证」段。

> 与 §3「被 `if` 跳过的测试 = 没有测试」是同一条原则的两个面：
> 那里讲**测试没跑**，这里讲**跑了但测的不是生产**。

### 🔴 2.3 告警没人看 = 没有告警

**判据：如果一个告警存在了几个月、而期间代码一直在演进，那它不是"已知问题"，
是"从来没人读过"。**

2026-11-22 的发现：CI 里**没有任何 step** 用 `-Werror` 编译
`scripts/guard/src/*.c` —— 所有跑它们的测试（`test-sig-verify` /
`test-sig-guard2` / `test-lsgs-strings` / `test-so-lock`）都只传 `-O1`/`-O2`。
于是这几个文件长期编不过严格模式，而没人知道。

代价是三处真问题：

| 告警 | 实际含义 |
|---|---|
| `certs_len` set but not used | **少了一个边界检查**（不只是变量没删） |
| `off_t` / `unsigned long long` 混比 | **整数回绕**，可被恶意 APK 利用 |
| `unused function siglog_testapk_env` | 死代码：包装函数没人调用，调用处直接用了底层 |

#### 纪律

1. **新增/修改 `scripts/guard/src/*.c` 后必须跑**
   `bash scripts/guard/tests/test-guard-strict-compile.sh`（已挂 CI 第 3 批）。
2. **三种模式都要过**：arm64 / armv7 / host `SIGCHECK_HOST_TEST`。
   条件编译分支不同，只测一种会漏掉另一半 —— 本门禁加上时就是这样发现
   `siglog_testapk_env` 只在宿主模式暴露的。
3. **不要用 `(void)x` 消告警了事**。先问三个问题：
   - 这个变量本该被用吗？（→ 补上逻辑，如 `certs_len`）
   - 它只在某个 `#ifdef` 里用吗？（→ 把声明移进 ifdef）
   - 它真的多余吗？（→ 删掉，但要先确认没有靠它占位的东西，如 LSG 标记）

   前两种是真实缺陷，只有第三种才是清理。`(void)` 会把前两种也一起掩盖掉。



## 2.4 混淆 pass 选型：按「改哪一类信息」分类，不按数量堆

**别再"多开几个 pass 就更安全"** —— 2026-11-19 实测结论。

### 已实测的三类效果

| pass | 改什么 | 体积代价 | 对仿真的效果 | 结论 |
|---|---|---|---|---|
| `vm_virtualize` | 逻辑→VM 字节码 | +470 KB | ✅ 挡住（需逆 VM，天~周）| **必开** |
| `vm_flatten` | 状态机 + 运行期状态码 | 中等 | ⚠️ 干扰但可 trace | 开 |
| `mba` | 表达式重写（含浮点）| 小 | ❌ 可自动化简 | 开（便宜）|
| `bcf` | 永假分支 | **+164 KB `.text`/+127 KB APK** | ❌ **完全没被识别，一句"仿真跑一遍"绕过** | **不开** |
| `param_aggregate` | 参数打包成结构体 | **+12 KB** | ⚠️ 改签名，AI 要逆结构体布局 | 开（性价比最高）|
| `flatten` | 静态状态机 | 中等 | ❌ 与 `vm_flatten` 同类，重复 | 不开 |
| `shuffle_blocks`/`split_basic_block` | 块顺序/拆分 | 小 | ❌ 画个 CFG 就还原 | 不开 |

### 当前配置（4 个子项，全部默认开）

```
vm + mba + param_aggregate + vm_flatten
```

> **2026-11-22 用户明确要求四项全开**（原话「开」）。中间走过一段弯路：
> 当时把 schema 的 `vm_flatten` 改成 `true` 后，`test_obfuscate_args.py`
> 立刻变红（它的断言写的是 `is False`），我误以为"测试才是真相"把 schema
> 回滚了 —— **顺序错了：用户指令优先，测试跟着改**。
> 现在 schema 与断言都已改为 `true`。
>
> ⚠️ 代价如实：`vm_flatten` 体积与编译开销高于普通扁平化。它也是唯一能
> 对抗「在模拟器里反复跑、观察路径再针对性 patch」的手段 —— 这是选择
> 默认开它的理由。

### 选型判据

1. **跨类互补 > 同层叠加**：`flatten` 和 `vm_flatten` 都是"状态机"，
   叠加收益低；`param_aggregate` 改签名，是**正交维度**。
2. **看体积代价**：`bcf` 的 +127 KB 换不到等效保护，砍掉。
3. **与 VMP 的 ABI 冲突**：改 ABI 的 pass（`param_aggregate`）
   必须跳过 VMP 目标函数（见 `amice/src/aotu/obf_skip.rs`）。

### 加新 pass 前必做

```bash
# 1. 单独开它，跑一次构建，看：
#    · .text 体积涨多少
#    · VMP 成功率是否下降
#    · 真机是否闪退
# 2. 对比基线（只开 vm+mba+vm_flatten）的同一指标
# 3. 只有「体积涨幅 < 20% 且 VMP 不降」才考虑加
```

---

## 2.6 调试开关：C 字符串必进 `.rodata`，别指望"藏起来"

外部 0 信息逆向 **5 秒**就通过 `strings libnc.so | grep -i xixin`
找到 `/storage/emulated/0/xixin_debug` 和 `NCG_REPORT_PATH`，
`touch` 一下就让壳吐出 12 步解密流水线。

**因为 C 的字符串字面量永远进 `.rodata`，而 `.rodata` 不在锁箱范围。**

| 不要做 | 要做什么 |
|---|---|
| ❌ 指望靠改名藏住开关（"不显眼的名字"）| ❌ 没用 —— `strings` 看的是 ASCII，改名不改变可见性 |
| ❌ 为了藏开关去改 `debuggable` | ❌ `protect.sh` 已强制 `false`（安全要求，不能为调试改回去）|
| ❌ 无脑上 `getenv` / `access` 哨兵 | ⚠️ 先算性价比：这个开关值得泄露多少信息？ |

**判据是「泄露什么」，不是「编译期还是运行期」**：

| 开关类型 | 该怎么实现 | 为什么 |
|---|---|---|
| 会泄露**机制**的（12 步解密流水线、检测探针列表） | 编译期 `#ifdef`，release 里代码不存在 | 看到开关 = 拿到地图 |
| 只泄露**「有个开关」**的（自检报告哨兵） | 运行期哨兵可接受 | 读到开关也读不到秘密 |

**当前实现**（2026-11-25 起）：自检报告**无条件编入所有包**，
原 `#ifdef NCGUARD_DEBUG_REPORT` / `DEBUG_REPORT=1` / `--debug-report`
全部废止（参数保留但无作用，见 `scripts/lib/lib-ndk.sh:100` 的注释）。

**唯一的开关是运行期哨兵**：

```bash
adb shell 'touch /storage/emulated/0/xixin_debug'    # 下次启动写报告
adb shell "cat /storage/emulated/0/Android/data/<包名>/files/ncguard_log.md"
```

**它为什么可以接受**：哨兵路径进 `.rodata`（`strings` 可见），但报告内容
只有段名/大小/权限/熵/判定 —— **没有密钥、没有明文、没有算法名**。
读到开关也拿不到能降低逆向成本的东西。换回来的是「任何包都能排障」，
不必为看报告重出特定构建，而线上问题往往拿不到那个构建。

判据与报告格式见 `docs/操作手册/发布与验证流程.md` 的「怎么看自检报告」一节。

> 📌 **编号说明**：`§2.5` / `§2.7` / `§2.8` **刻意空着** —— 这几节在历史上
> 被合并 / 删掉（原 2.5 是混淆选型，现为 2.4），但 `§2.9` 这个**被 10 处
> 引用**的编号必须保留（`§2.9` = 「公共模块的边界」）。**改编号会打断引用**
> —— 见 §0 头部。填上空号比改引用安全。

---

## 2.9 公共模块的边界：什么该统一、什么不该统一（2026-12-13）

### 判据只有一条

> **换个调用方，答案是否完全一样？**
> 一样 → 该统一到 `scripts/lib/`；不一样 → 保留各自实现。

### ⚠️ 关键是「核心算法」是否一样，不是「有没有差异」

这一条是本轮**判断错过一次**之后补上的：

`patch-debuggable` 与 `patch-extractnativelibs` 我最初判「缺省语义相反
（一个抛错一个放行）→ 不该合并」。**错的。** 我只看了差异，没看
**共同的 52 行核心**（找字符串池 → 找属性索引 → 遍历元素 → 原位改 4 字节）。

差异其实只有四处，全部可参数化：属性名 / 目标值 / 属性不存在时的行为 /
字符串池无该名时的行为。合并后两个文件 166+154 行 → 86+76 行。

**教训：判断"该不该合并"时，先数共同部分的行数，再看差异能否参数化。
"有差异"不等于"不该合并"。**

### 实测判断表（2026-12-13 完成）

| 逻辑 | 份数 | 结论 | 依据 |
|---|---|---|---|
| `SMALI_DIR_RE` | 6 | ✅ 已统一 | 正则语义与调用方无关 |
| `find_smali_file` | 4 | ✅ 已统一 | 都是「描述符→路径」 |
| `_ensure_dcc_dir` | 3 | ✅ 已统一 | 都是「缺就解压」 |
| `extract_cert_der` | 3 | ✅ 已统一 | **核心算法**一样（v3 优先退 v2）；v1 兜底做成 `v1_fallback` 开关 |
| `patch_manifest`（AXML 属性改写） | 2 | ✅ 已统一 | **核心算法**一样；缺省语义做成参数（上一轮我判错的就是这个） |
| 中央目录解析 | 2 | ✅ 已统一 | ZIP 格式规范固定 |
| EOCD 定位 | 3 | ✅ 已统一 | 含「comment 里的假签名」处理 |
| `install_class` | 2 | ✅ 已统一 | 只差类文件路径与 need_methods |
| 注入器 CLI（argparse） | 2 | ✅ 已统一 | 参数定义一样；**main() 不合并**（后续流程不同） |
| `find_smali_files`（全树遍历）| 2 | ❌ 不统一 | 一个是「找某个类」，一个是「列出全部」——**算法不同** |
| `verify()` 的 5 行开头 | 2 | ❌ 不值得 | 读文件 + 调 `read_eocd_summary`，再抽就是「调用的调用」 |
| `_load_dex_capacity` | 3 | ❌ 不值得 | 只剩 1 行胶水（变量名不同），抽了反而多一跳 |
| `axml_edit`（AXML **改写**）| — | ❌ 不合并 | 与 `axml-read` 是**不同风险等级**：读取错了是结论错（能测出来），改写错了是**产物坏**（装机才发现） |

### 第二条边界：风险等级不同的代码，即使算法相似也不合并

`axml-read` 与 `axml_edit` 都操作 AXML，但：
- 读取 → 结论错 → 能测出来
- 改写 → 产物坏 → 装机才发现，可能静默

合并会让人以为「读懂了就能改」。所以**读取进 lib，改写留在原型模块**。

### 怎么用（统一入口，2026-12-13 起）

```python
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from scripts.lib import dex, smali, apk      # ← 一行搞定
```

`scripts/lib/__init__.py` 通过别名表桥接连字符文件名（`lib-dex.py` →
`dex`）。**新增公共模块只需在 `_ALIASES` 加一行**，消费者不用改。

⚠️ 仍要写那 2 行 `sys.path` —— 按脚本路径执行时 `sys.path[0]` 是脚本
所在目录，仓库根不在里面。但它比原来的 6 行 bootstrap 更短，且**含义
统一**（都是"把仓库根加进搜索路径"）。

### 为什么这件事值得专门立一节

`SMALI_DIR_RE` 长到 6 份不是有人偷懒，是**当时的复用成本高于重写成本**：
想复用要先写 6 行 bootstrap、还要算对相对路径，错一步就是静默失败。
于是大家选择抄一份 —— 而抄的那份又会被下一个 AI 当成"全局约定"继续抄。

**降低复用成本，比呼吁"不要重复"有效得多。**

同理，`AGENTS.md` §1「冻结模块清单」也有代价：它让"不敢改"成为默认心态。
本节的判据是给那个心态一个**出口** —— 不是"什么都别动"，也不是
"什么都统一"，而是**按换调用方答案是否一致来判断**。

### 怎么发现重复（工具 + 方法论）

查「同名函数」只能找到 36 处，**漏掉大量名字不同但代码相同**的块。
有效做法是**行级相似度扫描**：

```bash
python3 scripts/dev/find-duplicates.py                       # 汇总
python3 scripts/dev/find-duplicates.py --pair A.py B.py      # 看具体块内容
```

把每个文件的有效代码行（排除 import / 注释 / `_HERE`/`_ROOT` 样板）切成
6 行窗口，跨文件比对哈希。

⚠️ **噪声过滤是必需的** —— 第一版没做，把 `import os/struct/sys` 这种固定
样板也算成重复，占了一半以上假阳性。加过滤后才看清真实情况。

⚠️ **工具只在 CI 里自检，不断言"必须为 0"**：有重复 ≠ 该合并，
判断仍要人按上面的判据做。

## 3. 改动后的必做动作(任何改动,不论大小)

```bash
git diff                          # 自查: 只含预期改动
```

(原 `tests/run-tests.sh` 与 module-guard.yml CI 守卫已移除;改动冻结模块
仍需自查 diff,并在 docs/变更历史/ 留痕。)

> ⚠️ **CI 的测试覆盖是分层的（按 `.github/workflows/protect-modules.yml` 实际 step 核对，2026-11-05）**：
>
> **触发方式**：`push`/`pull_request` 到 `main` → **只跑 test job**（自动，无需手动点）；
> 出包（protect job）仍是 `workflow_dispatch` 手动触发，且用 job 级 `if` 隔离。
>
> | 层 | 内容（与 workflow 的 step 一一对应） | 触发 |
> |---|---|---|
> | `test` job 第一批（<10s） | 文档路径校验 / schema 结构 / resolve-config（用例数跑一遍看，勿抄） / workflow yml / **apk_url 编码**（两条 workflow 都要有，2026-11-27 加）/ smali 参数槽 / dex 版本头 / **inject-loadlib 73 断言** / **mark-native 42 断言** / **分段耗时 17 断言**（`test-log-timing.sh`，2026-12-22 加；见 `docs/流程文档.md` §3.17） | 按改动范围过滤，与构建**并行** |
> | `test` job 第二批（~4min） | anti-diff 冒烟 / **dex 容量 33 断言** / packer 冒烟 / **stringenc 六套**（含 apktool 真汇编、密钥流 468 例、联动端到端、**`--dex-mode` 字节层 14 断言**） / **uncheck 端到端 + 载荷与配置 4 套**（含本轮 extractNativeLibs / payload-sync / hookLevel / layer 四个事故的回归） | 仅改代码时跑 |
> | `test` job 第三批（~5min） | **so-lock**（项数看输出）/ sig-guard2 / mem-readable / lsgs-strings（需 `../nox` 源码；CI 用 `setup-toolchain` 的 `nox-source: true`，**ref 为 `main` 而非 tag**） | 仅改代码时跑 |
> | 本地手工 | `javacheck`（需 `ndk-build`）/ `packer-wiring`（需 `zipalign`）/ **`sig-verify`（需真实已签名 APK 夹具）** | **CI 不跑**，改动后必须本地跑 |
>
> ### 🔴 被 `if` 跳过的测试 = 没有测试（2026-11-22 血的教训）
>
> 第三批 step 都带 `if: steps.scope.outputs.code == 'true'`，只在**改代码**时跑。
> 历史上多次推送只改文档（`code=false`）→ 整批被跳过 → GitHub 显示 **success**。
> 于是这批测试**从来没真正执行过**，而"success"让它看起来是健康的。
>
> 直到 2026-11-22 一次真改代码才第一次触发，一次性炸出一串：
> CI 从未把 NDK 加进 PATH（`jni.h not found`）、测试与 nox 演进脱节 6 处、
> NDK clang 编 ARM 在 x86_64 runner 上跑不了（波及 8 个文件）、
> 以及一个断言永远查错流的 `run()`。
>
> **判别方法**：看 step 是 `success` 还是 `skipped`。GitHub UI 上两者都显示绿色，
> 但 `gh api .../jobs -q '.steps[]|.name+" "+.conclusion'` 能看出区别。
> 改了第三批相关代码后，**必须确认那些 step 真的 `success` 而不是 `skipped`**。
>
> **连带纪律**：
> - 测试要跑产物（执行 ELF / 反汇编 / dlopen）时，必须用
>   [`scripts/lib/host-cc.sh`](scripts/lib/host-cc.sh) 的 `nc_pick_host_cc` 选编译器。
>   CI 的裸 `clang` 被转发到 NDK aarch64 包装器（为了让 `jni.h` 可达），
>   `command -v clang` 找得到但它编出的是 **ARM**，在 x86_64 runner 上
>   "cannot execute binary file"。症状是"期望 X 实得 （空）"，极易误判成被测代码有 bug。
> - 判据用**可执行性**，不是编译器名字（CI 的转发器就叫 `clang`）。
> - 确实无法在本机执行的项目（如 T4 跑 ARM so）要**明确 skip 并打印原因**，
>   不能让它假红 —— 假红会让人逐渐无视红色。

> ### 🔴 新增：**测试自己 skip 了 → step 是 success**（2026-12-15 续）
>
> 比「step 被 skipped」更隐蔽：**step 跑了、success，但里面打印 `⏭️ 跳过`**。
>
> 实例（同一天抓到两套）：
>
>     test-e2e.py             ⚠️ 跳过：缺 zipalign（CI 的 test job 已配置 build-tools）
>     test-keep-sig-block.py  ⚠️ 跳过：T6 无 zipalign
>     test-axml.py            ⏭️ 跳过 AXML 夹具测试：本 runner 无二进制 AndroidManifest.xml 样本
>
> 三套都是「缺依赖 → skip → exit 0」→ **CI 绿** → 从来没跑过。
> 后果：`uncheck/run.py` 的 `_LL` NameError（整个 run.py 跑不起来）从
> 2026-12-13 潜伏到 12-15。
>
> **根因都是环境没给够**，不是测试的错：
> · CI test job 装了 build-tools 但**没加进 PATH**（protect job 有那段）
> · test-keep-sig-block 排在 build-tools 装**之前**
> · test-axml 找 AXML 夹具，但**没找 `scripts/样本.apk`**（它内含二进制 manifest）
>
> **查法**（每次看 CI 都要）：
>
> ```bash
> gh run view <id> --log | grep -E '⏭️ 跳过|⚠️ 跳过|=== 跳过'
> ```
>
> 看到「跳过」就要问：**这个跳过是预期的，还是我们又有一条防线从没跑过？**
> 判据：**skip 的测试 = 没有这个测试**（同「被 if 跳过」那条）。

> ### 🔴 新增：`success` 也可能是「step 被 skipped」（2026-12-15）
>
> 上一轮我把 `test-lr-probe.sh` 接进 CI，本地全绿就以为没事。
> 查 run 记录才发现：**上一次 push 的 CI 是 `failure`**（`909ba0b`）。
> 而我在那之后看到的「success」（`3a55645`）**是假的** ——
> 那次只改文档 → `code=false` → 那个 step 被 **skipped**。
>
> **教训：`gh run list` 的 conclusion 只能看整体；要看 step 级结论。**
>
> ```bash
> # 看某次 run 哪些 step 是 failure / skipped
> gh api repos/<owner>/<repo>/actions/runs/<id>/jobs \
>   -q '.jobs[0].steps[]|select(.conclusion!="success")|.name+" "+.conclusion'
> ```
>
> 只改文档的 push 会是 success —— 那**不代表代码测试跑过**。
> 改完代码后必须确认相关 step 的 conclusion 是 `success` 而不是 `skipped`。

> ### 🔴 新增：本地能编过 ≠ CI 能编过（2026-12-15）
>
> `test-lr-probe.sh` 在 CI 上：
>
>     lr.c:22:33: error: invalid use of undefined type 'struct dl_phdr_info'
>     warning: 'struct dl_phdr_info' declared inside parameter list
>
> **根因**：`struct dl_phdr_info` 在 **glibc 的 link.h 里受 `#ifdef __USE_GNU` 守卫**，
> 需要 `_GNU_SOURCE`。Termux 的 bionic 没有这个守卫 → 本地编得过、CI 编不过。
>
> **判据**：凡是从 glibc 头文件取 `dl_phdr_info` / `dl_iterate_phdr` 等 GNU 扩展的
> 测试代码，**必须自己定义 `_GNU_SOURCE`**（在第一个 `#include` 之前）。
> 不要指望环境给你。
>
> ⚠️ 这条是「接进 CI 才暴露」的：该测试此前从没在 CI 跑过。
> **接新测试进 CI 的第一件事：看它第一次跑的结果。**（别假设本地过 = CI 过）

> ### 🔴 新增：`mktemp -d` 的目录名会撞 `-path '*xxx*'`（2026-12-15）
>
> `test-cstrdec-e2e.sh` 在 CI 上偶发失败 3 项：
>
>     STUB="$(find "$W/dec" -name '*.smali' -path '*nc*' | head -1)"
>
> `mktemp -d` 的目录名是**随机的** —— 一旦它含 `nc`（如 `tmp.1ncXXX`），
> `-path '*nc*'` 把**所有** smali 都算命中，`head -1` 取到业务类
> → 三条断言连锁失败（桩缺 native 方法 / 桩缺 loadLibrary / 桩类名不匹配）。
> **本地没撞上，CI 撞上了**。
>
> **纪律**：临时目录名是随机串，**不能拿它当路径判据的一部分**。
> 找文件用**内容 marker**（`grep -rl`）或完整文件名，别用 `-path '*<短串>*'`。
>
> 反向验证手段：`TMPDIR=<含该串的目录> bash <测试>` —— 能复现 flaky。

> **两条容易搞错的**（2026-11-05 核对）：
> - **`sig-verify` 不在 CI**。workflow 里有显式注释：该脚本没有 APK 时是
>   "skip + exit 0"，接进来等于"0 通过 0 失败"的**假绿**，比不接更糟。
>   本文此前把它列在第三批，是错的。
> - **CI 不锁 nox tag**。当时的 `v0.4.0`（现在最新是 `v0.9.47-noreport-obf`）早于修复 `nc_guard_jni`
>   缺失的提交（`1f1a732`），锁它等于测旧代码；且 `v0.4.2` 这个 tag
>   **在 nox 仓库里根本不存在**（当初凭 `tools/nox/VERSION` 猜的，
>   checkout 直接失败）。现用 `ref: main`。
>
> **环境与 protect job 保持一致**（同样的 NDK / dex2c / nox / pip 步骤，
> 两边都 `uses: ./.github/actions/setup-toolchain` 一份真相）：
> 测试因"环境少东西"而红是噪音，会让人逐渐无视红色 CI。
> 仅剩两套需真实 NDK 编译的 + 一套需真实 APK 的没接；**"CI 绿"仍不等于"全绿"**。
> 全套清单见 `docs/流程文档.md` §6.0。

## 3.1 protect.sh 的阶段函数（2026-12-13 起）

`protect.sh` 有 4000+ 行，原有 51 个顶格 `if [[ $WANT_XXX ]]` 平铺。
**这是刻意的线性设计**（「勾几个跑几个」，执行顺序就是文件顺序），不是技术债。

2026-12-13 起，把其中**自闭合**的 9 段抽成了 `_stage_*` 函数：

| 函数 | 内容 |
|---|---|
| `_stage_dex2c_transpile` | filter 来源决策 + dcc.py 调用 |
| `_stage_sigcheck_srccopy` | C 源拷贝 + NcLink 注册归属 |
| `_stage_mark_cstub` | 纯 C 桩段标记（算法层 + JNI 服务层） |
| `_stage_packer_unstub` | 摘除解密桩 + 剔除 compiled_methods |
| `_stage_vmp_report` | 函数级防护报告 |
| `_stage_assert_hide_load` | NC_HIDE_LOAD 产物断言 |
| `_stage_lock_so` | `_comment` 清理 + 两级锁箱 + 字符串段加密 |
| `_stage_javacheck` | Java 层判决式签名联动 |
| `_stage_mark_dex2c` | `+no_obf` 标记 + 静默失防守卫 |

顶层代码 1765 → 1329 行（**−25%**）。总行数反而 +74（函数头注）——
**抽函数的收益不是"代码更短"，是"顶层扫描更短 + 阶段可单测"**。

### 抽取判据（只有一条）

> **块内定义的变量，是否在块外被使用？**
> 用了 → 不能纯抽取（要改数据流，那是另一种改动）；没用 → 自闭合，可抽。

⚠️ **必须机械化核对，不能目测**。我在这上面错过两次：
① 只对照一份固定变量白名单（`STEP5_APK`/`OUT_APK`/…），漏了
   `SIG_DST`、`_cstub_jni_dst`、`_cstub_dst`、`_stub_class`、`_algo_name`；
② 用固定行号定位块（抽取后行号就漂了）。

可靠做法：按顶格 `if` / 顶格 `fi` 配对，逐块算「块内赋值 ∩ 块外使用」。

### ⚠️ 抽取时的两个坑（都踩过，都靠 `bash -n` 通过才发现不了）

**坑一：统一 dedent 会破坏 heredoc。**
块内含 `<<'PYEOF'` 时，**结束标记必须与正文保持相对位置**。
对块内所有行做 `l[2:]` 会让 heredoc 永不结束 → 一路吃到下一个顶格 `PYEOF`
→ 报错是 `syntax error near unexpected token 'else'`，**离真因极远**。

     正确做法：函数体【保持原缩进，不 dedent】。多 2 格对 bash 零影响。

**坑二：多行 `if` 条件会被整段吃掉。**
把 `lines[s:e+1]` 直接替换成 `[注释, 调用]`，会把跨行的
`if [[ ... ]] \ && [[ ... ]]; then` 一起删掉 → 变成**无条件调用**。
`bash -n` 照样通过（语法合法），**只有逐块核对条件才发现**。

     正确做法：调用点 = 原条件行 + 调用 + fi；函数体只取 `then` 之后到 `fi` 之前。

### 改这些函数的纪律

1. **调用点的条件不能删** —— 那是「要不要跑这一段」的唯一判据。
2. **函数体不 dedent** —— 见坑一。
3. **改完必须跑** `bash scripts/pipelines/tests/test-stage-functions.sh`，
   它对三个函数做了行为断言（含段名重复必须红）。
4. **新增阶段函数时同步加断言** —— 否则只是把代码挪了个位置，
   收益（可测性）拿不到。

### 剩余未抽的部分（有意)

`_partial_reuse_inplace` / `_size_report` 等是既有小函数；
其余顶层块都**跨阶段传变量**（`SIG_DST` / `_cstub_*` / `D2C_SHELL_CPP_DIR` /
`AMICE_*`），抽取需要先改数据流，风险等级完全不同 —— 不要为了"整齐"去动。

## 3.3 日志有输出 ≠ 防护生效（被 11 处代码注释引用的那条铁律）

> 这一节是**新建的**（2026-12-17）：`§3.3` 被 11 处注释引用（`protect.sh` 8 处、
> `反Frida方案调研.md`、`流程文档.md`），但**文档里从来没有这一节** ——
> 引用悬空。现在把被引用的那条铁律补进来。

**判据：防护是否生效，要在【产物】上断言，不能看日志有没有打印。**

本仓库付过三次学费：

| 事故 | 日志说 | 实际 |
|---|---|---|
| `sig_raw_die` 不在加密段 | 注释写「已进密文段」 | `nm` 段索引 = `.text`，**明文**（三个月） |
| `sig_raw_die` 不经 libc | 注释写「不走 PLT」 | 它调 `getpid()` → `getpid@plt` |
| `g2_block_magic` 缓冲 16 字节 | 日志「route=open cert extract fail, skip」 | `lsg_decode` 恒失败 → 第二线**自部署起从未生效** |
| `elide.load` 第②层 38/38 | 构建全绿、装机正常 | 24 个 so 的注入注出坏包，真机 SIGSEGV |

**为什么会这样**：`"防护"的失败形态是「不执行」而不是「报错」**。
`if` 条件没进、循环没跑、产物没进 so —— 这些都不会产生错误日志，
**只有"主动去量产物"才能发现**。

**验收判据（照做）**：
- `nm libnc.so | grep <符号>` / `readelf -S` / `strings` —— 看**产物里有什么**
- `python3 -c "d=open('x.so','rb').read(); print(d.count(bytes.fromhex('...')))"`
  —— 编译期常量必须**在产物里搜得到**（宏不影响链接进来的 `.o`）
- 反向验证：**故意改坏** → 断言必须红；还原 → 绿
- 不能只看「日志里有 `✅`」或「构建退出码 0」

**推论**：`skip` 的测试 = 没有这个测试（§3 有详述）；`success` 的 CI
也可能是被 `if` 跳过的 step。**看 step 级结论，不看整体 conclusion**。

## 4. 模块化契约(新增模块时遵守)

- 模块 = 独立脚本 + 明确 CLI 契约 `<输入> <输出> [参数]`,不 import 仓库内
  其他模块的内部函数(公共能力放 `scripts/lib/`)。
- **要用公共能力时，走统一入口**（2026-12-13 起）:

      import os, sys
      # 从 scripts/inject/x.py 出发：上 3 级到仓库根
      #   scripts/inject → scripts → <仓库根>
      _ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
      if _ROOT not in sys.path:
          sys.path.insert(0, _ROOT)
      from scripts.lib import dex, smali, apk, axml_read, zip_format, manifest, apk_signing

  ⚠️ **层级必须按脚本自身位置数**，数错就是
      `ModuleNotFoundError: No module named 'scripts'`：

          scripts/x.py          → 上 2 级
          scripts/inject/x.py   → 上 3 级
          scripts/guard/src/x.py → 上 4 级

      （2026-12-13 我写这节时就数错了，实测才暴露。）

      **为什么不写成"往上找 scripts/lib"的循环**：那需要 7 行样板，且
      仍要先能 import lib-loader 才能用它 —— 鸡生蛋，没有更简单的解。
      固定层级 + 一行注释（`# scripts/inject → scripts → 仓库根`）最实用。
      **改完务必实际跑一次** `python3 <你的脚本> --help` 验证能导入。

  ⚠️ **别再写 `_load_by_path_bootstrap`（原 11 份）** —— 见 §2.9。
  ⚠️ **「删重复」的固定失败模式：删了函数，别名没跟着改**（2026-12-15 两次）：

      scripts/uncheck/run.py               `_LL` 从未定义          → NameError
      scripts/filter/make-filter-from-apk.py `_load_by_path_bootstrap` → NameError

     两次都是 2026-12-13 `cf7dc2a`（消除 11 份 bootstrap）漏改，共同点：
     · 模块级/函数体里引用了**已删除的名字** —— 语法对、`py_compile` 过
     · 两个脚本**从没被任何测试 import** → 只在 `python3 <脚本>` 时才炸
     · 一个在 protect.sh 里被调 3 次（含 `--dex2c` 未给规则 → 自动抽主类）
     → 由 `scripts/actions/tests/test-no-undefined-name.py`（AST 扫）守着，
       已挂 CI。**改完任何脚本务必真跑一次** `python3 <脚本> --help`。
  ⚠️ **也别在调用方自己写一份**「读 dex 头 / 解析 AXML / 解 ZIP」——
  先查 `scripts/lib/` 有没有；没有就加进 lib 并在 `__init__.py` 的
  `_ALIASES` 登记一行。判断该不该加：见 §2.9 的判据。
- ⚠️ **改完 lib 模块后清 `__pycache__` 再测**（2026-12-13 踩过）：

      rm -rf scripts/lib/__pycache__ scripts/__pycache__

  `scripts/lib/__init__.py` 会把各模块加载并缓存字节码。改了源码但
  不删缓存，测试**跑的还是旧代码** —— 我故意对调 `build_cd` 的
  `csize`/`fsize` 后测试仍全绿，一度以为"测试没覆盖"，实际是缓存。
- so 名统一 `nc`;`ndk_write_mk` 是唯一 mk 模板来源(报错十一)。
- 每个新模块必须带最小回归测试(若仓库恢复 `tests/` 目录则挂进运行入口)。
- 文档 `docs/流程文档.md` 与代码同步更新；变更留痕写进 `docs/变更历史/`
  （按时间倒序追加一行，格式同 §3）。
