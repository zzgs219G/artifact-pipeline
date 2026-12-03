# VMP 覆盖清单 — 谁进了虚拟化、谁没进、为什么

> **最后更新：2026-12-03**
> 这份文档只回答一个问题：**哪些函数真的被 VMP 保护了？**
>
> 为什么需要它：VMP 的失败模式是**静默跳过** —— 构建全绿、功能正常、
> 防护为零。不看日志根本发现不了。之前只能翻云端日志一条条数，本文把
> 结论固化下来。

---

## 0. 三十秒结论

```
源码标注 +vm_virtualize   4 个  →  实际进 VMP  3 个
                          ↑ 失败 1 个：g2_verify（打日志触发 intrinsic）
```

**2026-12-03 修正后**（本文档同轮改动）：

```
源码标注 +vm_virtualize   6 个  →  期望进 VMP  6 个
     新增：nc_verify_t1 / nc_link_judge
     修复：g2_verify（日志挪出 noinline 辅助函数）
```

⚠️ **上面是"期望值"，实际值只能在云端构建日志里确认**（见 §3 怎么查）。

---

## 1. 两套 VMP，不要混

这是最容易搞错的一点。产物里有两套完全独立的 VMP：

| | **nox VMP（第一套）** | **消费方 VMP（第二套）** |
|---|---|---|
| 谁编译 | `nox/scripts/make-zip-lib.sh` | `artifact-pipeline/scripts/pipelines/protect.sh` |
| 编译对象 | nox 自己的 `nc_guard_*.c` | 消费方的 `scripts/guard/src/*.c` |
| 保护什么 | **锁箱解锁链**（`ncg_head_unlock` 等） | **签名校验判定**（`nc_link_judge` 等） |
| 解释器段 | `.ncr` | `.nct` |
| 字节码段 | `.ncq` + `.ncs` | `.ncv` + `.ncw` |
| 何时生效 | nox 打 `.a` 包时（一次） | 每次出包时 |

**判断代码还是数据：`readelf -SW` 权限列带 `x` = 代码。**

---

## 2. 消费方 VMP：完整清单

### 2.1 进了 VMP（判定点）

| 函数 | 文件 | 为什么它是判定点 |
|---|---|---|
| `derive_expected` | `sig_check.c` | 派生"正确指纹怎么算" —— 逆出公式就能伪造证书 |
| `sig_compare_fp` | `sig_check.c` | 实际指纹 vs 期望值的比对 |
| `nc_verify_t1` | `nc_link.c` | t1 校验（2026-12-03 新增） |
| `nc_link_judge` | `nc_link.c` | **最终裁决点**（2026-12-03 新增）。`ncVerify` 不再采信 Java 传来的 t1，改由它裁决 —— patch 掉这一个返回 1，全链白做 |
| `g2_verify` | `sig_guard2.c` | 第二道线的比对 + 处置调度（2026-12-03 修复跳过） |

### 2.2 没进 VMP，且**不应该**进（支撑函数）

| 函数 | 文件 | 为什么不需要 |
|---|---|---|
| `g2_find_apk` / `g2_extract_cert` | `sig_guard2.c` | 改了只会让解析失败 → 走 fail 分支 |
| `g2_sha_*` / `g2_rd*` | `sig_guard2.c` | 纯算法，逆出来也无害 |
| `g2_collect_fp` | `sig_guard2.c` | 数据采集，不是判定 |
| `sig_find_apk_fd` / `sig_collect_fp` 等探测器 | `sig_check.c` | 同上 |
| `env_check` 全套 | `env_check.c` | 环境检测，与签名判定无关 |

**纪律**：判定点上 VMP，支撑函数不上。理由见 `sig_check.c` 的宏注释 ——
支撑函数标了 VMP 反而更弱（VMP 没上去、混淆也吃不到，成"真裸奔"）。

### 2.3 绝不能进 VMP（会死锁）

| 函数 | 为什么 |
|---|---|
| `ncVerify` / `heartbeat` / `lastJudge` | JNI 入口，是 unlock 的**调用方**。标了段就在解锁前被调用 → 死锁 |
| `JNI_OnLoad` | JNI 生命周期函数，Amice 主动跳过 |
| `nc_link_jni_*` | 同上 |

---

## 3. 怎么验证"实际进了几个"

### 3.1 从云端日志查（权威口径）

```bash
# 1. 找最近一次出包的 run（protect job 不是 skipped 的）
gh api repos/zzgs219G/artifact-pipeline/actions/runs?per_page=5 \
  | jq -r '.workflow_runs[] | "\(.id) \(.name) \(.status)"'

# 2. 拿 protect job 的 id
gh api repos/zzgs219G/artifact-pipeline/actions/runs/<run_id>/jobs \
  | jq -r '.jobs[] | select(.name=="protect") | .id'

# 3. 拉日志，搜两类关键字
gh api repos/zzgs219G/artifact-pipeline/actions/jobs/<job_id>/logs \
  | grep -E "源码标注 VMP|VMP skipped|VMP 目标"
```

期望看到：

```
[report] [func-report] 源码扫描: ... 解析出 6 个 VMP 目标
| 源码标注 VMP 的函数 | 6 |
```

且 **没有** `VMP skipped` 行。

### 3.2 从产物查（辅助）

```bash
# 数 .nct 里的 VM 子段数
readelf -SW libnc.so | grep -c "\.nct"
```

⚠️ 不能用这个数直接得出"保护了几个函数" —— 一个函数可能产生多个
VM 子段。**判据以 §3.1 的日志为准。**

### 3.3 我实测的旧数据（2026-12-01 的包）

```
VMP 目标 = 4
VMP skipped: "g2_verify" (LLVM intrinsic calls are not supported
                          by vm_virtualize (callee="__android_log_print"))
实际进 VMP = 3
```

从产物侧交叉验证：`.ncx` 里 485 个 `bl` 只有 3 个跳 `.nct` —— 吻合。

---

## 4. VMP 会膨胀多少

| 项 | 量级 |
|---|---|
| 单个函数被 VMP | 该函数体积约 **+2~4 倍**（字节码 + wrapper + descriptor） |
| 解释器（`.nct`） | 与 VM profile 有关，`nox-vmp-func`（函数级隔离）约 **十几 KB** |
| 整个 `--vmp` 开关 | `protect.sh` 注释记的是 **+200KB~470KB** |

**2026-12-03 这次改动新增 2 个函数上 VMP**（`nc_verify_t1` / `nc_link_judge`），
两者都是小函数（各几百字节量级），预计增量 **< 5KB**。

⚠️ 真实值只能出包后量：对比改动前后的 `.ncx` 段大小。

---

## 5. VMP 跳过原因速查

| 日志关键字 | 根因 | 修法 |
|---|---|---|
| `LLVM intrinsic calls are not supported (callee="__android_log_print")` | 函数里有日志调用，`_FORTIFY_SOURCE` 把它展开成 intrinsic | 把日志挪进 `__attribute__((noinline))` 辅助函数（本文档同轮对 `g2_verify` 的修法） |
| `callee="__open_2"` / `callee="__read_chk"` | 同上，fortify 版 libc 调用 | 套一层 `noinline` 隔离层（`sig_guard2.c` 的 `g2_open_ro` 就是这个） |
| `register pressure while lowering ... free=0` | 寄存器预算超了 | 拆函数降压力（`nox` 的 `ncg_stub_recover` 拆了四次才过） |
| `has non-call address uses` | 函数地址被取用（塞进函数指针表） | 从表里摘出来，或拆出不含取址的部分 |
| `skip JNI lifecycle function` | `JNI_OnLoad` 等 | 无解，VMP 不支持；靠别的层保护 |
| `skip ... for section-excluded function` | 函数在某段里，而该段被 `AMICE_OBF_SKIP_SECTIONS` 排除 | **这是混淆 pass 的日志，不是 VMP**。密文段（`.ncx`）被排除是**正确**的（密文不混淆） |

⚠️ 最后一类最容易被误读成"VMP 没生效"。区分方法：
`skip <Pass名> for section-excluded` = 混淆；
`VMP skipped: "<函数名>" (原因)` = VMP。

---

## 6. 改这份清单的纪律

1. **改了 `NC_VMP_FUNC` / `NC_VERIFY_SECTION_VMP` 的标注位置，必须同步本文档 §2.1 / §2.2**
2. **每次改动后重新走 §3.1 验证**，把新的实测数字写进 §3.3
3. **不要用"我觉得它会被 VMP"当结论** —— Amice 的跳过是静默的
4. 新增函数要 VMP 之前，先问三件事：
   - 它是判定点还是支撑函数？（只有判定点该上）
   - 它有没有日志/fortify 调用？（有就套 noinline）
   - 它是不是 unlock 的调用方？（是就绝不能标段）
