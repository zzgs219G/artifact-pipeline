# anti-diff — 防对比混淆模块(MVP)

> 给下一任 AI / 开发者:本模块的"为什么、做什么、红线"全部以
> 本文是工程索引；模块的变换清单与幂等契约以本文 §变换 一节为准。

## 是什么

在现有加固流水线(guard/dex2c/stringenc)基础上,新增的一层 **dex 层结构噪声**。
攻击者同时拿到原版 APK 与处理过的 APK,反编译后做逐文件 diff 时,
被抽/被改的类"稀疏、可定位";本模块让全量 smali 带上零语义无损的变换,
使 diff 结果"整包全红、像不同编译版本",掩盖真正被保护的那一个类。

## 现存变换(level 1;2026-09 起 C 入口桩已下线,E/C+/D 仍在跑)

| 变换 | 内容 | 跳过规则 |
|---|---|---|
| A 标签重命名 | 方法内 `:cond_0`/`:goto_0` 等 → `:ncXXXXXX` | `<init>`/`<clinit>` |
| B 类内块重排 | `.method`/`.field` 块确定性乱序 | `<init>`/`<clinit>` 与含 `.annotation` 的块钉在原地 |
| C0 `.locals` 提升 | `.locals N<4` 提升到 4(为 D 扩大覆盖面;R8 产物常见 0/1) | 同 D |
| D 局部寄存器重编号(**主力**) | 局部区 `v0..vN` 确定性随机置换,dex 层每条指令的寄存器号真实变化 | `<init>`/`<clinit>`、native;参数 `pN` 区、`/range` 成员、wide 对(报错三十三/三十八) |
| C+ return 前插桩 | 每个 `return` 前插 1 条(打破"只插方法开头"的可识别模式,防dex对比实测反馈) | `<init>`/`<clinit>`、native、含 try-catch;ban 被 return 读取的寄存器及 return-wide 伴生寄存器 |
| E 条件反折 | `if-eqz vX, :L` → `if-nez vX, :新` + `goto :L` + `:新:`,真实多 1 条 goto 落 dex | `<init>`/`<clinit>`、native、含 try-catch、fall-through 恰为目标的分支;单方法最多 `--max-cond-flip`(默认 3)处 |
| F 恒等算术重编码 | `shl-int/lit8 vA, vB, k` ⇄ `mul-int/lit8 vA, vB, 2^k`(22b 等长 4 字节,32 位补码下数学恒等,乘 2 的幂的 mul 形态 R8 强度削减从不产出) | `<init>`/`<clinit>`;移位量 k=0 与 k>6 不转(2^k 超出 8 位字面量域);`lit16`/`2addr` 等相邻形态不碰(编码格式不同,互转不再等长) |

> **只有 C(入口垃圾指令)被删除**:`_inject_junk_at_entry` 函数保留、
> 调用点已注释掉(2026-09 用户拍板,dex 体积是主因)。
> **E(条件反折)与 C+(return 前插桩)未被删除**——2026-10-20 核对代码
> (`_process_method_block` 主流程 1281-1362 行)确认两者调用点完好,
> 与 D 一并是在跑的主力。本节原标题写"E/C 已删除"是过期表述。
>
> **调用顺序**:A → C0 → D → F(可选,`--enable-f`) → E → C+ → B。
> 前 6 个作用于方法体,最后 B 做类内块重排。

> 报错二十二教训(真实包 MT 对比实测,见 docs/变更历史/;原始样本见 docs/备份/防dex对比-2026-10-29.tar.gz):
> 变换 A(标签)与 B(块重排)在 dex 层**完全无效**——标签只是 baksmali 的
> 临时命名、dex method_ids 不记源码顺序,回编→再反编译后 100% 复原。
> 真正落进 dex 的只有 C+/E/D 的真实指令。判断"是否有效"必须以
> "回编→再反编译→MT 对比"往返为准,smali 文本 diff 全红不算数。

> 体量收紧(用户拍板 2026-09):变换 C 入口插桩已下线(调用点移除,
> `_inject_junk_at_entry` 函数保留),C+ return 前插桩从 1~3 随机固定为
> 1 条/处——垃圾指令是 dex 体积膨胀(~0.2MB @ 规则 `**`)的主要来源,
> 全红效果由 C+/E/D/F 承载,入口桩砍去后密度仍足够。变换 F 是零损耗形态:
> 4 字节等长、无新寄存器、无体积/性能代价,diff 视角下每处立即数与助记符
> 双变,归一化脚本无法抹平(R8 编译器从不做这种重编码)。

白名单:android./androidx./kotlin./okhttp3./org.jsoup. 等系统与第三方依赖
类硬排除(与 stringenc `SYSTEM_CLASS_PREFIXES` 同型名单,见
`anti-diff.py` 的 `SKIP_CLASS_PREFIXES`)。

红线(开发文档 §2.2):不改名 / 不改签名 / 不改字符串 / 不注死代码 / 不填 nop /
不做控制流平坦化。

## CLI

```
anti-diff.py <解包目录> [--seed-hex HEX] [--level 1] [--max-per-method N] [--max-cond-flip N]
```

### 字节层（2026-12-26，快路径）

`--anti-diff` 在 `protect.sh` 的字节层模式下不再反汇编 smali，直接改解包目录
根部的 `classes*.dex`：

```
anti-diff-dex.py <解包目录> [--seed N] [--max-cond-flip N] [--no-f]
```

- 默认实现已升级为 **Rust 核心**（`antidiff/` → `rust-antidiff`，见下节；97MB 包 ~2.7–3.4s；`--dir` 按 dex 2–4 线程并行）；
  下面是 2026-12-26 的 Java 桥（现为 fallback）。
- Java 桥实现：`AntiDiffBridge.java`（dexlib2 的 `MutableMethodImplementation` +
  `DexPool`），做 C0（locals→4）、D（局部寄存器重编号）、F（shl→mul）、
  E（条件反折）、C+（return 前 `const/4`）；跳过 `<init>/<clinit>`、native、
  含 try 的方法、系统/依赖类白名单。D 里 wide/long/double、invoke 的 J/D 参数、
  /range 区间寄存器锁定不拆，并按字段位宽（≤15/≤255/≤65535）分池置换。
- 实测（**旧样本** 7.26MB `classes.dex`；2026-12-26 样本已更新为 9.38MB dex）：C0+D+F+E+C+ 约 **10–15s**
  （smali 路径云端 136s）；`normdiff.py` 归一化后有指令差异的方法
  **65.11%**（smali 版 50.32%）；产物通过 `DexVerify`；**v2（C0+D）真机已验证
  安装启动不闪退**（2026-12-26 用户实测）。
- **体积**（2026-12-26 优化）：E 的 goto 从固定 `goto/32`（3 code units）改成
  最短形态（DexPool `fixInstructions` 自动升级 10t/16t/32t），同强度下
  `classes.dex` 原始 +73.4KB（+1.01%）、签名 APK 净增 **+36.8KB（+0.78%）**；
  v2 原为 +53.1KB（+1.12%），smali 版 +69.5KB（+1.47%）。
- **幂等**：C0/F/C+ 幂等；D（随机置换）与 E（自然 if-else 同形）不幂等（流水线每次只跑一次；测试幂等用 `--no-d --no-e`）。
- 未做：B（块重排）/ A（dex 无标签名，两者本就不落 dex 差异）。
- 回归：`bash scripts/anti-diff/tests/test-byte-smoke.sh`（已挂 CI；含 Rust 优先、幂等、Rust 失败自动回落 Java 验证）。

#### Rust 核心（2026-12-27，默认优先）

- 源码：`antidiff/`（纯 std，零第三方 crate）；构建：
  ```bash
  bash scripts/anti-diff/build-antidiff.sh   # → scripts/anti-diff/rust-antidiff（Linux 可执行文件，有源码哈希 stamp）
  ```
- 它直接改 dex 二进制：**池子表原样保留**，只重建 `code_item` 与 `class_data`
  偏移，同步更新 `map_list` / SHA-1 / Adler32；不建 DexPool。适合 dirty 的
  老 dex：单次 97MB 包 22 dex **~3s**（Java 桥 ~75s），`protect.sh` 总耗时
  129.6s → 61s。
- `anti-diff-dex.py` 优先调 `rust-antidiff --dir ...`；以下情况自动回落 Java 桥：
  - 可执行文件不存在（没装 cargo/没构建）；
  - dex 版本不在 035/037/038/039；
  - 未知 map 段 / class_data 段序异常 / 共享 switch payload 等不支持结构；
  - 处理失败（Rust 先把全部 dex 写 `.tmp`，全成功才替换，失败会清 tmp，避免
    半成品被 Java 二次变换）。
- 强度（同一 9.38MB 样本，baksmali + `normdiff.py` 口径）：Rust **65.68%**
  方法有差异，Java 桥 **65.67%**；C0/F 计数一致，D/E/C+ 因随机种子实现不同略有
  差异（同一强度）。兼容性实测覆盖 6 个包 49 dex（035/037/038），`DexVerify` /
  payload 对齐 / 分支目标 0 错；97MB 包真机启动无闪退。
- 环境变量：`ANTIDIFF_RUST_BIN` 指定 Rust 可执行文件；`ANTIDIFF_DISABLE_RUST=1`
  强制走 Java 桥（测试/兜底用）。
- 源码结构（质量整改后）：`src/lib.rs`（公开 API + `catch_unwind` 兜底）、`dex.rs`（解析/段重排/class_data/校验和）、`transform.rs`（C0/D/F/E/C+）、`insn.rs`（指令/分支/payload）、`util.rs`（字节/LEB/MUTF-8/SHA1/Adler32）、`opcode_table.rs`（生成表）、`main.rs`（仅 CLI+原子写目录）。`#![forbid(unsafe_code)]`；panic=unwind，畸形 dex 的 panic 在入口转 `Err` 回落 Java；CLI 无 `expect/unwrap`。测试 16 条（12 unit + 4 integration，含 476B 夹具、截断/随机改字节不崩、版本拒绝、幂等、payload 对齐、invoke 宽参数锁），`cargo clippy --all-targets -- -D warnings` 全绿。
- ⚠️ 与 Java 差异：Rust 全量剥 `debug_info`（与 smali `--no-debug-info` 对齐），
  Java 桥保留白名单类 debug；Rust 的 D/E 随机序列和 Java `Random` 不逐字节一致。

- 不给 `--seed-hex` 时,种子 = SHA-256(全部 smali 相对路径+内容),天然幂等;
- 每个处理过的类写入 `# nc-antidiff-applied v1` 标记注释,重跑整类跳过。

## 幂等

同一份解包目录跑两次,产物逐字节一致(测试 `tests/test-smoke.sh` 断言 6)。

## 在流水线里的位置

```
mark-native.py → encrypt-strings.py → 【anti-diff.py】→ repack_build
```

放最后的原因:stringenc 会改 `const-string` 并插桩,若 anti-diff 先做、
stringenc 后做,stringenc 的新差异会落在 anti-diff 的"已处理"区域上,
削弱防对比效果。见 `scripts/pipelines/protect.sh` 中 `--anti-diff` 分支。

## 测试

```
bash scripts/anti-diff/tests/test-smoke.sh
```

合成 smali,断言:三类变换生效、语义行零变化、`<init>`/native/try-catch 被跳过、
重跑幂等。真实包(apktool 回编/真机冷启动)验证按开发文档 §5.4 在真机环境执行,
不在本冒烟测试范围。




作者添加

切记！MT的对比会支持以下功能:

忽略编译优化
忽略寄存器数量
忽略调试信息
忽略nop指令

所有要排除这四个因素进行对比

### 怎么量「排除这些因素后还剩多少差异」：`scripts/anti-diff/tools/normdiff.py`

以前这份脚本只在目录树里出现过一行路径，没写用法也没写边界，容易漏用。
它是只读对比工具：把处理前后两份 smali（或两个 apktool 反汇编目录）逐方法归一化后比。

```bash
# 两个解包目录对比（默认只输出汇总）
python3 scripts/anti-diff/tools/normdiff.py <处理前目录> <处理后目录>

# 看具体方法的差异（最多前 20 个）
python3 scripts/anti-diff/tools/normdiff.py <处理前目录> <处理后目录> --verbose --max-methods 20

# 单文件对比（兼容原有用法；默认打印所有差异方法）
python3 scripts/anti-diff/tools/normdiff.py a.smali b.smali
```

**归一化时去掉的东西**（2026-12-26 补齐 `nop` 过滤）：
1. 标签名（`:goto_0` 等按引用出现顺序重编号，定义行不参与比较）；
2. 调试行（`.line/.param/.local/.end local/.prologue` 等）与注释；
3. `.registers` / `.locals` 声明行（这就是「忽略寄存器数量」）；
4. `nop` 指令行（`--show-nop` 可关掉这项忽略做自检）。

引号内的字符串（比如 `":cond_0"`）会被先保护，不会被当标签改名。

**它没模拟的（边界，务必知道）**：
- MT 的「**忽略编译优化**」内部算法未公开，脚本**不猜、不做**强度削减/指令调度归一化；
- **寄存器编号本身不抹平**（MT 的忽略寄存器数量是声明行）：所以 D 寄存器置换会被它算成差异。
→ 因此本工具是**近似尺，不等于 MT 100% 仿真**；MT 实机对比才是终判。

自检：`python3 scripts/anti-diff/tests/test_normdiff.py`（10 断言，已挂 CI）。
样本实测（normdiff 下，**旧样本 7.26MB dex**）：smali 版 **50.32%** 方法有差异，字节层 v2 **65.11%**；
字节层 v3 只改 goto 形态，差异比例不变（65.11%），体积更低（见上）。

## 性能特征（2026-12-10 实测，cProfile）

**结论：慢在算法本身是纯 Python 逐行文本处理，不是"用 Python 所以慢"。**
换成别的语言能快，但真正的收益在**减少重复解析**，不在换实现语言。

单次全量（6846 类 / 21 万处改动，Termux aarch64）：**198 秒**。

按 tottime 排序的热点：

| 函数 | tottime | cumtime | 说明 |
|---|---|---|---|
| `_rename_labels` | 17.8s | **47.6s** | 对**每一行**做 `_LABEL_REF_RE.sub` |
| `_permute_registers` | 13.5s | **57.2s** | 寄存器置换，逐指令 |
| `_strip_field_types` | 7.8s | 14.2s | **被调 1239 万次**（每行一次） |
| `_collect_method_labels` | 10.1s | 22.1s | 扫两遍（A/E 各一次） |
| `_find_duplicate_label_defs` | 9.6s | 17.8s | 断言用，也扫一遍 |
| `_collect_wide_pairs` | 3.1s | 18.3s | wide 寄存器对 |

Python 内置开销合计：`re.match` 4314 万次 / `re.sub` 2071 万次 /
`str.startswith` 7445 万次 / `str.strip` 3542 万次。

### 真实场景的耗时分布（按包体积）

| 包 | 类数 | 改动处 | anti-diff 耗时 | 占 STEP5 |
|---|---|---|---|---|
| 样本.apk（7.2 MB dex） | 6,846 | 212,695 | 约 3 分钟 | ~68% |
| myuko 包（体量大得多） | 65,148 | 1,194,300 | **3 分 14 秒** | ~68% |

⚠️ **诚实标注**：本地 cProfile 跑出 198 秒，CI 上实测 3 分钟 —— 量级一致。
profile 本身有 2~3x 开销，所以真实耗时约 60~90 秒（样本包）。

### 已做的优化（2026-12-10，实测 −30%）

全部是**"先判断、再干活"**的快速路径，不改变换逻辑：

| # | 位置 | 判断 | 省下 |
|---|---|---|---|
| 1 | `_strip_field_types` | 行里没有 `->` 就直接返回 | 约 7s |
| 2 | `_rename_labels`（收集段） | 行里没有 `:` 就跳过正则 | 约 9s |
| 3 | `_rename_labels`（替换段） | 同上，原样输出 | （含上行） |
| 4 | `_find_duplicate_label_defs` | 行里没有 `:` 就跳过 `match` | 约 2s |
| 5 | `_permute_registers` | 行里没有 `v` 就跳过 `findall` | 约 1s |
| 6 | `_has_register_above_255` | 行里没有 `v` 就跳过 | 约 1s |

**为什么这些判断安全**：`_FIELD_TYPE_RE` 的字面前缀是 `->`、标签必含 `:`、
寄存器 token 必含 `v` —— 不含这些字符的行，正则**不可能**匹配。
子串检查是 C 级 `memchr`，比正则引擎快两个数量级。

**耗时**：65.5s → **46.3s**（−29%），产物**逐字节一致**
（6933 个 smali / 8373 万字节 / `diff -r` 空）。

### 用 `--timing` 量，不要用 cProfile

```bash
python3 scripts/anti-diff/anti-diff.py <解包目录> --enable-f --timing
# ⏱️ 耗时: 种子推导 0.00s | 处理 46.32s | 合计 46.32s
#    每类平均 6.77 ms（6846 个类，含读盘+变换+写盘）
```

⚠️ **cProfile 有 2~3x 开销**，会把真实 65 秒报成 198 秒
（2026-12-10 实测踩过，差点据此得出"优化无效"的错误结论）。

### 还能优化但没做（收益递减 + 风险不对称）

| 热点 | 剩余 cumtime | 为什么不建议 |
|---|---|---|
| `_permute_registers` | 最大 | 它做**核心变换**，改错 = 寄存器断裂 → 回编炸或语义错 |
| `_collect_method_labels` | ~17s | 与 `_find_duplicate_label_defs` 合并要改调用结构（一个在变换前、一个在写盘前） |

估算剩余空间：46s → 约 35s，但要动变换核心。**不值得**：
完整流水线里 dex2c 单独 20s、回编+加壳更久，anti-diff 已不是瓶颈。

### 为什么不能简单"换语言"

anti-diff 的每个变换都依赖**行间状态**（当前在哪个方法里、这个方法的
寄存器映射、wide 对成员）。用 C/Rust 重写要重新实现这套状态机，
而收益（约 2 分钟 → 20 秒）在完整流水线（含 dex2c 20s + 回编 + 加壳）
里不是瓶颈。**先做上面的 1~3 项（纯 Python 的局部优化），风险最低。**

