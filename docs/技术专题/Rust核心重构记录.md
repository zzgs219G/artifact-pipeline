# 消费方 Rust 核心重构记录

> 从原 Rust 重构待办（已删除，见 git 历史）剥离的判据 / 已完成核心 / 构建缓存四坑；未完成项已并入 `docs/待办.md`。

---

## 0. 判据：什么值得搬、什么不值得

沿用 noxlock 那条：**按字节解析二进制、偏移错一格会「静默产出错误产物」**的代码才值得。

| 值得 | 不值得 |
|---|---|
| 解析/改写 ELF、AXML、ZIP 字段 | 调工具、拼参数、日志（`protect.sh` 4108 行 shell） |
| 算 `sh_offset` / `p_filesz` / chunk size 这类偏移 | smali 文本改写（`anti-diff.py`） |
| 「多写 4 字节就毁整份文件」的写操作 | HTTP 调网关（`trigger_build.py`） |
| 已有「踩过坑」记录的地方 | 测试（要能改得快，Python 更合适） |

**不为了「Rust 更快」而搬** —— 实测 RC4 300KB 只要 0.06s（nox 侧实测），
性能不是理由。理由是**类型能挡掉「偏移/地址混用」那类 bug**。

---

## ① 第一优先：`scripts/repack/inject-needed.py`（1483 行）—— ✅ 已完成（2026-12-19）

> **已落地（2026-12-19）**：`scripts/repack/injectneeded/`（Rust crate）+ `injectneeded.py`（ctypes）+ `build-injectneeded.sh`。
> 测试数 64 → 69（新增 T16a–T16e：Rust↔Python 逐字节对拍 + 按字段名写 + 越界必抛）。
> 下面保留原始分析（判据/为什么）—— 作为「为什么做这个」的记录。


**给已编好的 `.so` 追加 `DT_NEEDED`** —— 第②层 so 加载兜底（dex 里不出现
`loadLibrary("nc")`，靠 linker 把 `libnc.so` 带起）。

### 为什么它第一

它不只**读** ELF，还**原地改写**：改 `p_filesz` / `p_memsz` / `p_align`，
写新 `PT_LOAD`，改 `.dynamic` / 段头，修指向 BSS 的 `adrp` 与重定位。
**6 条教训全是「偏移算错 → 真机 SIGSEGV 或静默失效」**（
`docs/变更历史/01-架构演进-2026-11.md:20`）：

| 教训 | 后果 |
|---|---|
| `p_memsz` 用 `max(msz,fsz)` 把 BSS 吃掉了 | 真机 SIGSEGV |
| 新数据压住 BSS 虚拟地址 | 真机 SIGSEGV |
| 段名被抹掉时 `.dynamic` 段头不同步 | linker 报 invalid offset |
| **BSS 位移跨页 → `.text` 里 `adrp` 失效** | 位移 ≥ 4096 必崩，且 `adrp` 是指令立即数，改不了 |
| `p_align` 只写 8 字节，覆盖下一个程序头槽 | 毁掉 `.eh_frame`（`195a322`） |
| 「拒绝注入」被当失败 | 整条流水线被 `set -e` 杀掉 |

### 换成 Rust 的收益

| 现在的风险 | Rust 侧怎么挡 |
|---|---|
| 文件偏移与虚拟地址都是 Python `int`，混用只能靠注释 | `FileOff(u64)` / `VirtAddr(u64)` / `ByteLen(u64)` 三个 newtype **互不可赋** |
| 15 处 `d[a:b]` 切片沉默短读（越界不报错） | 有界 `read(off, len) -> Result` |
| `p_vaddr + p_filesz` 算出来的地址被当文件偏移用（历史上踩过） | 类型不同 → **编译不过** |

### 现状与判据

- 已有安全网：`scripts/repack/tests/test_inject_needed.py`（**89 断言**）。
- 做法照 noxlock：**Rust 核心 + Python 薄壳 + 缺 `.so` 自动回落纯 Python**；
  新增断言「Rust↔Python 逐字节对拍 + 缺 .so 时 skip 并明示原因」。
- **不动**：注入策略（S1 复用已有字符串 / S2 原地空隙 / S3 追加文件尾 /
  S5 小位移 / S6 新 PT_LOAD）—— 只搬「解析/写 ELF 的结构层」。

---

## ② 第二优先：`scripts/uncheck/axml_edit.py`（861 行）—— ✅ 已完成（2026-12-19）

> **已落地（2026-12-19）**：`scripts/uncheck/axmlcore/`（Rust crate）+ `axmlcore.py`（ctypes）+
> `build-axmlcore.sh`。断言 +4（T16a–T16d：set_app_name / add_provider / 池 serialize /
> 条数 —— 全是 Rust↔Python 逐字节对拍）。
> 下面保留原始分析（判据 / 为什么）—— 作为「为什么做这个」的记录。


**改二进制 AndroidManifest** —— 字符串池扩容 + 偏移重算 + 属性数组插入
（给 `<application>` 加/改 `android:name`，或 `add_provider`）。

### 为什么它第二

同族风险，且已有**静默失效**的实例：

- `d49ed4d`「provider 属性必须按 resourceId 升序 —— **否则系统静默丢弃**整个 provider」
- 字符串池 `stringsStart` 要 +4B、后续 chunk 整体后移、`offsets` 相对值不能乱
  （「多写 4 字节就毁整份 manifest」）

### 现状

- 已有测试 `scripts/uncheck/tests/test-axml.py`（420 行）。
- 10 处切片；`StringPool` 类 97→225 行是主要解析面。
- **可以先只搬 `StringPool` 的解析 + 写入**，不必一次搬完整文件。

---

## ③ 第三优先：ZIP 层（`scripts/lib/zip-format.py` 202 行 + `uncheck/zip-reuse.py` 401 行）—— ✅ 已完成（2026-12-19）

> **已落地（2026-12-19）**：`scripts/lib/zipformat/`（Rust crate）+ `zipformat_core.py`（ctypes）+
> `build-zipformat.sh`。断言 +6（T11a–T11f）。**注意**：只搬了 `zip-format.py`（共享底层）；
> `uncheck/zip-reuse.py` 的业务（哪些条目共享、偏移怎么算）**仍在 Python** ——
> 那是各自上游 ZIP 结构不同的业务判断（本文件 §③ 自己也写了「分享业务不合并」）。


`find_eocd` / `read_eocd_summary` / `iter_central_directory` / `build_lfh` /
`build_cd` —— 解析 ZIP 中央目录、算偏移、造 LFH/CD。

### 为什么第三

- 规模小（~600 行），收益小一档。
- 但它是 ①② 的**基础设施**（`inject-needed` 与 `axml_edit` 都走它）。
- 有实例：`b041364`「origin.apk header 补齐 4096 —— 修 `resources.arsc` 4 字节对齐」。

### 现状

- 已有测试 `scripts/lib/tests/test_zip_format.py`（225 行）。
- 14 处切片。

---

## 4. 明确不做

| 什么 | 为什么 |
|---|---|
| `scripts/pipelines/protect.sh`（4108 行 shell） | 调工具/拼参数/日志，没有字节解析 |
| `scripts/anti-diff/anti-diff.py`（1810 行） | smali **文本**改写，不是二进制 |
| `scripts/string-enc/encrypt-strings.py`（2663 行） | dex/smali 改写；性能也不是瓶颈 |
| `scripts/trigger_build.py`（1371 行） | HTTP 调网关 |
| 任何 `*/tests/*` | 测试要能改得快，Python 更合适 |

---

## 5. 要做的话，流程是什么

参照 nox 侧 v0.9.98（2026-12-19）那次的完整链路，**别只搬一半**：

1. 新建 crate（如在 `scripts/lib/noxlock_rs/` 或 `scripts/repack/` 下），
   `Cargo.toml` 只拉必要依赖（**不要 pyo3** —— 要 `Python.h`、产物绑 Python 版本）。
2. C ABI（`#[no_mangle] pub unsafe extern "C" fn ...`）。
3. Python 侧 ctypes 包装：`BACKEND`（`rust`/`python`）+ `ENABLED` 两个标志
   （⚠️ 缺 `.so` 时模块**仍能 import**，所以判据必须是 `ENABLED` 而不是 `is not None`）。
4. **⚠️ 每个 C ABI 函数必须设 `argtypes` / `restype`** —— 不设时 Python int 按
   `c_int`(4B) 传，x86_64 第 7 个起走栈槽会读成垃圾（nox 侧 2026-12-19 CI 踩过）。
5. 产物名**不能与 `.py` 同名**（`foo.so` 与 `foo.py` 同名 → Python import 会先中 `.so`）。
6. 产物 `.so` 是**构建期工具**：`lib<name>.so` 不去 Android ABI 目录，不进 APK。
7. 断言：Rust↔Python 逐字节一致 + 有界解析拒绝坏输入 + `argtypes` 全覆盖。
   反向验证（改坏必须红）。
8. 打包：`make-zip-*.sh` 带上 `.so`（有就带）；`release.yml` 加一步
   `cargo build --release --locked`（ubuntu-latest 自带 Rust）。
9. 文档：版本记录 + AGENTS + 本文件（做完把对应条目划掉）。

---

## 5b. 怎么知道有没有效果（2026-12-19 用户问）

⚠️ **「结果对不对」看不出差别** —— Rust 与纯 Python 逐字节一致（那是刻意的）。
所以「有没有效果」问的是**哪条路径在跑** = 看 `BACKEND`：

```bash
python3 scripts/dev/rust-status.py          # 一条命令，3/3 走 Rust 才算齐
python3 scripts/dev/rust-status.py --json   # 机器可读
python3 scripts/dev/rust-status.py --quiet  # 只一行 rust/fallback + 退出码
```

| 判据 | 说明 |
|---|---|
| `BACKEND == 'rust'` | 走 Rust（有界解析 + `FileOff`/`VirtAddr` newtype + 按字段名写） |
| `BACKEND == 'python'` | 回落纯 Python（结果一样，只是没那层保护） |

**还有两处要看**：

1. **CI 的 test job** → 三个 `编译 <name>` step 是否 `success` + 对应 T16/T11
   断言是否绿（`gh api repos/.../actions/runs/<id>/jobs -q
   '.jobs[0].steps[]|"\(.conclusion) \(.name)"'`）。缺 `.so` 时那条断言
   会 **skip 并念出原因**（不是假绿 —— 见 `AGENTS.md` §3 的 skip 纪律）。
2. **CI 的 protect job（真出包）** → 2026-12-19 之前**没编**这三个 Rust 核心
   （只在 test job 编了）→ 出包走的是纯 Python。**已补**（protect job 的
   工具链准备之后加了同一段编译）。

⚠️ **本地有 .so ≠ CI 也有**：本地编出来的 `.so` 不进 git（`.gitignore`），
   CI 上要靠 `build-*.sh` 现场编。

## 6. 边界（如实）

- **体积代价**：nox 侧实测 `libnoxlock.so` 370,144 B（压缩后 ~190KB），
  让 nox 的**构建期 zip** 从 846KB 涨到 1.05MB（+24%）。
  **APK 不变**（APK 里只有 `libnox.a`）。
  消费方同样：`.so` 只进 `tools/nox.zip` 这类**构建工具包**，不进 APK。
- **Rust 是可选依赖**：没有 `cargo` 也能开发/测试（自动回落纯 Python，
  结果逐字节一致）。
- **CI 的 ubuntu-latest 自带 Rust 1.100.x**；本地 Termux 需自己装。
- **进度（2026-12-19）**：① ✅、② ✅、③ ✅ 全做完。

---

## 7. 下一轮候选（2026-12-19 立，待审 → ①② 已执行）

①②③ 已落地后的下一轮候选清单、第 0 步验证纪律、审核闸门见本文 **§9**
（2026-12-21 从独立文件 `Rust重构-下轮候选-待审.md` 并进来）。
**下一任 AI 必须先审核 §9 再动手**——尤其「第 0 步：先验证已有的 3 个」
未完成前，不新增第 4 个 crate。

**2026-12-19 晚执行结果**（提交 `a8a8a77`）：

| 候选 | 状态 | 断言 |
|---|---|---|
| ① `axml-read.py` → 复用 axmlcore | ✅ 已做 | `test_axml_read.py` 24 → **29**（+T17a–e 对拍） |
| ② `keep-sig-block.py` → zip_format | ✅ 已做 | `test-keep-sig-block.py` 7 → **10**（+T7 假 EOCD / T7b / T8 对拍） |
| ③ `lib-dex.py` → 新写 crate | ⬜ 未做（要新样板） | — |
| ④ `apk-signing.py` | ⛔ 冻结模块，**需用户当次点名** | — |

**① 执行时发现的一处语义分歧（差点接错，记下来）**：
`axml-read` 的 `attrs[3]` 是**真正的 dataType**（0x12=BOOLEAN），而
`axml_edit`/Rust 的 `vtype` 是 `data[p+12]`＝`Res_value.size`（**恒 8**）——
样本 apk 70 个元素里 **61 个不一致**。接错列 `set_boolean_attr` 会把所有属性
判成「类型异常」。做法：Rust `axn_read_attrs` **加一列 dtype**（6 u64/项，
来自 `data[p+15]`），Python 加 `axmlcore.read_attrs_full()`；`read_attrs()`
原样不动（5 元组，`axml_edit` 不受影响）。
另：`iter_chunks(strict=False)` **仍走纯 Python**（Rust 的 `axn_iter_chunks`
是「全解析成 Vec，任一坏就整体 Err」；strict=False 要「边给边停」）。

② 只接**公共 ZIP 解析层**（`find_eocd` / `read_eocd_summary`）；签名块 magic /
幂等判定 / 32 位边界业务仍在 Python，不与 `uncheck/run.py` 的
`_extract_sig_block` 跨线合并（AGENTS §4）。原来两处
`data.rfind(b"PK\x05\x06")` 会被 **comment 里的假 EOCD 签名**骗到。

---

## 7b. Rust 核心的构建缓存（2026-12-20 补，实测数据）

**结论：CI 上三个 Rust 核心的编译 8.0 s → 约 0.25 s（命中时）。**

机制（`build-*.sh` 里）：算 `stamp` = sha256( `src/` 下**全部文件**排序 +
`Cargo.toml` + `Cargo.lock` + `rustc --version` + **脚本自身** )；`.so` 存在且
stamp 相等 → 打印「缓存命中」并 `exit 0`。CI 的 `actions/cache` 缓存
`target/` + 三个 `.so` + 三个 `.so.stamp`，key 带**源码+构建脚本**的 hash。

### ⚠️ 这一路踩的四个坑（都实测过，别重犯）

| # | 坑 | 现象/后果 |
|---|---|---|
| 1 | `actions/cache` 恢复的 `target/` **mtime 比刚 checkout 的源码旧** | cargo 判「源码更新了」→ 重编（缓存 restored 也白做）：CI 实测 7.57+0.30+0.13 = **8.0 s** |
| 2 | 想用 `touch target` 改 mtime 来修 | **源码真改过时也跳过重编**（实测：改 `src/lib.rs` + touch → `Finished 0.01s`，产出**旧 .so**）→ **危险，已否掉**。判据必须看内容，不是 mtime |
| 3 | `actions/cache` 的 key **一旦写入就不可变** | key 不变 → 不存新内容 → 恢复的还是旧那份（path 里还没 `.so`）→ 哈希命中永不生效（实测 run 50490823200 仍编 3.24 s） |
| 4 | stamp 只算 `src/lib.rs` | **新增 `src/*.rs` 不进哈希** → 仍命中 → 编出旧 .so（实测：`echo … > src/extra.rs` 后仍「缓存命中」） |

现在的哈希覆盖：`find src -type f`（含子目录）+ `Cargo.toml` + `Cargo.lock`
+ `rustc --version` + `$SELF`（脚本自身；⚠️ 必须用**绝对路径** ——
`cd "$CRATE"` 之后 `$0` 是相对路径，`cat "$0"` 找不到）。

### 反向验证（缺一不可，都做过）

改 `src/lib.rs` / `Cargo.toml` / `build-*.sh` 自身 / 新增 `src/extra.rs`
→ **都必须重编**；还原后命中。

### CI 耗时参考（2026-12-20 实测，记数字给"还值不值得再优化"）

`test` job ≈ 98 s，前几名：文档断言数 16 s · uncheck 端到端 12 s ·
so-lock 52 项 11 s · 编译 injectneeded 9 s（**cache 未命中那次；命中 0.3 s**）·
准备工具链 9 s · …
`protect` job ≈ 73 s：**模块编排 25 s**（真干活）· 准备工具链 10 s（现 7 s）·
安装 build-tools 10 s · 编译 Rust 核心 **8 s → 0.25 s** · 上传 R2 5 s。

**已判定「不建议再动」**：pip 解包安装 ~3.4 s（缓存只省下载）·
文档断言数 16 s（它是在**审文档**，跳过就假绿）。剩下的大头
（模块编排 25 s、端到端测试 12/11/6 s）是实质工作。

**2026-12-21 又省了两处（已上 CI 实测）**：
- **安装 build-tools**：原来无条件调 `setup-android`（~5 s），而 GitHub
  ubuntu-24.04 镜像**已经预装** build-tools 34.0.0（`ANDROID_HOME=/usr/local/lib/android/sdk`）。
  现在先查预装 → 命中就跳过（实测：该 step `skipped`）。
- **让裸 clang 指向 NDK**（setup-toolchain 里）：只给宿主端测试用。
  合并后出包 job 传 `host-cc: 'false'` → 实测 `duration_ms=0`（跳过）。
  对比 test job 同一 step 仍然跑、**3.9 s** —— 出包 job 省的就是这个。
  判据：全仓 grep 裸 clang（排除 tests/）→ 0 处。
- **python 依赖**（同日第三处）：缓存 `~/.local/lib/python*/site-packages`
  （不是 `~/.cache/pip` 的下载缓存 —— 下载本来就是 0，那 2.5 s 是白花）
  + 先试 `import` 能过就跳过 pip。
  **实测**：`安装 python 依赖` **4101 ms → 221 ms**；`缓存 pip 下载` 2.5 s
  变成 `恢复 site-packages` 1.45 s；**「准备工具链」8 s → 3 s**。
  ⚠️ key 带 python major.minor（换版后不能拿旧 wheel）；path 用 `python*` 通配符。
- **结果**：protect job 55 s → **44 s**；整个 run 127 s → **110 s**。
  剩下 3 s 里 1.45 s 是恢复缓存本身（8 MB 解包），其余全是百毫秒级小步。

---

---

## 8. 2026-12-27 第 0 步闸门验证 & 后续 Rust 化审计结论

### 第 0 步闸门：✅ 通过

| 判据 | 证据 |
|---|---|
| 三个核心现场编译 | 本机 `cargo 1.100.1`，`bash scripts/{lib/build-zipformat.sh,uncheck/build-axmlcore.sh,repack/build-injectneeded.sh}` 全部成功 |
| 3/3 真的走 Rust | `python3 scripts/dev/rust-status.py` → 3/3 ✅（`BACKEND == 'rust'`） |
| 三组对拍真的跑、不是 skip | `test_inject_needed.py` 74/0（T16a–e）、`test_zip_format.py` 54/0（T11a–f）、`test-axml.py <真实 manifest>` 全过（T16a–d），输出无「⏭️ 跳过」 |
| CI step 级结论 | GitHub run `51977192849`：三个「编译 …（Rust 核心）」step 全 `success`；日志中 T16a/T16b/T11a 等真实打印（非 skipped） |
| 反向验证（必须红过） | ① `zipformat::find_eocd` 返回值 +1 → `test_zip_format.py` rc=1；② `axn_pool_count` +1 → `test-axml.py` T16d「144 vs 143」失败、`test_axml_read.py` rc=1；③ `noxin_needed_list` 少写一条 → `test_inject_needed.py` 60 通过 / 14 失败。三处 `git checkout` 还原重编后均恢复全绿 |

### 后续 Rust 化判断：没有"必须做"的项

- **已覆盖**：ZIP（zipformat）、AXML（axmlcore）、ELF（injectneeded）底层解析与有界读写。
- **明确不做**：`dexcore`（`lib-dex.py`，新增第二份实现且毫秒级无速度收益）、ELF 注入策略搬 Rust（已有 89 断言，写坏产物风险）、`apk-signing.py`（冻结跨语言契约，每包只解析 2~3 次）、Java dexlib2 热路径重写（大工程高风险，除非 anti-diff 成瓶颈）。
- 剩余唯一可选清理：`axmlcore.py` 的 `_buf(data)` 每元素重复整块拷贝（R2，见 `docs/待办.md` §2），只影响 ms 级解析、属代码卫生。
- 原则：**不为重构而重构；同一份逻辑不重复写两套**（继续保留 Rust 核心 + 缺 `.so` 时 Python 回落是刻意的健壮性设计，不新增第 4 套样板，除非有明确收益）。

---

## 2026-12-27 追加：第 4 个 Rust 核心 `antidiff`（anti-diff 字节层热路径）

用户点名评估「Java dexlib2 热路径改 Rust」（原候选 C）后落地：
- 位置 `scripts/anti-diff/antidiff/`（纯 std），`build-antidiff.sh` 编成 **host 可执行文件** `scripts/anti-diff/rust-antidiff`（不是 `.so`；Python 用 subprocess 调）。
- 不重建 DexPool：池子表/字符串/注解原样保留，只重写 `code_item`/`class_data` + `map_list`/SHA-1/Adler32；做同套 C0/D/F/E/C+。
- 97MB 包 anti-diff **75s → 3–4s**（整条 protect 129.6s→61s）；强度 `normdiff` 65.68% vs Java 65.67%；覆盖 6 包 49 dex（035/037/038）+97MB 22 dex 结构/分支/payload 0 错，真机启动无闪退。
- `anti-diff-dex.py` 默认优先 Rust；无二进制/不支持版本/结构/失败自动回落 Java 桥（并修了 Java 桥 invoke 宽参数接收者偏移 bug + 原子写防二次变换）。
- `scripts/dev/rust-status.py` 已纳入第 4 个核心（现 4/4 才算齐）。
- 质量整改：原本单文件 `main.rs` 拆为 `lib.rs`（公开 API + `catch_unwind`）/ `dex.rs`（解析、段重排、偏移修补）/ `transform.rs`（C0/D/F/E/C+）/ `insn.rs` / `util.rs` / `opcode_table.rs` / `main.rs`（仅 CLI + 原子目录写）；`#![forbid(unsafe_code)]`，CLI 去 `expect/unwrap`，panic 转 `Err` 供 Java 回落；新增 16 条 Rust 测试（含 476B 最小 dex 夹具、截断/随机变异不崩、版本拒绝、幂等、payload 对齐、invoke 宽参数锁），`cargo clippy --all-targets -- -D warnings` 全绿。
