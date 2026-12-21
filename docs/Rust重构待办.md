# 消费方 Rust 重构待办（2026-12-19 立）

> **一句话**：消费方有 3 块「按字节解析/改写二进制」的代码，和上游 nox 的
> `noxlock`（2026-12-19 已接 Rust）同模。**按收益排，先做 ①，②③ 看 ① 的效果再说。**
>
> 本文只记录「**要不要做、做什么、判据是什么**」。实现方式参照 nox 的 noxlock，
> 细节在 `../nox/AGENTS.md` §1.4 与 `../nox/docs/流程文档.md` §3.4。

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

- 已有安全网：`scripts/repack/tests/test_inject_needed.py`（**634 行**）。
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

## 8. ⚠️ 性能待办：ctypes 的 `_buf(data)` 每次整块拷贝 → Rust 路径反而更慢

**2026-12-19 实测（用户问「改成 rust 速度会更慢吗」→ 量了，答案是是的）**：

14 KB manifest / 70 个元素（`scripts/样本.apk`），关掉/打开 Rust 后端各跑 20 轮：

| 操作 | Rust | 纯 Python | 比 |
|---|---:|---:|---:|
| `iter_chunks` | 0.096 ms | 0.056 ms | 1.7× |
| `read_string_pool` | 0.423 ms | 0.186 ms | 2.3× |
| `iter_start_elements` | 0.593 ms | 0.197 ms | **3.0×** |
| 合计 / 轮 | 0.0213 s / 20 轮 | 0.0103 s / 20 轮 | **2.07×** |

**Rust 慢约 2 倍。** 根因**不是 Rust 算得慢**，是 ctypes 胶水层：

```python
# scripts/uncheck/axmlcore.py（三个核心都有同样的 _buf）
def _buf(b):
    return (ctypes.c_ubyte * n).from_buffer_copy(b)   # ← 每调一次 C 就拷整块 data
```

`axml_read.iter_start_elements` 的 Rust 路径**每个元素调一次 `read_attrs_full`**
→ **70 次 × 14 KB 拷贝**。实测单次拷贝 14 KB = 0.0018 ms，而 C 函数本身
0.003 ms 量级 —— **拷贝比干活还贵**。

（顺带量到：换零拷贝传参 `ctypes.c_char_p(data)`/`from_buffer` 只省 ~15~20%
（0.0033 → 0.0028 ms/次）。**大头不是「拷贝方式」而是「每调一次拷一遍全量」**。）

### 影响面（三个 Rust 核心对照）

| 核心 | 有没有这个问题 |
|---|---|
| `axmlcore`（候选① 接的） | ⚠️ **有**，且在**热路径**（每个元素一次 `_buf(data)`） |
| `zipformat` | ⚠️ 有，但**每个包只调一次**（`read_eocd_summary` / `build_lfh` / `build_cd`）→ 影响可忽略 |
| `injectneeded` | 同上；`Elf` 构造时拷一次后走 `self._b` 缓存 → 影响可忽略 |

### 建议的修法（**未做，等用户决定**）

| 方案 | 做法 | 代价 |
|---|---|---|
| **A（推荐）** | 把 `_buf(data)` **提到循环外**（`iter_start_elements` 循环里只拷一次），Rust 的 `axn_read_attrs` 收同一个指针 | 改 `axml_read.py` + `axmlcore.py` 各 ~5~10 行 |
| B | 三个核心统一换零拷贝传参 | 改所有调用点；要管 buffer 生命周期 |
| C | 不改，接受 2× 慢（理由：Rust 的收益是「有界解析 + newtype 类型保护」，不是速度） | 但这是**每次出包热路径**（每包解析 manifest 一次） |

⚠️ **判据要说清**：Rust 那层的价值**从来不是性能**（`docs` 里也没这么写过），
是"越界是 Result 不是静默短读"。所以 C 也有道理 —— **但要知道自己在选它**。

⚠️ 若做 A：**别写成"性能断言"**（CI 会 flaky）；应断言「`iter_start_elements`
里只构造一次 `_buf(data)`」这类**结构性判据**（比如给 `axmlcore._buf` 加计数，
断言 ==1，再反向验证改回循环内 → 红）。

---

## 9. 下一轮候选（待审提案）

> 2026-12-21 从独立文件 `Rust重构-下轮候选-待审.md` 并入（用户：文档越分越多 →
> 过期越频繁）。原文件里与 §7 重复的状态表已删，其余**内容零改动**。
>
> **状态**：候选 ①② 已执行（见 §7 表）；③ 仍未做（要新写 crate）；
> **④ 仍需用户当次明确点名**（冻结模块）。

### 0. 先纠正一个认知：GitHub 上会现场编译，回落只发生在没有 cargo 的本地

`.so` 是构建期产物，**不进 git**（`.gitignore`）。所以任何新 checkout——本地机器和 GitHub
runner 一样——一开始都没有 `.so`。差别在于**谁来编**：

| 场景 | 有没有 cargo | 行为 |
|---|---|---|
| GitHub Actions（`.github/workflows/protect-modules.yml`） | ubuntu-latest 自带 | test job 与 protect job **都有**「编译 Rust 核心」步骤，现场跑三条 `build-*.sh` |
| 当前 NPC 工作区 `/workspace` | 没有（`command -v cargo` 为空） | 三个 `.so` 编不出 → `python3 scripts/dev/rust-status.py` 报 0/3 → 全走 Python 回落 |
| 开发机本地 | 取决于是否装了 rustup | 没装就得手动跑三条 `build-*.sh`，否则回落 |

所以上一轮说的「全在走 Python 回落」**只描述当前这个工作区**，不是 GitHub 构建。
用户说的「在 GitHub 上没有 so 应该现场编译」是对的——workflow 里确实有这一步。

#### 但 CI 这条链还有两个必须说清的洞

1. test job 的三个编译 step 都带 `if: steps.scope.outputs.code == 'true'`（`dorny/paths-filter`）：
   **只改文档时整批跳过**，GitHub 上依然显示 success。protect job 的编译 step 没有这个
   `if`，但出包只在 `workflow_dispatch` 手动触发时跑。
2. step 内部还有 `if command -v cargo`：没 cargo 就只 `echo` 一行警告然后**正常退出**，
   不红。随后 T16/T11 对拍断言会打印「⏭️ 跳过：lib*.so 未编出（走纯 Python）」并 `exit 0`。

按 AGENTS.md §3「skip 的测试 = 没有这个测试」，**这两层跳过意味着 Rust 那份实现可能
从来没被真正验过**。而且本环境读不到 GitHub Actions 的 step 级结论（CNB build 记录是
NPC 触发的构建，不是 GitHub Actions；GitHub API 返回 404），所以「CI 上真的编出来并跑过
T16/T11」这一条**仍未验证**，不能当成既成事实。

---

### 第 0 步：先验证已有的 3 个（任何新候选开工前必须完成）

判据沿用 `docs/Rust重构待办.md` §5b 和 AGENTS.md §3：看**哪条路径在跑**、看**断言是否真的执行**。

1. **在有 cargo 的机器上各编一次**（本地装 rustup，或直接在 GitHub runner 上）：

   ```bash
   bash scripts/repack/build-injectneeded.sh
   bash scripts/uncheck/build-axmlcore.sh
   bash scripts/lib/build-zipformat.sh
   python3 scripts/dev/rust-status.py        # 必须 3/3 走 Rust，退出码 0
   ```

2. **跑三组对拍断言，确认不是 skip**：

   ```bash
   python3 scripts/repack/tests/test_inject_needed.py     # T16a–T16e
   python3 scripts/uncheck/tests/test-axml.py <真实 manifest>   # T16a–T16d
   python3 scripts/lib/tests/test_zip_format.py           # T11a–T11f
   ```

   输出里只要出现「⏭️ 跳过 T16 / T11」就**不算通过**。真实 manifest 可从
   `scripts/样本.apk` 里取（CI 已用这个方法）。

3. **看 GitHub Actions 的 step 级结论**，不是整体 conclusion：

   ```bash
   gh api repos/zzgs219/artifact-pipeline/actions/runs/<id>/jobs \
     -q '.jobs[].steps[]|select(.name|test("编译|T16|T11|inject-needed|AXML|zip"))|.conclusion+" "+.name'
   ```

   必须是 `success`；`skipped` 或日志里有 `⏭️ 跳过` 都算**没验过**。

4. **反向验证**：故意改坏 Rust 侧一处（例如某个偏移常量），对拍断言必须变红，再还原。
   不改坏一次就不知道对拍是不是真的在比两条实现。

> 这一步不补，新增第四个也只是「代码在仓库里、从没被验过」的同一状态。

---

### 候选清单（按性价比排，判据沿用 AGENTS.md §0：字节解析、偏移错一格会静默毁产物）

#### ① `scripts/lib/axml-read.py`（297 行）→ 接现成的 axmlcore ⭐ 零新增 Rust

- **现状**：`axml-read.py` 自己留了一份纯 Python 的 `iter_chunks` / `read_string_pool` /
  `iter_start_elements`；而 `scripts/uncheck/axmlcore.py` 已有 `StringPool` /
  `iter_chunks` / `read_attrs` / `find_application_element`，`axml_edit.py` 已经在用。
  这是「同构实现两份」，符合 §2.9「换个调用方答案是否一样」的合并判据。
- **做法**：给 `axml-read.py` 加 ctypes 薄壳 + `BACKEND` / `ENABLED`，缺 `.so` 回落现有
  Python 实现。只做**读取**，不改 `axml_edit` 的改写策略（§2.9 第二条边界：读错=结论错、
  改写错=产物坏，风险等级不同，不合并）。
- **特别注意**：`axml-read.iter_chunks` 有 `strict` 参数（True 抛 `AxmlError` / False 静默
  停止），Rust 侧 `axn_iter_chunks` 没有这个语义——必须由 Python 侧包一层转换，不能把
  `strict=False` 的调用方改成 fail-closed。`read_string_pool` 的 UTF-8 双长度前缀与
  UTF-16 双字节长度（实测踩过「UTF-16 字符数当字节长度」的错位）必须逐字节对拍。
  每个 C ABI 函数都要设 `argtypes` / `restype`。
- **判据**：`scripts/lib/tests/test_axml_read.py` 加 Rust↔Python 对拍（用真实 manifest），
  加反向验证（改坏 Rust 侧偏移必须红）。

#### ② `scripts/repack/keep-sig-block.py`（112 行）→ 接现成的 zipformat ⭐ 零新增 Rust

- **现状**：手抄 `struct.unpack_from` 定位 EOCD、读 CD offset、回写 EOCD 的 CD offset；
  grep 确认完全没有引用 `scripts/lib/zip-format.py` / `scripts/lib/zipformat_core.py`。
  后者已有 `find_eocd`（含「comment 里假 EOCD 签名」的正确处理）、`read_eocd_summary`、
  `iter_central_directory`、`build_cd`。
- **做法**：纯接线。用 `find_eocd` 替换 `data.rfind(b"PK\x05\x06")`——朴素 `rfind` 会被
  comment 里的假签名骗到，这是 `zip-format.py` 的历史事故点。这里**不用** `build_cd`：
  它不改中央目录条目，只回写 EOCD 里的 CD offset，别硬套不相关的 API。
- **特别注意**：`scripts/uncheck/run.py` 的 `_extract_sig_block` / `_inject_sig_block` 是
  「两条线刻意不共享代码」的另一实现（AGENTS.md §4）。这里只接**公共 ZIP 解析层**，
  签名块 magic、幂等判定、32 位边界等业务仍留在 Python，不要跨线合并。
- **判据**：`scripts/repack/tests/test-keep-sig-block.py` 加 Rust↔Python 对拍 + 假 EOCD
  签名用例 + 反向验证。

#### ③ `scripts/lib/lib-dex.py`（190 行）→ 新写一个小 crate（第 4 个样板）

- **现状**：DEX header 计数 + 字符串池 ULEB128 解析。有真实 bug 历史：曾把 UTF-16
  **字符数**当**字节长度**用。调用方 3 个（`dex-capacity`、`dex-rebalance`、
  `scripts/pipelines/protect.sh`），非冻结模块，规模小。
- **做法**：新建 crate（如 `scripts/lib/dexcore/`），C ABI + ctypes 薄壳 +
  `BACKEND` / `ENABLED`，缺 `.so` 回落。只搬 header 计数与 `strings_of` / `has_string`
  的解析层，业务判断留 Python。UTF-8 / UTF-16 MUTF-8 长度语义必须钉死。
- **判据**：`scripts/lib/tests/test_lib_dex.py` 加 Rust↔Python 对拍（含 2 字节 ULEB128、
  真实 dex 夹具）+ 有界解析拒绝坏输入 + 反向验证；CI 加 build step 与缓存 key
  （跟前三个同一套）。

#### ④ `scripts/lib/apk-signing.py`（349 行）— 技术上最值得，但风险最高 ⚠️ 冻结

- APK 签名块嵌套长度前缀解析，是**冻结模块**（AGENTS.md §1.0）。
- 证书 DER 与已发布 so 里的标准答案是**跨语言契约**——指纹差一字节全量失效。
- 按铁律 1：必须**用户当次明确点名** + 全回归绿 + `docs/变更历史/` 留痕。
  没有点名就**只列不碰**，下一任 AI 不得以「提案里写了」为由动手。

---

### 明确不做（沿用 `docs/Rust重构待办.md` §4）

- `scripts/pipelines/protect.sh`（shell，调工具/拼参数/日志）
- `scripts/anti-diff/anti-diff.py`（smali 文本改写）
- `scripts/string-enc/encrypt-strings.py`（dex/smali 改写，性能非瓶颈）
- `scripts/trigger_build.py`（HTTP 调网关）
- 任何测试（要能改得快，Python 更合适）

另外：`zip-reuse.py` / `partial-reuse.py` 虽然还有一堆字节操作，但它们的业务（哪些条目共享、
偏移怎么算）**刻意留在 Python**，理由是各自上游 ZIP 结构不同——这不是遗漏，别顺手搬。

---

### 实施纪律（沿用 `docs/Rust重构待办.md` §5）

1. 参照 nox 的 noxlock：Rust crate + Python ctypes 薄壳 + **缺 `.so` 自动回落纯 Python**。
2. C ABI 用 `#[no_mangle] pub unsafe extern "C" fn ...`；**不用 pyo3**（要 `Python.h`、
   产物绑 Python 版本）。
3. Python 侧判据必须是 `ENABLED`（不是 `is not None`）——没 `.so` 时模块仍能 import。
4. **每个 C ABI 函数必须设 `argtypes` / `restype`**（nox 侧踩过：不设时第 7 个起的参数
   走栈槽读成垃圾）。
5. 产物名不能与 `.py` 同名；`.so` 是构建期工具，不进 APK。
6. 每个候选**单独一个 PR**，改完跑 `python3 scripts/actions/tests/test-docs-paths.py`。
7. 反向验证必做：故意改坏生产侧，对拍断言必须红。

---

### 审核闸门（下一任 AI 必读）

- 先读本文件 → 确认「第 0 步」四项全部有证据（不是推断）→ 再选候选开工。
- 开工前在对应 Issue 里说明「第 0 步通过 + 选了哪个候选」，不要静默动手。
- ① ② 是纯接线、零新增 Rust，优先；③ 是新 crate 样板；④ 需要用户明确点名。
- 若第 0 步没通过（CI step 是 skipped、T16/T11 有「⏭️ 跳过」），**先补验证，不做新候选**。
