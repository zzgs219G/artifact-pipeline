# Rust 重构下一轮候选（待审提案）

> **状态：** 提案。**2026-12-19 晚：第 0 步已通过，候选 ①② 已执行**
> （提交 `a8a8a77`，详见 `docs/Rust重构待办.md` §7 的表格）。
> 候选 ③ 仍未做（要新写 crate）；**候选 ④ 仍需用户当次明确点名**（冻结模块）。
>
> 立档日期：2026-12-19。前情见 `docs/Rust重构待办.md`（①②③ 已落地）。

---

## 0. 先纠正一个认知：GitHub 上会现场编译，回落只发生在没有 cargo 的本地

`.so` 是构建期产物，**不进 git**（`.gitignore`）。所以任何新 checkout——本地机器和 GitHub
runner 一样——一开始都没有 `.so`。差别在于**谁来编**：

| 场景 | 有没有 cargo | 行为 |
|---|---|---|
| GitHub Actions（`.github/workflows/protect-modules.yml`） | ubuntu-latest 自带 | test job 与 protect job **都有**「编译 Rust 核心」步骤，现场跑三条 `build-*.sh` |
| 当前 NPC 工作区 `/workspace` | 没有（`command -v cargo` 为空） | 三个 `.so` 编不出 → `python3 scripts/dev/rust-status.py` 报 0/3 → 全走 Python 回落 |
| 开发机本地 | 取决于是否装了 rustup | 没装就得手动跑三条 `build-*.sh`，否则回落 |

所以上一轮说的「全在走 Python 回落」**只描述当前这个工作区**，不是 GitHub 构建。
用户说的「在 GitHub 上没有 so 应该现场编译」是对的——workflow 里确实有这一步。

### 但 CI 这条链还有两个必须说清的洞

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

## 第 0 步：先验证已有的 3 个（任何新候选开工前必须完成）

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

## 候选清单（按性价比排，判据沿用 AGENTS.md §0：字节解析、偏移错一格会静默毁产物）

### ① `scripts/lib/axml-read.py`（297 行）→ 接现成的 axmlcore ⭐ 零新增 Rust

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

### ② `scripts/repack/keep-sig-block.py`（112 行）→ 接现成的 zipformat ⭐ 零新增 Rust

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

### ③ `scripts/lib/lib-dex.py`（190 行）→ 新写一个小 crate（第 4 个样板）

- **现状**：DEX header 计数 + 字符串池 ULEB128 解析。有真实 bug 历史：曾把 UTF-16
  **字符数**当**字节长度**用。调用方 3 个（`dex-capacity`、`dex-rebalance`、
  `scripts/pipelines/protect.sh`），非冻结模块，规模小。
- **做法**：新建 crate（如 `scripts/lib/dexcore/`），C ABI + ctypes 薄壳 +
  `BACKEND` / `ENABLED`，缺 `.so` 回落。只搬 header 计数与 `strings_of` / `has_string`
  的解析层，业务判断留 Python。UTF-8 / UTF-16 MUTF-8 长度语义必须钉死。
- **判据**：`scripts/lib/tests/test_lib_dex.py` 加 Rust↔Python 对拍（含 2 字节 ULEB128、
  真实 dex 夹具）+ 有界解析拒绝坏输入 + 反向验证；CI 加 build step 与缓存 key
  （跟前三个同一套）。

### ④ `scripts/lib/apk-signing.py`（349 行）— 技术上最值得，但风险最高 ⚠️ 冻结

- APK 签名块嵌套长度前缀解析，是**冻结模块**（AGENTS.md §1.0）。
- 证书 DER 与已发布 so 里的标准答案是**跨语言契约**——指纹差一字节全量失效。
- 按铁律 1：必须**用户当次明确点名** + 全回归绿 + `docs/变更历史/` 留痕。
  没有点名就**只列不碰**，下一任 AI 不得以「提案里写了」为由动手。

---

## 明确不做（沿用 `docs/Rust重构待办.md` §4）

- `scripts/pipelines/protect.sh`（shell，调工具/拼参数/日志）
- `scripts/anti-diff/anti-diff.py`（smali 文本改写）
- `scripts/string-enc/encrypt-strings.py`（dex/smali 改写，性能非瓶颈）
- `scripts/trigger_build.py`（HTTP 调网关）
- 任何测试（要能改得快，Python 更合适）

另外：`zip-reuse.py` / `partial-reuse.py` 虽然还有一堆字节操作，但它们的业务（哪些条目共享、
偏移怎么算）**刻意留在 Python**，理由是各自上游 ZIP 结构不同——这不是遗漏，别顺手搬。

---

## 实施纪律（沿用 `docs/Rust重构待办.md` §5）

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

## 审核闸门（下一任 AI 必读）

- 先读本文件 → 确认「第 0 步」四项全部有证据（不是推断）→ 再选候选开工。
- 开工前在对应 Issue 里说明「第 0 步通过 + 选了哪个候选」，不要静默动手。
- ① ② 是纯接线、零新增 Rust，优先；③ 是新 crate 样板；④ 需要用户明确点名。
- 若第 0 步没通过（CI step 是 skipped、T16/T11 有「⏭️ 跳过」），**先补验证，不做新候选**。
