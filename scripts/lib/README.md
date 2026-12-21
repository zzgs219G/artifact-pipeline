# scripts/lib — 公共模块（被多处 import / source）

> ⚠️ **这个目录里放了两类不同的东西**（2026-12-21 用户指出后如实记录）。
> 它们**不是一回事**，只是历史原因住在同一个目录。读下面两张表就知道谁是谁。
>
> 最后核对：2026-12-21。

---

## ⚠️ 写注入器 / 改 smali 之前：先在这张表里找「有没有现成的」

> **你正在手写的那段逻辑，很可能这里已经有了。**
> 搜一下你要做的事 → 如果命中，**import 它，别自己写一份**。
> （2026-12-21 实测：`inject-javacheck.py` 与 `uncheck/inject.py` 各写了
>  一份 `.method` 头解析 / `.locals` 正则 / 参数槽计数，而它们在这表里 ——
>  只是没人告诉它们。）

| 我要做的事 | 用这个 | 不要自己写 |
|---|---|---|
| 解析 `.method` 头（名字 / 修饰符 / static / native / 签名） | `lib-smali.parse_method_header(line)` → dict | `re.match(r'\.method…')` |
| 找 `.registers N` / `.locals N` 那一行 | `lib-smali.find_regs_line(lines, start)` | `re.match(r'^\.locals\s+(\d+)')` |
| 数参数占多少寄存器槽（J/D 占 2，this 占 1） | `lib-smali-params.count_param_slots(sig)` | 自己写 `_param_words` / `_count_param_regs` |
| 找方法体的行范围（`.method` → `.end method`） | `lib-smali.method_body_range(text, hdr)` | 手写循环找 `.end method` |
| **改 `.locals N` 的数字**（如 0→4 让 v0..v3 可用） | `lib-smali.bump_locals(line, 4)` → `(新行, 是否改)`；或 `set_regs_n(line, n)` | `re.sub(r'^\s*\.locals\s+\d+', …)` |
| 枚举一个 smali 文件里的所有方法 | `lib-smali.iter_methods(text)` | 手写 `for` + `startswith('.method')` |
| 找某个类的 `.smali` 文件（含多 dex 目录） | `apk-common.find_smali_file(dir, desc)` | 遍历 `smali*/` 目录 |
| 枚举全部 smali 目录 / 目录名 ↔ dex 名 | `apk-common.iter_smali_dirs` / `smali_dir_to_dex_name` | `SMALI_DIR_RE` 副本 |
| 判断某个类定义在哪个 dex | `lib-dex.classes_of` / `find_class_dex` | 字符串池搜 |
| **注入类该放进哪个 dex**（是否复用本轮自建的） | `lib-dex.inject_dex_with_room(dir, need)` + `write_inject_marker` | 自己 `len(dexes)+1` / 硬编码 `classes2.dex` |
| **把一个 dex 的类并进另一个** | `dexbytes.MergeSmallDex`（java -cp smali-dexlib2.jar） | 自己拼 dex 字节 |
| dex header 的各类计数 | `lib-dex.header_counts` | `struct.unpack_from('<I', d, 0x58)` |
| 读 dex 字符串池 / 查串在不在 | `lib-dex.strings_of` / `has_string` | 自己解 ULEB128 |
| 解二进制 AXML（chunk / 字符串池 / 元素） | `axml-read.iter_chunks` / `read_string_pool` | `struct.unpack` |
| 解析 AndroidManifest | `manifest.parse` / `parse_text` | 自己写 AXML 解析 |
| **二进制 AXML → 文本**（不要用 androguard 的 `AXMLPrinter`） | `manifest.axml_to_text(raw)` （纯 stdlib；androguard 版要 lxml） | `from androguard...AXMLPrinter` |
| 解析 APK Signing Block / 取证书 DER | `apk-signing.extract_apk_cert` | `struct.unpack` |
| 定位 ZIP 的 EOCD（**含 comment 里假签名**） | `zip-format.find_eocd` | `data.rfind(b'PK\x05\x06')` |
| 按路径 import 一个带连字符的脚本 | `loader.import_by_path` / `import_by_relpath` | `importlib` 三行 |
| 挑 host 编译器（CI 裸 clang 编的是 ARM） | `shell: host-cc.sh` 的 `nc_pick_host_cc` | `command -v clang` |
| 写 Android.mk | `shell: lib-ndk.sh` 的 `ndk_write_mk` | `cat > Application.mk` |
| 调 apktool 解包 / 回编 | `shell: lib-repack.sh` 的 `repack_unpack` / `repack_build` | `java -jar apktool.jar` |
| 日志 / 路径规范化 / `finish_apk` | `shell: common.sh` | 自己写 `log_info` |
| 给一段流程**记耗时**、出耗时表 | `shell: common.sh` 的 `log_mark <段名>` / `log_timing_summary`（`log_step` 会自动打点） | 自己 `date +%s` 前后相减、自己拼 Markdown 表 |

**怎么判断该不该自己写**（`../AGENTS.md` §2.9 的判据）：
**换一个调用方，答案是否完全一样？** 一样 → 用现存库。
**不确定有没有** → `grep -rn "<关键词>" scripts/lib/ scripts/lib/*.py`，
或查上面这张表。**别先写再问**。

⚠️ 例外：**有理由的**不同实现要写注释说明为什么（例：
`encrypt-strings.py:2141` 的正则**刻意不**走 `lib-smali.REGS_RE`，
因为要匹配的形态与 `.locals N` 整行锚定不同）。

---

## A 类：APK / DEX 解析读写（一整套，同一件事的不同层）

**「APK 这种文件格式怎么读、怎么改」的全部底层能力。**

| 文件 | 管什么 | 谁用 |
|---|---|---|
| `apk-common.py` | APK **解包目录**操作：`SMALI_DIR_RE` / `iter_smali_dirs` / `smali_dir_to_dex_name` / `find_smali_file` / `install_smali_class` / `read_manifest_text` | 所有注入器 |
| `lib-dex.py` | **DEX 二进制**读取：`header_counts` / `strings_of` / `has_string` / `classes_of` / `superclass_of` / `next_dex_index` / `next_dex_name` / `inject_dex_with_room` / `read_inject_marker` / `write_inject_marker` | `dex-capacity` / `dex-rebalance` / `protect.sh` / `inject-dex-bytes` |
| `lib-smali.py` | **smali 文本**原语：方法头解析 / 方法体切分 / 寄存器行 / `.method` 边界 | 注入器 / anti-diff / stringenc |
| `lib-smali-params.py` | smali 参数槽计数（`count_param_slots` / `max_param_index`） | anti-diff / stringenc |
| `manifest.py` | **AndroidManifest** 解析（纯 stdlib 兜底 + androguard 对拍） | 注入器 / uncheck |
| `axml-read.py` | **二进制 AXML 读取**：`iter_chunks` / `read_string_pool` / `iter_start_elements` / `set_boolean_attr` | 注入器 / 检查 |
| `apk-signing.py` | **APK Signing Block** 解析：v2/v3 → 证书 DER | `extract-cert-fp.py` / uncheck |
| `zip-format.py` | **ZIP 格式**底层：EOCD 定位（含 comment 里假签名）/ 中央目录 / LFH / CD 序列化 | `keep-sig-block.py` / `zip-reuse.py` |
| `zipformat_core.py` | ↑ 的 **Rust 核心**（ctypes 薄壳；无 `.so` 回落纯 Python） | `zip-format.py` |
| `zipformat/` + `build-zipformat.sh` | ↑ 的 Rust crate 与它的构建脚本 | — |

**判据**：问「这是**文件格式**的知识吗？」是 → A 类。
读错 = 结论错（能测出）；改写错 = 产物坏（装机才发现）—— 所以
**改写**（`axml_edit.py` / `uncheck/` 那套）**不在**这里，留在原型模块
（见 `../AGENTS.md` §2.9）。

## B 类：不是 APK 领域（语言层 / shell 流水线）

**和「APK 怎么解析」毫无关系**，换任何 Python/Shell 项目都能用。

| 文件 | 管什么 | 备注 |
|---|---|---|
| `lib-loader.py` | **Python 按文件路径 import 模块**（本仓库脚本名带连字符，`import inject-loadlib` 是语法错）；统一 fail-fast | 纯语言层工具 |
| `common.sh` | shell 流水线库：日志 / `normalize_path` / `ensure_nox` / `ensure_dex2c` / `module_cd_run` / `finish_apk` / **分段耗时 `log_mark` + `log_timing_summary`**（2026-12-22，见 `docs/流程文档.md` §3.17） | 被 `protect.sh` `source` |
| `lib-ndk.sh` | `ndk_write_mk`（**唯一** mk 模板）/ `ndk_build` | 同上 |
| `lib-repack.sh` | `repack_unpack` / `repack_build` / `repack_install_so`（apktool 解包/回编的 shell 封装） | 同上（**这一份其实偏 A 类**，属 APK 领域） |
| `host-cc.sh` | 挑「能在本机执行产物」的编译器（CI 裸 clang 会转发到 NDK aarch64） | 纯构建环境 |
| `build-zipformat.sh` | 编 `libzipformat.so`（源码哈希 stamp 缓存） | 属 A 类的构建 |

**判据**：换一个项目还要不要它？要 → B 类。

---

## 统一入口（`from scripts.lib import ...`）

`__init__.py` 的 `_ALIASES` 表把别名映到文件名（因为文件名带连字符不能
直接 import）：

```python
import os, sys
sys.path.insert(0, <仓库根>)
from scripts.lib import dex, apk, smali, manifest    # ← 这样就行
```

| 别名 | 文件 | 别名 | 文件 |
|---|---|---|---|
| `dex` | `lib-dex.py` | `apk` | `apk-common.py` |
| `smali` | `lib-smali.py` | `axml_read` | `axml-read.py` |
| `smali_params` | `lib-smali-params.py` | `zip_format` | `zip-format.py` |
| `manifest` | `manifest.py` | `apk_signing` | `apk-signing.py` |
| `loader` | `lib-loader.py` | | |

**新增公共模块**：在 `__init__.py` 的 `_ALIASES` 加一行即可（消费者不用改）。

---

## ⚠️ 已知问题：这个目录的名字取不准

用户 2026-12-21 指出：名义上是「公共库」（什么都能放），实际内容是
**「APK 解析一整套」+ 两个语言层工具** → 名字既不能说「APK 解析库」
（里面还有 shell 和 Python 加载器），也不能说「通用工具库」
（里面全是 APK/DEX 的东西）。

**现状**：本轮只**写了这份 README 把 A/B 分开**，**没有挪文件** ——
挪要改 **188 处代码引用 + 95 处文档引用**（实测 grep），风险不对等。

**候选做法**（记在 `../docs/待办.md` §0）：
- 小：只把 4 个 `.sh` 挪到 `scripts/lib/shell/`（`common.sh` 17 /
  `lib-ndk.sh` 9 / `lib-repack.sh` 4 / `host-cc.sh` 11 处路径引用）
- 大：分三个目录（`apk/` `pyutil/` `shell/`），改 188 处

## 测试

`scripts/lib/tests/`：`test_lib_dex.py` / `test_apk_common.py` /
`test_apk_signing.py` / `test_axml_read.py` / `test_manifest.py` /
`test_zip_format.py` / `test_lib_smali.py` / `test_lib_package.py`
（`__init__.py` 的别名契约）/ `test-smali-params.sh` / `test-so-lock.sh`。
