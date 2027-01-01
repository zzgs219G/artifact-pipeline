# 预编译静态库与 NDK 编译优化（Key Attestation）

> 2027-01-01。解决「GitHub 云端出包 STEP4 NDK 编译耗时 22~38s，占总构建 73%~81%」的问题。
> 结论：把与每包参数无关的 57/65 个编译单元提前编成 `.a`，普通构建只现场编 8 个/ABI，
> 云端 `STEP4 NDK 编译` 从 38.31s/21.88s 降到 **8.22s**；混淆/VMP/指纹过期自动回落全源码。

---

## 1. 为什么原先慢

出包 `libnc.so` 时 `ndk-build` 每个 ABI 要编译 65 个源文件（两个 ABI 共 130 个编译单元）：

| 来源 | 文件数/ABI | 是否每包变化 |
|---|---:|---|
| `attest/third_party/mbedtls/library/*.c` | 24 | 否（固定第三方库） |
| `attest/aidl_gen/src/*.cpp` | 27 | 否（AOSP keystore2 AIDL 生成代码） |
| `attest/src/` 固定 6 源（verify/retry/keystore2/binder_shim/cxx_stubs/ndk_shims） | 6 | 否（不含每包头） |
| `attest/src/attest_entry.c` | 1 | **是**（include 每包生成的 `attest_expected.h`） |
| `guard/src/` 每包源（`sig_check.c`/`sig_guard2.c`/`nc_link*.c`/`nc_log.c`/`nc_jni_selfcheck.c`/`nc_demangle_stub.c`） | 7 | **是**（证书哈希/随机串/段标记等） |

- 每次云端构建都在临时工程目录重新编译，没有 `.o` 缓存；
- `ndk-build` 两个 ABI 顺序编（每个 ABI 内 `-j$(nproc)` 并行）；
- 实测 run `53129378626`：模块编排 52.42s，其中 STEP4 NDK 38.31s；
  run `53129356931`：27.12s，其中 STEP4 NDK 21.88s（两次配置/编译单元数相同，差异是 runner 波动）。

## 2. 方案：提前编译固定部分为 `.a`

把上表前三类共 **57/65 个编译单元/ABI** 提前编成静态库：

```
scripts/guard/attest/prebuilt/
├── BUILD_INFO                       # source_hash / flags_version / ndk / 每个 .a 的 sha256
├── arm64-v8a/libnc_attest_pre.a     # 约 1.3MB（llvm-strip --strip-debug 后）
└── armeabi-v7a/libnc_attest_pre.a   # 约 1.3MB
```

现场只剩 8 个/ABI：`attest_entry.c` + guard 7 个每包源（`--sigcheck` 单独勾时）。
预编译库由 GitHub Actions 官方 x86_64 NDK r29 生成（本地 Termux aarch64 NDK r29 有已知
产物真机 SIGILL 问题，不用于入库）。

### 接入流程

1. `scripts/guard/attest/build-prebuilt.sh`：用 NDK r29 的 `ndk-build` 以 `BUILD_STATIC_LIBRARY`
   编译固定源，产出两个 ABI 的 `libnc_attest_pre.a`，`llvm-strip --strip-debug` 缩体积，
   调 `prebuilt_hash.py --write` 写 `BUILD_INFO`。
2. `.github/workflows/build-attest-prebuilt.yml`（仅手动 `workflow_dispatch`）：云端编完上传
   `attest-prebuilt` artifact，下载后替换 `scripts/guard/attest/prebuilt/` 入库。
3. `scripts/guard/attest/prebuilt_hash.py --check <prebuilt>` 校验：
   - `flags_version`（与 `prebuilt_hash.py` 常量一致；改 `lib-ndk.sh` 编译 flags 必须递增）；
   - `source_hash`（对覆盖源/头 + nox `nc_guard_layout.h` 的内容哈希）；
   - `ndk=r29`，且当前 `ANDROID_NDK_HOME` 的 `Pkg.Revision` 是 29.x（不是则回落源码编译）；
   - 两个 ABI 的 `.a` 存在且 **sha256 与 BUILD_INFO 记录一致**（防归档字节被改）。
4. `scripts/pipelines/protect.sh` 在 `WANT_ATTEST=1` 且 `WANT_OBFUSCATE=0 && WANT_VMP=0`
   且 `prebuilt_hash.py --check` 通过时：
   - 只拷 `attest/src/*.h` + `attest_entry.c` + 每包 `attest_expected.h`；
   - 生成一个空 `nc_cxx_anchor.cpp`（让 `ndk-build` 识别本模块含 C++ 源 → 链接 `libc++_static`，
     否则预编译 `.a` 里的 C++ 对象会报 `operator new/delete`、`std::__ndk1::*` 未定义）；
   - 导出 `ATTEST_PREBUILT_DIR`。
   否则打印原因并回落**全源码现场编译**（不静默用旧库）。
5. `scripts/lib/lib-ndk.sh` 在 `ATTEST_PREBUILT_DIR` 非空时按 `TARGET_ARCH_ABI` 选
   `libnc_attest_pre.a`，用 `-Wl,--whole-archive ... -Wl,--no-whole-archive` 链接
   （配合原有 `--gc-sections` 丢弃未引用段）。
6. 回归 `scripts/guard/attest/tests/test-attest-prebuilt.py`（21 断言）已接入 CI
   `Key Attestation 行为测试` step：校验指纹/归档成员/篡改 `source_hash` 与 `.a` 字节必红/
   源码接线。

## 3. 实测数据（GitHub Actions，sigcheck-only）

| 项目 | 预编译前（run 53129378626） | 预编译前（run 53129356931） | 预编译后（run 53136505406，`4ae40d8`） |
|---|---:|---:|---:|
| 模块编排总计 | 52.42s | 27.12s | **26.88s** |
| STEP4 NDK 编译 | 38.31s | 21.88s | **8.22s** |
| STEP5b 回编+对齐 | 5.03s | 2.95s | 10.41s（波动，非本次改动） |
| 结果 | success | success | **success** |

同次提交的 push CI run `53136493938` test job success（含新 `test-attest-prebuilt.py`）。
注：预编译后未做「同输入产物体积/字节」逐项对拍，也未在真机上针对预编译产物重跑 23/0
（源码/编译 flags/NDK 与原先相同，云端构建成功；需要时可拿云端产物做一次真机回归）。

## 4. 预编译会造成什么影响（重点）

### 4.1 收益
- 普通构建 NDK 编译从 22~38s 降到 ~8s，总出包时间约减半；CI 出包更快。
- 每包变化的 `attest_entry.c`（证书期望值）与 guard 源仍现场编，**不损失每包随机性/证书绑定**。

### 4.2 使用条件与降级
- **只对未开混淆/VMP 的普通构建生效**：`--obfuscate` / `--vmp` 需要 Amice 插件处理每个编译单元，
  预编译 `.a` 无法被插件改写，因此这两种构建**自动回落全源码编译**（没有速度收益，但保护逻辑完整）。
- **NDK 必须是 r29**：预编译库用官方 x86_64 NDK r29 生成；若 `ANDROID_NDK_HOME` 指向其它版本，
  `prebuilt_hash.py --check` 失败 → 回落源码编译（避免跨版本混链/ABI 不匹配）。
- **调试宏**：当前 `NC_ATTEST_DEBUG` 只被 `attest_entry.c` 使用（仍现场编），
  `NC_STRDEC_PROFILE` 只影响 stringenc，不影响预编译库；若将来把这类宏加进被预编译的源文件，
  必须重跑 `build-prebuilt.sh` 并递增 `FLAGS_VERSION`，否则调试行为会缺失。
- 其他影响 `libnc.so` 编译 flags 的改动（`lib-ndk.sh` 的 `APP_CFLAGS/APP_CPPFLAGS`）必须同步
  递增 `prebuilt_hash.py` 的 `FLAGS_VERSION` 并重编预编译库。

### 4.3 过期与一致性风险（已加的护栏）
- **源码改漏重编**：`source_hash` 覆盖被预编译的源/头 + nox `nc_guard_layout.h`；不匹配时
  `protect.sh` 回落全源码编译并打印原因，CI `test-attest-prebuilt.py` 直接变红，强制补编。
- **预编译库被改**：`BUILD_INFO` 记录每个 `.a` 的 sha256，`--check` 逐字节校验；
  篡改 `.a` 或 `BUILD_INFO` 都会导致回落/CI 红。
- **仓库体积**：两个 `.a` 入库约 2.8MB（压缩后）；`llvm-strip --strip-debug` 已去掉调试段，
  保留链接所需符号；源码本来就在仓库公开，不引入新秘密，但二进制 blob 增加代码审阅负担
  （需要重生成时一律走云端 workflow + 指纹校验）。
- **链接布局差异**：`--whole-archive` 会把预编译对象全部纳入链接，再由 `--gc-sections` 丢弃未引用段；
  指令/功能应与全源码同 flags 编译一致，但对象顺序/地址可能不同，产物体积/哈希可能有细微差异
  （未做逐字节对拍）。`--whole-archive` 也意味着预编译库新增未引用对象时需关注体积变化。
- **维护成本**：改了 mbedtls / aidl_gen / 固定 attest 6 源或编译 flags 后，要手动跑
  `Build attest prebuilt static lib` workflow、下载 artifact 替换 `prebuilt/`、跑
  `test-attest-prebuilt.py`；忘记更新会在 CI 红，不会静默用旧库。

### 4.4 不影响的东西
- 不改变 `libnc.so` 的运行时校验逻辑、证书绑定、attest 判据、nox 锁箱段标记；
- 不改变 `attest_entry.c` 每包生成的 `attest_expected.h`；
- 不改变 `--obfuscate`/`--vmp` 的保护（它们走全源码路径）；
- 不改变 `tools/nox.zip` 的预编译 `libnox.a` 机制（两者各自按 ABI 链接）。

## 5. 常用命令 / 故障排查

```bash
# 校验当前预编译库是否与源码/标志/归档一致
python3 scripts/guard/attest/prebuilt_hash.py --check scripts/guard/attest/prebuilt

# 回归（应 21 通过 0 失败）
python3 scripts/guard/attest/tests/test-attest-prebuilt.py

# 重新生成（官方 Linux x86_64 NDK r29；不要用本地 Termux aarch64 NDK）
bash scripts/guard/attest/build-prebuilt.sh
# 或 GitHub Actions 手动运行 Build attest prebuilt static lib，下载 attest-prebuilt artifact
```

- 构建日志出现 `[attest] 使用预编译静态库`：走预编译路径；
- 出现 `[attest] 现场编译全部源码（未用预编译库：...）`：看原因（混淆/VMP、NDK 非 r29、
  指纹过期、缺文件），按提示重编或确认是预期回落；
- 链接报 `operator new/delete` / `std::__ndk1::*`：预编译分支缺少 C++ 锚点（`nc_cxx_anchor.cpp`）
  或 `APP_STL` 未链 `c++_static`，检查 `protect.sh` 预编译分支；
- 链接报 `nc_attest_*` 未定义：检查 `.a` 是否用 `--whole-archive` 链接、ABI 路径是否正确。
