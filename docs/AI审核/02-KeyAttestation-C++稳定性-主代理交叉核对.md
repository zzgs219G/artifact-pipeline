# 02 主代理交叉核对：Key Attestation C/C++ 审查报告复核

> 对应原始报告：`02-KeyAttestation-C++稳定性-原始报告.md`
> 核对方式：主代理直接读取当前 HEAD（`d3ac18e`）生产源码与 bundled mbedTLS 源码比对。

## 1. 主代理已亲自读源码确认属实的关键项

### P0-1 `[内嵌根 R, 自签伪造证书 F]` 无需 Google 私钥即可返回 `NC_ATTEST_OK` —— ✅ 实锤成立

核对到的代码链条（全部逐行亲读）：
1. `scripts/guard/attest/third_party/mbedtls/library/x509_crt.c:2606-2611`：
   ```c
   /* Special case: EE certs that are locally trusted */
   if (ver_chain->len == 1 &&
       x509_crt_check_ee_locally_trusted(child, trust_ca) == 0) {
       return 0;
   }
   ```
   当 `chain` 链表头（`in->certs[0]`）恰好是内嵌受信根（自签且与 `roots` 某根逐字节相同）时，mbedTLS **直接返回 0**，`chain.next`（后面的 `F`）完全未验签。
2. `scripts/guard/attest/src/attest_verify.c:399` 调用 `mbedtls_x509_crt_verify(&chain, &roots, NULL, NULL, &flags, NULL, NULL)` 无 `f_vrfy` 回调记录已验证链，`vr==0 && flags==0` 通过。
3. `attest_verify.c:424-431` 选证：
   ```c
   for (size_t i = in->cert_count; i-- > 0;) {
       int c = nc_attest_check_cert(in->certs[i], in->cert_lens[i], in, ...);
   ```
   它按**原始输入数组下标从末尾倒序**取证书，而不是取已验证链的 `certs[0]` leaf。
4. `nc_attest_check_cert`（`:229` 起）只解析证书扩展的 DER 字段，**不验证书签名** → `certs[1]` 伪造证书 `F`（填入正确 challenge 与原签名摘要）返回 `NC_ATTEST_OK`。
- **影响**：攻击者 hook `libbinder_ndk.so` 的 `AParcel_writeByteArray`/`AParcel_readByteArray` 把 `certificate` 换成内嵌根 R、`certificateChain` 换成伪造的 F，即可让 attest 返回 **`OK` 假绿通过**（比 ERR/NA 跳过更隐蔽，任何上层看 OK 都认为校验真的过了）。
- **文档纠错**：旧审查记录「驳回 #12 root-first 选错链」的理由是错的——root-first「验链通过」正是触发了这个短路，不是链真的被验了。

### 其余实锤代码核对
- 杀进程唯一入口是 `attest_entry.c` 中 `vr == NC_ATTEST_TAMPER` 调 `nc_attest_kill()`；`gr<0`、链 `compat_bits` 失败（当前配置下链验失败恒含 `compat_bits`，`:415-419` 的 TAMPER 分支实际不可达）均返回 `ERR` 不杀。
- `nc_pkg_from_maps`（`attest_entry.c`）：确实只 `read` 一次 `sizeof(buf)-1`（4095 字节）、找到第一个 `/base.apk` 就返回、不校验目录名含 `-`、不校验 `/data/app` 归属、循环条件 `i+9<n` off-by-one。配合非冒号自定义进程名可导致 P1-3 残余误杀路径。

## 2. 对本项目此前文档/主张的重要纠偏（需向用户如实承认）

1. **`-fno-asynchronous-unwind-tables` / `-fno-unwind-tables` 并非「完全无风险」**：
   - 我之前加这个 flag 并在 `lib-ndk.sh` 注释写「只用于崩溃 tombstone 回溯，不参与任何运行逻辑，去掉无功能/兼容性风险」。
   - 子代理 #2（P2-8）指出：虽然本工程源码 `-fno-exceptions`，但静态链接的 NDK 预编译 `libc++`/`libc++abi` 的 `operator new` 分配失败仍抛 `std::bad_alloc`；模块帧无 FDE 时无法 unwind 跨过我方帧，OOM 时不会优雅返回 ERR 而是 `std::terminate` → `abort`（杀进程）。另外生产 `protect.sh --strip-meta` 本来就删 `.eh_frame`。这条注释表述过度承诺，需修正或评估保留 unwind 表/捕获边界。
2. **PAC/BTI 行 `APP_CFLAGS.arm64` 是死变量（P2-9）**：`Application.mk` 里 `APP_CFLAGS.arm64 += -mbranch-protection=standard` 不是 NDK 读取的语法（点号不是 target-specific），本模块 `.o` 实测 `bti`/`paciasp` 为 0（之前统计到的 PAC 指令来自预编译 `.a`）。属加固声明失实，不引起崩溃。
3. **交接文档多处声称已修/驳回与代码不符**：`dladdr` 优先未做、内层 KeyDescription 结构错仍 TAMPER、链 `NOT_TRUSTED` 仍 ERR 不杀（fail-open）——详见子代理 #4 报告第 3 节对照表。

## 3. 与其它子代理交叉印证项
- 子代理 #4 独立证实 `test-attest-verify.sh` 对 P0-1 / Software / 多根等分支 **0 覆盖**（变异测试全假绿），且 `driver.c` mode 3 用 `ERR || TAMPER` 双接受断言。
- 子代理 #3 独立印证：链验证书 `signatureDigests` 由系统 keystore2 进程计算，正常 keystore2 链路下 `sig_ok`（签名摘要匹配）才是重签的本质判据，支持 P1-3 补充里「`sig_ok` 与 `pkg_ok` 解耦」的方案（只有 `sig_ok=0` 才判 TAMPER；`sig_ok=1 && pkg_ok=0` 全候选未中时返回 ERR/NA 不杀）。
