# scripts/guard/attest — Key Attestation（C/C++ 直连 keystore2）

新模块（不改冻结的 `scripts/guard/src/*.c`）。目标：在 `libnc.so` 内完成
Android Key Attestation：

1. C++ 通过 `libbinder_ndk` + AIDL 生成代码直连
   `android.system.keystore2.IKeystoreService/default`；
2. 生成带随机 challenge 的 EC P-256 key（attach attestation challenge）；
3. 取回证书链 DER（`KeyMetadata.certificateChain` / `getKeyEntry`）；
4. C 侧 mbedTLS 验证书链到内嵌 Google Root，解析
   OID `1.3.6.1.4.1.11129.2.1.17` 的 KeyDescription：
   - `attestationChallenge` == 本次 challenge；
   - `attestationSecurityLevel` / `keymasterSecurityLevel` >= TEE；
   - `attestationApplicationId`：包名 + 原始证书 SHA-256 匹配；
5. 判定函数标记 `.ncx` + Amice VMP，失败走 fail-closed；无 TEE/无
   keystore2（Android < 12）返回 NA 降级。

## 目录

- `src/attest_keystore2.cpp/.h` — C++ keystore2 客户端
- `src/attest_verify.c/.h` — ASN.1/X.509 解析 + mbedTLS 验链
- `src/attest_entry.c` — constructor 编排 + 随机 challenge + fail-closed
- `aidl/` / `aidl_gen/` — AOSP keystore2 + keymint AIDL 源/生成头
- `third_party/mbedtls/` — 裁剪 mbedTLS
- `roots/` — 内嵌 Google Attestation Root 证书
- `tests/` — 宿主解析/验链测试 + 真机对拍说明
