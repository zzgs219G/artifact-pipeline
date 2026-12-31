#ifndef NC_ATTEST_VERIFY_H
#define NC_ATTEST_VERIFY_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    NC_ATTEST_OK = 0,
    NC_ATTEST_NA = 1,       /* 平台不支持/无 attestation 扩展，调用方降级 */
    NC_ATTEST_TAMPER = -1,  /* 证书链/challenge/appId/安全等级异常（字段篡改） */
    NC_ATTEST_ERR = -2      /* 库/输入异常、未知根/不支持算法/时间错误等非篡改失败 */
};

typedef struct {
    /* 证书链 DER，顺序：leaf, intermediate..., root（keystore2 返回顺序） */
    const uint8_t *const *certs;
    const size_t *cert_lens;
    size_t cert_count;

    /* 本次生成的随机 challenge */
    const uint8_t *challenge;
    size_t challenge_len;

    /* 期望包名（不含 NUL 结尾）；候选之一匹配即可（多候选由调用方逐个调用） */
    const char *package_name;
    size_t package_name_len;

    /* 期望的签名证书 DER SHA-256（make-sig-hash 生成） */
    uint8_t expected_cert_sha256[32];
} nc_attest_input;

/*
 * 解析单张证书的 attestation 扩展（OID 1.3.6.1.4.1.11129.2.1.17），
 * 校验 challenge / securityLevel>=TEE / package_name / signature_digest。
 * 成功返回 NC_ATTEST_OK；无扩展返回 NC_ATTEST_NA；字段不符返回 NC_ATTEST_TAMPER。
 */
int nc_attest_check_cert(const uint8_t *cert_der, size_t cert_len,
                         const nc_attest_input *in,
                         int *out_attestation_level,
                         int *out_keymaster_level,
                         char *reason, size_t reason_len);

/*
 * 完整验证：mbedTLS 证书链验到内嵌 Google Root + 选择离根最近的
 * attestation 扩展证书 + nc_attest_check_cert。
 */
int nc_attest_verify_chain(const nc_attest_input *in,
                           char *reason, size_t reason_len);

#ifdef __cplusplus
}
#endif

#endif /* NC_ATTEST_VERIFY_H */
