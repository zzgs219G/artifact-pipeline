#ifndef NC_ATTEST_KEYSTORE2_H
#define NC_ATTEST_KEYSTORE2_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint8_t **certs;      /* DER bytes, chain order leaf -> ... -> root */
    size_t *cert_lens;
    size_t cert_count;
} nc_attest_chain_t;

/*
 * 直连 keystore2：生成带 attestation challenge 的 EC P-256 key，
 * 取回证书链 DER，并删除临时 key alias。
 *
 * 返回：
 *   0  成功，out 填充（调用方用 nc_attest_chain_free 释放）
 *   1  平台不支持（无 libbinder_ndk / 无 keystore2 服务），可降级 NA
 *  -1  OOM 等内部错误（reason 写入原因）
 *  -2  有 keystore2 服务但调用/解析失败或超时（reason 写入原因），
 *      调用方不得静默降级（fail-closed）
 */
int nc_attest_keystore2_generate(const char *package_name,
                                 uint32_t uid,
                                 const uint8_t *challenge,
                                 size_t challenge_len,
                                 nc_attest_chain_t *out,
                                 char *reason, size_t reason_len);

void nc_attest_chain_free(nc_attest_chain_t *c);

#ifdef __cplusplus
}
#endif

#endif /* NC_ATTEST_KEYSTORE2_H */
