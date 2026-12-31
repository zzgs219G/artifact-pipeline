#include "attest_verify.h"

#include <mbedtls/x509_crt.h>
#include <stdio.h>
#include <string.h>

#include "attest_roots.h"
#include "nc_guard_layout.h"

#if defined(NC_GUARD_SECTIONED) && !defined(NC_ATTEST_HOST_TEST)
#  define ATTEST_VERIFY_SEC \
     __attribute__((section(NC_SEC_CODE), used, retain, noinline))
#else
#  define ATTEST_VERIFY_SEC
#endif

/* OID 1.3.6.1.4.1.11129.2.1.17 (DER value bytes, without tag/len) */
static const uint8_t OID_ATTESTATION[] = {
        0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x01, 0x11
};

typedef struct {
    uint32_t cls;          /* 0 universal, 1 application, 2 context, 3 private */
    uint32_t constructed;
    uint32_t tag;
    const uint8_t *val;
    size_t len;
    size_t total;
} Der;

static int der_read(const uint8_t *buf, size_t end, size_t *off, Der *out) {
    size_t p = *off;
    if (p >= end) return -1;
    uint32_t b = buf[p++];
    Der d;
    d.cls = (b >> 6) & 3;
    d.constructed = (b >> 5) & 1;
    d.tag = b & 0x1f;
    if (d.tag == 0x1f) {
        d.tag = 0;
        for (int i = 0; i < 5; i++) {
            if (p >= end) return -1;
            b = buf[p++];
            d.tag = (d.tag << 7) | (b & 0x7f);
            if (!(b & 0x80)) break;
            if (i == 4) return -1;
        }
    }
    if (p >= end) return -1;
    b = buf[p++];
    size_t len = 0;
    if (b & 0x80) {
        uint32_t n = b & 0x7f;
        if (n == 0 || n > 4 || p + n > end) return -1;
        for (uint32_t i = 0; i < n; i++) len = (len << 8) | buf[p++];
    } else {
        len = b;
    }
    if (len > end - p) return -1;
    d.val = buf + p;
    d.len = len;
    d.total = (p - *off) + len;
    *off = p + len;
    if (out) *out = d;
    return 0;
}

static int der_expect(const Der *d, uint32_t cls, uint32_t constructed, uint32_t tag) {
    return d->cls == cls && d->constructed == constructed && d->tag == tag;
}

/* 在 Extensions SEQUENCE 内容里查找 attestation OID 的 extnValue。 */
static int find_ext_in_extensions(const uint8_t *buf, size_t len,
                                  const uint8_t **out_val, size_t *out_len) {
    size_t p = 0;
    while (p < len) {
        Der ext;
        if (der_read(buf, len, &p, &ext) != 0) return -1;
        if (!der_expect(&ext, 0, 1, 16)) continue; /* Extension SEQUENCE */
        size_t q = 0;
        Der oid;
        if (der_read(ext.val, ext.len, &q, &oid) != 0) continue;
        if (!der_expect(&oid, 0, 0, 6)) continue;
        if (oid.len != sizeof(OID_ATTESTATION)
            || memcmp(oid.val, OID_ATTESTATION, sizeof(OID_ATTESTATION)) != 0) {
            continue;
        }
        /* 可选 critical BOOLEAN，然后 extnValue OCTET STRING */
        Der v;
        if (der_read(ext.val, ext.len, &q, &v) != 0) return -1;
        if (der_expect(&v, 0, 0, 1)) { /* BOOLEAN */
            if (der_read(ext.val, ext.len, &q, &v) != 0) return -1;
        }
        if (!der_expect(&v, 0, 0, 4)) return -1; /* OCTET STRING */
        *out_val = v.val;
        *out_len = v.len;
        return 1;
    }
    return 0;
}

/* 从单张证书 DER 找 attestation 扩展，返回 1=找到 0=没有 -1=结构错误 */
static int find_cert_attestation_ext(const uint8_t *cert, size_t len,
                                     const uint8_t **out_val, size_t *out_len) {
    size_t p = 0;
    Der outer;
    if (der_read(cert, len, &p, &outer) != 0) return -1;
    if (!der_expect(&outer, 0, 1, 16)) return -1;
    size_t q = 0;
    Der tbs;
    if (der_read(outer.val, outer.len, &q, &tbs) != 0) return -1;
    if (!der_expect(&tbs, 0, 1, 16)) return -1;

    size_t r = 0;
    while (r < tbs.len) {
        Der f;
        if (der_read(tbs.val, tbs.len, &r, &f) != 0) return -1;
        if (f.cls != 2 || f.tag != 3 || !f.constructed) continue; /* [3] extensions */
        /* EXPLICIT: content is Extensions SEQUENCE */
        size_t s = 0;
        Der exts;
        if (der_read(f.val, f.len, &s, &exts) != 0) return -1;
        if (!der_expect(&exts, 0, 1, 16)) return -1;
        return find_ext_in_extensions(exts.val, exts.len, out_val, out_len);
    }
    return 0;
}

/* 在 AuthorizationList SEQUENCE 内容里找 context tag 709。 */
static int find_tag_709(const uint8_t *seq, size_t len, const uint8_t **out, size_t *out_len) {
    size_t p = 0;
    while (p < len) {
        Der d;
        if (der_read(seq, len, &p, &d) != 0) return -1;
        if (d.cls == 2 && d.tag == 709) {
            if (d.constructed) {
                /* [709] EXPLICIT OCTET STRING */
                size_t q = 0;
                Der inner;
                if (der_read(d.val, d.len, &q, &inner) == 0
                    && der_expect(&inner, 0, 0, 4)) {
                    *out = inner.val;
                    *out_len = inner.len;
                    return 1;
                }
                return -1;
            }
            /* 容错：若编码为 primitive 直接把值当 OCTET STRING 内容 */
            *out = d.val;
            *out_len = d.len;
            return 1;
        }
    }
    return 0;
}

/* AttestationApplicationId ::= SEQUENCE {
 *   packageInfos SET OF SEQUENCE { packageName OCTET STRING, version INTEGER },
 *   signatureDigests SET OF OCTET STRING
 * }
 */
static int check_app_id(const uint8_t *der, size_t len, const nc_attest_input *in,
                        char *reason, size_t rlen) {
    size_t p = 0;
    Der seq;
    if (der_read(der, len, &p, &seq) != 0 || !der_expect(&seq, 0, 1, 16)) {
        snprintf(reason, rlen, "invalid AttestationApplicationId DER");
        return NC_ATTEST_ERR;
    }
    size_t q = 0;
    Der pkgs, digs;
    if (der_read(seq.val, seq.len, &q, &pkgs) != 0
        || !der_expect(&pkgs, 0, 1, 17)
        || der_read(seq.val, seq.len, &q, &digs) != 0
        || !der_expect(&digs, 0, 1, 17)) {
        snprintf(reason, rlen, "invalid AttestationApplicationId sets");
        return NC_ATTEST_ERR;
    }

    int pkg_ok = 0;
    size_t a = 0;
    while (a < pkgs.len) {
        Der info;
        if (der_read(pkgs.val, pkgs.len, &a, &info) != 0
            || !der_expect(&info, 0, 1, 16)) {
            snprintf(reason, rlen, "invalid package_info");
            return NC_ATTEST_ERR;
        }
        size_t b = 0;
        Der name;
        if (der_read(info.val, info.len, &b, &name) != 0
            || !der_expect(&name, 0, 0, 4)) {
            snprintf(reason, rlen, "invalid package_name");
            return NC_ATTEST_ERR;
        }
        if (name.len == in->package_name_len
            && memcmp(name.val, in->package_name, name.len) == 0) {
            pkg_ok = 1;
        }
        /* version INTEGER 不参与必需条件 */
    }

    int sig_ok = 0;
    size_t d = 0;
    while (d < digs.len) {
        Der sig;
        if (der_read(digs.val, digs.len, &d, &sig) != 0
            || !der_expect(&sig, 0, 0, 4)) {
            snprintf(reason, rlen, "invalid signature_digest");
            return NC_ATTEST_ERR;
        }
        if (sig.len == 32 && memcmp(sig.val, in->expected_cert_sha256, 32) == 0) {
            sig_ok = 1;
        }
    }

    /* 2026-12-31 防误杀解耦：签名摘要是否包含原开发者证书才是重签的本质判据
     * （AAID 由系统侧 keystore2 按调用 UID 生成，App 进程改 open/getuid 改不了它）。
     * 只有 sig_ok==0 才判 TAMPER；sig_ok==1 但本次包名候选没猜中 manifest 包名
     * （自定义非冒号进程名/maps 撞到其它 APK）返回 NA 让外层换包名候选再试，
     * 全部候选仍 NA 则降级不杀，绝不因猜包名误杀正常用户。 */
    if (!sig_ok) {
        snprintf(reason, rlen, "attestation signature digest mismatch");
        return NC_ATTEST_TAMPER;
    }
    if (!pkg_ok) {
        snprintf(reason, rlen, "attestation package name mismatch (sig matched)");
        return NC_ATTEST_NA;
    }
    return NC_ATTEST_OK;
}

ATTEST_VERIFY_SEC
int nc_attest_check_cert(const uint8_t *cert_der, size_t cert_len,
                         const nc_attest_input *in,
                         int *out_attestation_level,
                         int *out_keymaster_level,
                         char *reason, size_t reason_len) {
    if (!reason) reason_len = 0;
    if (!in) {
        if (reason_len) snprintf(reason, reason_len, "null input");
        return NC_ATTEST_ERR;
    }
    if (!cert_der || cert_len == 0) {
        snprintf(reason, reason_len, "empty cert");
        return NC_ATTEST_ERR;
    }
    const uint8_t *ext = NULL;
    size_t ext_len = 0;
    int found = find_cert_attestation_ext(cert_der, cert_len, &ext, &ext_len);
    if (found < 0) {
        snprintf(reason, reason_len, "parse certificate extensions failed");
        return NC_ATTEST_ERR;
    }
    if (found == 0) return NC_ATTEST_NA;

    /* extnValue 内容就是 KeyDescription 的 DER SEQUENCE */
    size_t p = 0;
    Der kd;
    if (der_read(ext, ext_len, &p, &kd) != 0 || !der_expect(&kd, 0, 1, 16)) {
        snprintf(reason, reason_len, "invalid KeyDescription DER");
        return NC_ATTEST_ERR;
    }
    /* KeyDescription ::= SEQUENCE { 8 fields exactly:
     *   attestationVersion INTEGER,
     *   attestationSecurityLevel SECURITY_LEVEL,
     *   keymasterVersion INTEGER,
     *   keymasterSecurityLevel SECURITY_LEVEL,
     *   attestationChallenge OCTET STRING,
     *   uniqueId OCTET STRING,
     *   softwareEnforced AuthorizationList,
     *   teeEnforced AuthorizationList }
     * 必须恰好 8 个字段、无尾随字节、类型/长度严格。
     */
    Der f[8];
    int nf = 0;
    size_t q = 0;
    while (q < kd.len) {
        if (nf >= 8) {
            snprintf(reason, reason_len, "KeyDescription trailing bytes");
            return NC_ATTEST_ERR;
        }
        if (der_read(kd.val, kd.len, &q, &f[nf]) != 0) {
            snprintf(reason, reason_len, "truncated KeyDescription");
            return NC_ATTEST_ERR;
        }
        nf++;
    }
    if (nf != 8) {
        snprintf(reason, reason_len, "KeyDescription field count %d", nf);
        return NC_ATTEST_ERR;
    }
    /* 0/2 INTEGER (version), 5 OCTET STRING (uniqueId) */
    if (!der_expect(&f[0], 0, 0, 2) || !der_expect(&f[2], 0, 0, 2)
        || !der_expect(&f[5], 0, 0, 4)) {
        snprintf(reason, reason_len, "invalid KeyDescription field type");
        return NC_ATTEST_ERR;
    }

    /* 1 attestationSecurityLevel, 3 keymasterSecurityLevel:
     * ENUMERATED len 必须为 1，值只能是 Software=0 / TEE=1 / StrongBox=2，
     * 且要求 >= TEE（即 1 或 2）。 */
    if (!der_expect(&f[1], 0, 0, 10) || f[1].len != 1
        || !der_expect(&f[3], 0, 0, 10) || f[3].len != 1) {
        snprintf(reason, reason_len, "invalid securityLevel enum encoding");
        return NC_ATTEST_ERR;
    }
    int attest_level = f[1].val[0];
    int keymint_level = f[3].val[0];
    if (out_attestation_level) *out_attestation_level = attest_level;
    if (out_keymaster_level) *out_keymaster_level = keymint_level;
    /* Software(0)：设备无硬件 TEE/模拟器/软件 KeyMint —— 平台不具备硬件
     * 证明能力，按 NA 降级（不能当篡改证据误杀）；1/2 之外的值才视为异常。 */
    if (attest_level == 0 || keymint_level == 0) {
        snprintf(reason, reason_len, "software security level (%d/%d)",
                 attest_level, keymint_level);
        return NC_ATTEST_NA;
    }
    if ((attest_level != 1 && attest_level != 2)
        || (keymint_level != 1 && keymint_level != 2)) {
        snprintf(reason, reason_len, "invalid security level (%d/%d)",
                 attest_level, keymint_level);
        return NC_ATTEST_TAMPER;
    }

    /* 4 attestationChallenge OCTET STRING */
    if (!der_expect(&f[4], 0, 0, 4)) {
        snprintf(reason, reason_len, "invalid attestationChallenge type");
        return NC_ATTEST_ERR;
    }
    if (f[4].len != in->challenge_len
        || memcmp(f[4].val, in->challenge, in->challenge_len) != 0) {
        snprintf(reason, reason_len, "attestationChallenge mismatch");
        return NC_ATTEST_TAMPER;
    }

    /* 6 softwareEnforced / 7 teeEnforced */
    if (!der_expect(&f[6], 0, 1, 16) || !der_expect(&f[7], 0, 1, 16)) {
        snprintf(reason, reason_len, "invalid AuthorizationList");
        return NC_ATTEST_ERR;
    }
    const uint8_t *app_id = NULL;
    size_t app_id_len = 0;
    int r = find_tag_709(f[6].val, f[6].len, &app_id, &app_id_len);
    if (r < 0) {
        snprintf(reason, reason_len, "invalid softwareEnforced tag 709");
        return NC_ATTEST_ERR;
    }
    if (r == 0) {
        r = find_tag_709(f[7].val, f[7].len, &app_id, &app_id_len);
        if (r < 0) {
            snprintf(reason, reason_len, "invalid teeEnforced tag 709");
            return NC_ATTEST_ERR;
        }
    }
    if (r == 0) {
        snprintf(reason, reason_len, "attestationApplicationId missing");
        return NC_ATTEST_ERR;
    }
    return check_app_id(app_id, app_id_len, in, reason, reason_len);
}

/* 收集已验证链上 depth==0 的 leaf 与最大 depth（mbedTLS 仅对已验证成员回调） */
typedef struct {
    mbedtls_x509_crt *leaf;
    int max_depth;
} attest_verify_chain_cb_ctx;

static int attest_vrfy_collect_cb(void *p, mbedtls_x509_crt *crt, int depth,
                                  uint32_t *flags) {
    attest_verify_chain_cb_ctx *ctx = (attest_verify_chain_cb_ctx *) p;
    (void) flags;   /* 不改动 mbedTLS 计算的 flags，沿用外层 compat_bits 判定 */
    if (!ctx) return 0;
    if (depth > ctx->max_depth) ctx->max_depth = depth;
    if (depth == 0) ctx->leaf = crt;
    return 0;
}

ATTEST_VERIFY_SEC
int nc_attest_verify_chain(const nc_attest_input *in,
                           char *reason, size_t reason_len) {
    if (!reason) reason_len = 0;
    if (!in || in->cert_count == 0 || !in->certs || !in->cert_lens) {
        snprintf(reason, reason_len, "empty certificate chain");
        return NC_ATTEST_ERR;
    }
    if (!in->challenge || in->challenge_len == 0
        || !in->package_name || in->package_name_len == 0) {
        snprintf(reason, reason_len, "empty challenge or package name");
        return NC_ATTEST_ERR;
    }

    mbedtls_x509_crt chain, roots;
    mbedtls_x509_crt_init(&chain);
    mbedtls_x509_crt_init(&roots);
    int ret = NC_ATTEST_ERR;

    {
        int rpr = mbedtls_x509_crt_parse(&roots,
                (const unsigned char *) ATTEST_ROOTS_PEM,
                sizeof(ATTEST_ROOTS_PEM));
        /* mbedtls 返回 >0 表示「部分根解析失败，其余成功」；只有负值或
         * 一张根都没解析出来才算失败（否则追加 PQC/新根会全量误杀）。 */
        /* 内存分配失败（OOM）不是篡改证据 → ERR 不杀（防极端内存压力误杀） */
        if (rpr == MBEDTLS_ERR_X509_ALLOC_FAILED) {
            snprintf(reason, reason_len, "roots parse alloc failed");
            ret = NC_ATTEST_ERR;
            goto out;
        }
        if (rpr < 0 || roots.version == 0) {
            snprintf(reason, reason_len, "parse embedded roots failed (%d)", rpr);
            ret = NC_ATTEST_TAMPER; /* 内嵌根损坏=fail-closed */
            goto out;
        }
    }
    for (size_t i = 0; i < in->cert_count; i++) {
        if (in->certs[i] == NULL || in->cert_lens[i] == 0) {
            snprintf(reason, reason_len, "empty cert[%zu]", i);
            ret = NC_ATTEST_TAMPER;
            goto out;
        }
        int pr = mbedtls_x509_crt_parse_der(&chain, in->certs[i], in->cert_lens[i]);
        if (pr != 0) {
            /* 证书 DER 解析失败（含不支持的算法如 ML-DSA/PQC）：
             * 不能当作平台不支持降级（那是 fail-open），也不应误杀
             * 新型根链；返回 NC_ATTEST_ERR 由调用方按策略处理。 */
            snprintf(reason, reason_len, "parse cert[%zu] failed (pr=-0x%04x)",
                     i, (unsigned) -pr);
            ret = NC_ATTEST_ERR;
            goto out;
        }
    }

    uint32_t flags = 0;
    attest_verify_chain_cb_ctx cb_ctx = { NULL, 0 };
    int vr = mbedtls_x509_crt_verify(&chain, &roots, NULL, NULL, &flags,
                                     attest_vrfy_collect_cb, &cb_ctx);
    if (vr != 0 || flags != 0) {
        snprintf(reason, reason_len, "certificate chain verify failed (vr=%d flags=0x%x)",
                 vr, (unsigned) flags);
        /* 区分：链签名/字段篡改类 flags → TAMPER；未知根/不支持算法/时间错误
         * 不属于篡改证据，返回 ERR 让调用方决定（当前策略 ERR=不杀，待兼容链补齐）。 */
        /* 区分：链签名/字段篡改类 flags → TAMPER；未知根/不支持算法/时间错误
         * 不属于篡改证据，返回 ERR（调用方不杀，避免误杀合法设备；
         * PQC 根支持补齐后这些链会转为 OK）。 */
        const uint32_t compat_bits =
                MBEDTLS_X509_BADCERT_NOT_TRUSTED
                | MBEDTLS_X509_BADCERT_BAD_KEY
                | MBEDTLS_X509_BADCERT_BAD_PK
                | MBEDTLS_X509_BADCERT_BAD_MD
                | MBEDTLS_X509_BADCERT_EXPIRED
                | MBEDTLS_X509_BADCERT_FUTURE;
        if ((flags & compat_bits) != 0) {
            ret = NC_ATTEST_ERR;
        } else {
            ret = NC_ATTEST_TAMPER;
        }
        goto out;
    }

    /* 2026-12-31 P0-1 修复：只对已验证链的 leaf（depth==0）做扩展校验，
     * 严禁再扫未验签的原始输入数组（原实现下标倒序挑证书，遇到 mbedTLS
     * 「受信根即 EE 短路」（x509_crt.c:2608）时，`[内嵌根 R, 自签伪造证书 F]`
     * 会绕过验签拿 F 的伪造扩展返回 OK）。 */
    {
        mbedtls_x509_crt *leaf = cb_ctx.leaf;
        int bad_shape = (leaf == NULL || cb_ctx.max_depth < 1);
        if (!bad_shape) {
            /* leaf 不能自签（真 keystore2 的 leaf 由 CA 签发） */
            if (leaf->issuer_raw.len == leaf->subject_raw.len
                && leaf->issuer_raw.len > 0
                && memcmp(leaf->issuer_raw.p, leaf->subject_raw.p,
                          leaf->issuer_raw.len) == 0) {
                bad_shape = 1;
            }
            /* leaf 不能是内嵌受信根本身 */
            for (const mbedtls_x509_crt *r = &roots; r != NULL && !bad_shape;
                 r = r->next) {
                if (r->raw.len == leaf->raw.len
                    && r->raw.len > 0
                    && memcmp(r->raw.p, leaf->raw.p, r->raw.len) == 0) {
                    bad_shape = 1;
                }
            }
        }
        if (bad_shape) {
            snprintf(reason, reason_len, "invalid chain leaf shape (root/self-signed)");
            ret = NC_ATTEST_TAMPER;
            goto out;
        }
        ret = nc_attest_check_cert(leaf->raw.p, leaf->raw.len, in,
                                   NULL, NULL, reason, reason_len);
        goto out;
    }

out:
    mbedtls_x509_crt_free(&chain);
    mbedtls_x509_crt_free(&roots);
    return ret;
}
