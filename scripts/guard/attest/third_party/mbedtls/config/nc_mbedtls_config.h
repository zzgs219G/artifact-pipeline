/* Minimal mbedTLS 3.6.8 config for X.509 parsing/verification (no TLS/network/FS/PSA) */
#ifndef MBEDTLS_CONFIG_H
#define MBEDTLS_CONFIG_H

/* Time (for NotBefore/NotAfter checks during verify) */
#define MBEDTLS_HAVE_TIME
#define MBEDTLS_HAVE_TIME_DATE

/* ASN.1 / OID / bignum */
#define MBEDTLS_ASN1_PARSE_C
#define MBEDTLS_ASN1_WRITE_C
#define MBEDTLS_OID_C
#define MBEDTLS_BIGNUM_C

/* Hashing (SHA-256 required; SHA-1 for legacy, SHA-512 for P-384/SHA-384 roots) */
#define MBEDTLS_MD_C
#define MBEDTLS_SHA256_C
#define MBEDTLS_SHA1_C
#define MBEDTLS_SHA512_C
#define MBEDTLS_SHA384_C

/* PEM parser (needed for mbedtls_x509_crt_parse on PEM roots; omit for DER-only) */
#define MBEDTLS_PEM_PARSE_C
#define MBEDTLS_BASE64_C

/* Public key: RSA (PKCS#1 v1.5 + PSS) and ECDSA (P-256) */
#define MBEDTLS_PK_C
#define MBEDTLS_PK_PARSE_C
#define MBEDTLS_RSA_C
#define MBEDTLS_PKCS1_V15
#define MBEDTLS_PKCS1_V21
#define MBEDTLS_ECDSA_C
#define MBEDTLS_ECP_C
#define MBEDTLS_ECP_DP_SECP256R1_ENABLED
#define MBEDTLS_ECP_DP_SECP384R1_ENABLED

/* X.509 */
#define MBEDTLS_X509_USE_C
#define MBEDTLS_X509_CRT_PARSE_C

/* Extra for embedded Google roots (root1 = ECDSA P-384/SHA-384) and PEM API.
 * To shrink further: drop SHA1_C; drop PKCS1_V21 (RSA-PSS) if unused;
 * convert roots to DER and drop PEM_PARSE_C/BASE64_C + base64.c/pem.c;
 * drop SHA384_C/SHA512_C + ECP_DP_SECP384R1_ENABLED and root1 if only RSA root.
 * SHA512_C is required to compile sha384 (SHA-384 lives in sha512.c). */

/* Explicitly NOT enabled: PLATFORM_C, SSL/TLS, NET, TIMING, FS_IO, ENTROPY,
 * CTR_DRBG, HMAC_DRBG, PSA_CRYPTO_C, PKCS5/12, X509_CRL/CSR/WRITE,
 * DEBUG, ERROR_C, MD5, SHA224, SHA3, ECP curves other than P-256/P-384 */

/* check_config.h is included automatically by build_info.h after adjustments */

#endif /* MBEDTLS_CONFIG_H */
