#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "attest_verify.h"

static unsigned char *readf(const char *p, size_t *n) {
    FILE *f = fopen(p, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long s = ftell(f);
    rewind(f);
    unsigned char *b = (unsigned char *) malloc((size_t) s);
    if (!b) { fclose(f); return NULL; }
    if (fread(b, 1, (size_t) s, f) != (size_t) s) { free(b); fclose(f); return NULL; }
    fclose(f);
    *n = (size_t) s;
    return b;
}

int main(int argc, char **argv) {
    const char *dir = argc > 1 ? argv[1] : "fixtures";
    int mode = argc > 2 ? atoi(argv[2]) : 0; /* 0=ok 1=bad challenge 2=bad digest 3=bad-leaf-signature */
    char path[512];
    size_t ll, rl, cl, dl;
    snprintf(path, sizeof(path), "%s/leaf.der", dir);
    unsigned char *leaf = readf(path, &ll);
    snprintf(path, sizeof(path), "%s/root.der", dir);
    unsigned char *root = readf(path, &rl);
    snprintf(path, sizeof(path), "%s/challenge.bin", dir);
    unsigned char *ch = readf(path, &cl);
    snprintf(path, sizeof(path), "%s/digest.bin", dir);
    unsigned char *dg = readf(path, &dl);
    if (!leaf || !root || !ch || !dg) { fprintf(stderr, "missing fixtures\n"); return 2; }

    if (mode == 1) ch[0] ^= 0xff;
    if (mode == 2) dg[0] ^= 0xff;
    /* mode 3: 把 leaf 的最后一个字节（签名值）翻转 → 链验应失败 */
    if (mode == 3) leaf[ll - 1] ^= 0xff;

    nc_attest_input in;
    memset(&in, 0, sizeof(in));
    const uint8_t *certs[2] = {leaf, root};
    size_t lens[2] = {ll, rl};
    in.certs = certs;
    in.cert_lens = lens;
    in.cert_count = 2;
    in.challenge = ch;
    in.challenge_len = cl;
    in.package_name = "com.nc.probe";
    in.package_name_len = 12;
    memcpy(in.expected_cert_sha256, dg, 32);

    char reason[256] = {0};
    int r = nc_attest_verify_chain(&in, reason, sizeof(reason));
    printf("mode=%d result=%d reason=%s\n", mode, r, reason);
    free(leaf); free(root); free(ch); free(dg);
    if (mode == 0) return r == NC_ATTEST_OK ? 0 : 1;
    if (mode == 3) {
        /* 签名被翻转 → mbedTLS 报 NOT_TRUSTED(0x8) → 当前策略精确归 ERR（不杀），
         * 精确断言 ERR（禁止 ERR||TAMPER 双接受假绿，AGENTS §2.2）。 */
        return r == NC_ATTEST_ERR ? 0 : 1;
    }
    return r == NC_ATTEST_TAMPER ? 0 : 1;
}
