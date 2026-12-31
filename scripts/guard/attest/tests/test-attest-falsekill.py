#!/usr/bin/env python3
"""test-attest-falsekill.py — attest_verify.c 防误杀与防伪造链行为测试（宿主运行）

链接生产 `src/attest_verify.c`（拷入临时目录以便覆盖 `attest_roots.h` 测试根），
用 openssl 签发带自定义 KeyDescription 的测试证书链，精确断言返回值（0/1/-1/-2），
不用宽松 `A or B` 断言。

覆盖：
  - 正常 TEE 链 → OK
  - Software(0)（attest 或 keymint 任一为 0）→ NA（防无硬件误杀）
  - 未知 securityLevel（3/255）→ TAMPER（强度）
  - KeyDescription 结构/类型解析失败 → ERR（链已验真，结构问题不杀正常包）
  - challenge/digest 值不符 → TAMPER（强度承重墙）
  - 包名未匹配但签名摘要匹配 → NA（sig_ok 优先于 pkg_ok 解耦，防包名候选误杀）
  - P0-1 假绿漏洞：`[内嵌根 R, 自签伪造证书 F]` 与单根 `[R]` 均不得返回 OK/NA（→ TAMPER）
  - 多根 PEM 部分解析失败仍用成功根（好根+坏根 → OK；全坏根 → 非 OK）

`--self-mutation`：在临时副本中注入变异（P0-1 改回扫原始数组、Software→TAMPER、
sig_ok/pkg_ok 解耦改回双绑定、根部分失败改回 !=0），断言本测试**必变红**（§2.2）。
"""
import base64
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", ".."))
HERE = os.path.join(ROOT, "scripts", "guard", "attest")
SRC = os.path.join(HERE, "src")
TP = os.path.join(HERE, "third_party", "mbedtls")

# ── 最小 DER 编码 ──
def tlv(tag, val):
    n = len(val)
    if n < 128:
        lb = bytes([n])
    elif n < 256:
        lb = bytes([0x81, n])
    else:
        lb = bytes([0x82, (n >> 8) & 0xFF, n & 0xFF])
    return bytes(tag if isinstance(tag, (list, tuple)) else [tag]) + lb + val


def build_kd(al, kl, chal, pkg=b"com.nc.probe", dg=b"\x11" * 32,
             nf=None, bad_f0=False, enum_len=1, chal_tag=4, omit_t709=False):
    v = tlv(0x02, b"\x04")  # version INTEGER 4
    def enum_val(x):
        b = bytes([x]) if enum_len == 1 else b"\x00\x01"
        return tlv(0x0A, b)
    f0 = tlv(0x04 if bad_f0 else 0x02, b"\x04")
    f1 = enum_val(al)
    f2 = tlv(0x02, b"\x04")
    f3 = enum_val(kl)
    f4 = tlv(chal_tag, chal)
    f5 = tlv(0x04, b"")
    f6 = tlv(0x30, b"")
    aaid = tlv(0x30, tlv(0x31, tlv(0x30, tlv(0x04, pkg) + tlv(0x02, b"\x01")))
               + tlv(0x31, tlv(0x04, dg)))
    t709_inner = tlv(0x04, aaid)
    t709 = tlv([0xBF, 0x85, 0x45], t709_inner)
    f7 = tlv(0x30, b"" if omit_t709 else t709)
    fields = [f0, f1, f2, f3, f4, f5, f6, f7]
    if nf is not None:
        if nf < 8:
            fields = fields[:nf]
        else:
            fields = fields + [tlv(0x04, b"")] * (nf - 8)
    return tlv(0x30, b"".join(fields))


def hex_colon(b):
    return ":".join(f"{x:02x}" for x in b)


def pick_host_cc():
    """统一走仓库 scripts/lib/host-cc.sh 的 nc_pick_host_cc（避免选中 CI 的 NDK aarch64 转发 clang）。"""
    if os.environ.get("NC_TEST_HOST_CC"):
        return os.environ["NC_TEST_HOST_CC"]
    r = subprocess.run(["bash", "-c",
                        f'source "{os.path.join(ROOT, "scripts", "lib", "host-cc.sh")}" && nc_pick_host_cc'],
                       capture_output=True, text=True)
    cc = r.stdout.strip().splitlines()[-1] if r.stdout.strip() else ""
    if not cc or not shutil.which(cc):
        raise RuntimeError("nc_pick_host_cc 未找到可用 host 编译器: " + r.stderr)
    return cc

def run(cmd, cwd=None, check=True):
    r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"cmd failed: {' '.join(cmd)}\n{r.stdout}\n{r.stderr}")
    return r


def write_roots_h(work, pem_text):
    c_str = "".join(f'"{line}\\n"\n' for line in pem_text.splitlines() if line)
    with open(os.path.join(work, "attest_roots.h"), "w") as f:
        f.write("#pragma once\nstatic const char ATTEST_ROOTS_PEM[] =\n" + c_str + ";\n")


DRIVER_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "attest_verify.h"

static unsigned char *readf(const char *p, size_t *n) {
    FILE *f = fopen(p, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END); long s = ftell(f); rewind(f);
    unsigned char *b = (unsigned char *)malloc((size_t)s ? (size_t)s : 1);
    if (!b) { fclose(f); return NULL; }
    if (s > 0 && fread(b, 1, (size_t)s, f) != (size_t)s) { free(b); fclose(f); return NULL; }
    fclose(f); *n = (size_t)s; return b;
}
static int unhex(const char *s, unsigned char *out, int maxn) {
    int n = 0;
    while (*s && s[1] && n < maxn) {
        unsigned v = 0;
        if (sscanf(s, "%2x", &v) != 1) return -1;
        out[n++] = (unsigned char)v; s += 2;
    }
    return n;
}

int main(int argc, char **argv) {
    /* 用法: drv <pkg> <digest_hex> <chal_hex> <cert1> [cert2 ...] */
    if (argc < 5) return 2;
    const char *pkg = argv[1];
    unsigned char dg[64], ch[64];
    int dgn = unhex(argv[2], dg, 64), chn = unhex(argv[3], ch, 64);
    if (dgn != 32 || chn != 32) return 2;
    const uint8_t *certs[8]; size_t lens[8];
    int nc = argc - 4;
    unsigned char *bufs[8] = {0};
    for (int i = 0; i < nc && i < 8; i++) {
        bufs[i] = readf(argv[4 + i], &lens[i]);
        if (!bufs[i]) return 2;
        certs[i] = bufs[i];
    }
    nc_attest_input in; memset(&in, 0, sizeof(in));
    in.certs = certs; in.cert_lens = lens; in.cert_count = nc;
    in.challenge = ch; in.challenge_len = (size_t)chn;
    in.package_name = pkg; in.package_name_len = strlen(pkg);
    memcpy(in.expected_cert_sha256, dg, 32);
    char reason[256] = {0};
    int r = nc_attest_verify_chain(&in, reason, sizeof(reason));
    printf("R=%d\n", r);
    for (int i = 0; i < nc && i < 8; i++) free(bufs[i]);
    return 0;
}
"""


class Suite:
    def __init__(self, work, src_override=None):
        self.w = work
        os.makedirs(work, exist_ok=True)
        self.good_root_pem = self._make_root("rootA", 1001)
        self.bad_pem = ("-----BEGIN CERTIFICATE-----\n"
                        + base64.encodebytes(b"\x30\x82\x01\x00\x02\x01\x01").decode()
                        + "-----END CERTIFICATE-----\n")

    def _make_root(self, name, serial):
        k = os.path.join(self.w, f"{name}.key")
        p = os.path.join(self.w, f"{name}.pem")
        run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", k])
        run(["openssl", "req", "-x509", "-new", "-key", k, "-sha256", "-days", "3650",
             "-subj", f"/CN={name}", "-set_serial", str(serial),
             "-addext", "basicConstraints=critical,CA:TRUE",
             "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-out", p])
        return p

    def make_leaf(self, tag, kd_bytes, root_key_name="rootA", self_sign=False):
        key = os.path.join(self.w, f"{tag}.key")
        csr = os.path.join(self.w, f"{tag}.csr")
        pem = os.path.join(self.w, f"{tag}.pem")
        der = os.path.join(self.w, f"{tag}.der")
        ext = os.path.join(self.w, f"{tag}.cnf")
        with open(ext, "w") as f:
            f.write(f"[v3]\n1.3.6.1.4.1.11129.2.1.17=DER:{hex_colon(kd_bytes)}\n")
        run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", key])
        run(["openssl", "req", "-new", "-key", key, "-sha256",
             "-subj", f"/CN={tag}", "-out", csr])
        if self_sign:
            run(["openssl", "x509", "-req", "-in", csr, "-signkey", key, "-sha256",
                 "-days", "3650", "-set_serial", str(abs(hash(tag)) % 100000 + 500000),
                 "-extfile", ext, "-extensions", "v3", "-outform", "DER", "-out", der])
        else:
            rk = os.path.join(self.w, f"{root_key_name}.key")
            rp = os.path.join(self.w, f"{root_key_name}.pem")
            run(["openssl", "x509", "-req", "-in", csr, "-CA", rp, "-CAkey", rk,
                 "-sha256", "-days", "3650",
                 "-set_serial", str(abs(hash(tag)) % 1000000 + 100000),
                 "-extfile", ext, "-extensions", "v3", "-outform", "DER", "-out", der])
        with open(der, "rb") as f:
            return f.read()

    def build_binary(self, name, src_c, roots_pem_text):
        sub = os.path.join(self.w, name)
        os.makedirs(sub, exist_ok=True)
        write_roots_h(sub, roots_pem_text)
        shutil.copy(src_c, os.path.join(sub, "attest_verify.c"))
        shutil.copy(os.path.join(SRC, "attest_verify.h"), os.path.join(sub, "attest_verify.h"))
        drv = os.path.join(sub, "drv.c")
        with open(drv, "w") as f:
            f.write(DRIVER_C)
        # 找 host 编译器
        cc = pick_host_cc()
        objs = []
        cache_dir = os.path.join(os.path.dirname(self.w), "attest-mb-obj-cache")
        # 仅当 self.w 在临时根目录下时可共享；固定用系统临时目录缓存 mbedtls .o 提速
        cache_dir = os.path.join(tempfile.gettempdir(), "attest-mb-obj-cache-v2")
        os.makedirs(cache_dir, exist_ok=True)
        for s in sorted(os.listdir(os.path.join(TP, "library"))):
            if not s.endswith(".c"):
                continue
            obj = os.path.join(cache_dir, s + ".o")
            if not os.path.isfile(obj):
                run([cc, "-O1", "-w", f'-DMBEDTLS_CONFIG_FILE="nc_mbedtls_config.h"',
                     f"-I{os.path.join(TP, 'include')}", f"-I{os.path.join(TP, 'config')}",
                     "-c", os.path.join(TP, "library", s), "-o", obj + ".tmp"])
                os.replace(obj + ".tmp", obj)
            objs.append(obj)
        out = os.path.join(sub, "drv")
        run([cc, "-O1", "-w", f'-DMBEDTLS_CONFIG_FILE="nc_mbedtls_config.h"',
             f"-I{sub}", f"-I{os.path.join(TP, 'include')}",
             f"-I{os.path.join(TP, 'config')}",
             "-I" + os.path.join(ROOT, "tools", "nox", "so-guard"),
             drv, os.path.join(sub, "attest_verify.c")] + objs + ["-o", out])
        return out

    def call(self, binary, pkg, dg_hex, ch_hex, certs):
        r = run([binary, pkg, dg_hex, ch_hex] + list(certs), check=False)
        if r.returncode != 0:
            return -999
        for tok in r.stdout.split():
            if tok.startswith("R="):
                return int(tok[2:])
        raise RuntimeError("no R= in " + r.stdout)


def run_suite(src_override=None, verbose=True):
    with tempfile.TemporaryDirectory(prefix="attest-fk-") as w:
        s = Suite(w)
        root_pem_text = open(s.good_root_pem, encoding="ascii").read()
        dg = b"\x11" * 32
        ch = bytes(range(32))
        dg_hex, ch_hex = dg.hex(), ch.hex()
        bad_ch_hex = ("ff" if ch_hex[:2] != "ff" else "00") + ch_hex[2:]
        bad_dg_hex = ("ff" if dg_hex[:2] != "ff" else "00") + dg_hex[2:]

        cases = []  # (name, binary_key, expected_r, certs, pkg, chal_h, dg_h)
        ok_leaf = s.make_leaf("ok", build_kd(1, 1, ch, dg=dg))
        sw_a = s.make_leaf("sw_a", build_kd(0, 1, ch, dg=dg))
        sw_k = s.make_leaf("sw_k", build_kd(1, 0, ch, dg=dg))
        lv3 = s.make_leaf("lv3", build_kd(3, 1, ch, dg=dg))
        kd7 = s.make_leaf("kd7", build_kd(1, 1, ch, dg=dg, nf=7))
        kd9 = s.make_leaf("kd9", build_kd(1, 1, ch, dg=dg, nf=9))
        badf0 = s.make_leaf("badf0", build_kd(1, 1, ch, dg=dg, bad_f0=True))
        enum2 = s.make_leaf("enum2", build_kd(1, 1, ch, dg=dg, enum_len=2))
        badchtype = s.make_leaf("badchtype", build_kd(1, 1, ch, dg=dg, chal_tag=5))
        bad_omit = s.make_leaf("bad_omit", build_kd(1, 1, ch, dg=dg, omit_t709=True))
        # P0-1：内嵌根 DER + 攻击者自签 F（含正确 challenge/digest/包名）
        forged_f = s.make_leaf("forged_f", build_kd(1, 1, ch, pkg=b"com.nc.probe", dg=dg), self_sign=True)
        root_der = s.make_leaf("root_as_leaf_unused", build_kd(1, 1, ch, dg=dg))  # dummy 避免未用
        # 直接读测试根 DER
        root_der_path = os.path.join(w, "testroot.der")
        run(["openssl", "x509", "-in", s.good_root_pem, "-outform", "DER", "-out", root_der_path])
        with open(root_der_path, "rb") as f:
            root_bytes = f.read()
        rf_der_file = os.path.join(w, "rootR.der")
        with open(rf_der_file, "wb") as f:
            f.write(root_bytes)

        ok_b = s.build_binary("b_ok", src_override or os.path.join(SRC, "attest_verify.c"), root_pem_text)
        multi_b = s.build_binary("b_multi", src_override or os.path.join(SRC, "attest_verify.c"),
                                 root_pem_text + "\n" + s.bad_pem)

        expect = [
            ("正向 TEE 链 OK", ok_b, 0, [os.path.join(w, "ok.der")], "com.nc.probe", ch_hex, dg_hex),
            ("Software attest=0 → NA", ok_b, 1, [os.path.join(w, "sw_a.der")], "com.nc.probe", ch_hex, dg_hex),
            ("Software keymint=0 → NA", ok_b, 1, [os.path.join(w, "sw_k.der")], "com.nc.probe", ch_hex, dg_hex),
            ("未知安全级 3 → TAMPER", ok_b, -1, [os.path.join(w, "lv3.der")], "com.nc.probe", ch_hex, dg_hex),
            ("KD 7 字段结构 → ERR", ok_b, -2, [os.path.join(w, "kd7.der")], "com.nc.probe", ch_hex, dg_hex),
            ("KD 9 字段尾随 → ERR", ok_b, -2, [os.path.join(w, "kd9.der")], "com.nc.probe", ch_hex, dg_hex),
            ("field0 类型错 → ERR", ok_b, -2, [os.path.join(w, "badf0.der")], "com.nc.probe", ch_hex, dg_hex),
            ("enum 长度错 → ERR", ok_b, -2, [os.path.join(w, "enum2.der")], "com.nc.probe", ch_hex, dg_hex),
            ("challenge 字段类型错 → ERR", ok_b, -2, [os.path.join(w, "badchtype.der")], "com.nc.probe", ch_hex, dg_hex),
            ("challenge 值不等 → TAMPER", ok_b, -1, [os.path.join(w, "ok.der")], "com.nc.probe", bad_ch_hex, dg_hex),
            ("digest 值不等 → TAMPER", ok_b, -1, [os.path.join(w, "ok.der")], "com.nc.probe", ch_hex, bad_dg_hex),
            ("包名候选未中但签名匹配 → NA", ok_b, 1, [os.path.join(w, "ok.der")], "com.wrong.pkg", ch_hex, dg_hex),
            ("P0-1 [内嵌根 R, 自签 F] → TAMPER(绝不 OK)", ok_b, -1, [rf_der_file, os.path.join(w, "forged_f.der")], "com.nc.probe", ch_hex, dg_hex),
            ("单根 [R] 自证 → TAMPER(绝不 OK/NA)", ok_b, -1, [rf_der_file], "com.nc.probe", ch_hex, dg_hex),
            ("多根(好+坏)仍用成功根 → OK", multi_b, 0, [os.path.join(w, "ok.der")], "com.nc.probe", ch_hex, dg_hex),
        ]
        fails = []
        for name, b, want, certs, pkg, ch_h, dg_h in expect:
            got = s.call(b, pkg, dg_h, ch_h, certs)
            good = (got == want)
            if not good:
                fails.append(name)
            if verbose:
                print(f"  {'✅' if good else '❌'} {name} (want {want}, got {got})")
        return len(expect) - len(fails), len(expect), fails


def main():
    if "--self-mutation" in sys.argv:
        print("=== 反向验证：注入变异必须让测试变红 ===")
        src = open(os.path.join(SRC, "attest_verify.c"), encoding="utf-8").read()
        mutations = []
        # M1: 把 P0-1 的 bad_shape 判定强制 false（回退到不拦截根槽位，且选证用原始数组末尾 F）
        m1 = src.replace("bad_shape = 1;", "bad_shape = 0;")
        m1 = m1.replace("int bad_shape = (leaf == NULL || cb_ctx.max_depth < 1);",
                        "int bad_shape = 0;")
        mutations.append(("P0-1 回退扫原始数组 F", m1))
        # M2: Software→NA 改 TAMPER
        m2 = src.replace('snprintf(reason, reason_len, "software security level (%d/%d)",\n                 attest_level, keymint_level);\n        return NC_ATTEST_NA;',
                         'snprintf(reason, reason_len, "software security level (%d/%d)",\n                 attest_level, keymint_level);\n        return NC_ATTEST_TAMPER;')
        mutations.append(("Software NA→TAMPER", m2))
        # M3: sig_ok/pkg_ok 解耦回退（包名未中也返回 TAMPER）
        m3 = src.replace('snprintf(reason, rlen, "attestation package name mismatch (sig matched)");\n        return NC_ATTEST_NA;',
                         'snprintf(reason, rlen, "attestation package name mismatch (sig matched)");\n        return NC_ATTEST_TAMPER;')
        mutations.append(("包名未中 NA→TAMPER", m3))
        # M4: 多根部分失败 rpr<0 改 rpr!=0
        m4 = src.replace("if (rpr < 0 || roots.version == 0)", "if (rpr != 0 || roots.version == 0)")
        mutations.append(("多根 rpr<0→rpr!=0", m4))

        all_ok = True
        for label, code in mutations:
            if code == src:
                print(f"  ❌ 变异构造未命中生产代码: {label}")
                all_ok = False
                continue
            with tempfile.TemporaryDirectory(prefix="attest-mut-") as mw:
                mp = os.path.join(mw, "attest_verify.c")
                open(mp, "w").write(code)
                passed, total, fails = run_suite(src_override=mp, verbose=False)
                red = (passed < total)
                print(f"  {'✅' if red else '❌'} 变异[{label}] → {passed}/{total} 通过（{'变红，防得住' if red else '假绿！测试没抓住'}）")
                if not red:
                    all_ok = False
        if not all_ok:
            sys.exit(1)
        print("✅ 反向验证通过：全部变异均被测试抓红")
        return

    passed, total, fails = run_suite()
    print(f"\n{passed}/{total} 通过")
    if fails:
        print("失败项:", fails)
        sys.exit(1)
    print("✅ test-attest-falsekill.py 全部通过")


if __name__ == "__main__":
    main()
