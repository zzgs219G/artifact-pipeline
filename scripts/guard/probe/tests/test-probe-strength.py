#!/usr/bin/env python3
"""test-probe-strength.py — 探针 #5 Key Attestation / #15 v1 签名强度回归

M2（U11）补强后的行为测试：
  ① 宿主机 javac 编译生产 AttestVerify.java + ProbeJarVerify.java（均不依赖
     android.jar），用 openssl 生成测试根/叶证书（叶证书带真实 DER 编码的
     KeyDescription 扩展）和 jarsigner 签名的 JAR，跑：
       - 合法链 + challenge + 包名 + 证书摘要 + TEE 安全级 → OK
       - challenge 错 / 包名错 / 摘要错 / Software 安全级 → MISMATCH
       - 非内嵌根 / 链签名不匹配 → MISMATCH
       - 缺 attestation 扩展 → NA；畸形 DER → ERR
       - v1 JAR：真签名 + 期望指纹 → OK；错指纹 / 篡改条目 / 无签名 → 失败
  ② 源码接线断言：run5 必须调 AttestVerify.verify，不再用旧的字节搜索；
     run15 必须调 ProbeJarVerify.verify 并比对 expectedFp。
  ③ --self-mutation：删掉 challenge / 包名 / Software / 链校验任一检查必须变红。

用法: python3 scripts/guard/probe/tests/test-probe-strength.py [--self-mutation]
"""
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(HERE))))
SRC = os.path.join(ROOT, "scripts", "guard", "probe", "src", "com", "nc", "probe")
ATTEST_JAVA = os.path.join(SRC, "AttestVerify.java")
JAR_JAVA = os.path.join(SRC, "ProbeJarVerify.java")
PROCESS_JAVA = os.path.join(SRC, "ProcessChecks.java")
SIGN_JAVA = os.path.join(SRC, "SignChecks.java")

HARNESS = r'''package com.nc.probe;
import java.nio.file.*;
import java.util.*;
public class StrengthHarness {
    static int fail = 0;
    static void ck(boolean cond, String msg) {
        System.out.println((cond ? "  OK " : "  FAIL ") + msg);
        if (!cond) fail++;
    }
    static byte[] hex(String s) {
        byte[] b = new byte[s.length() / 2];
        for (int i = 0; i < b.length; i++) {
            b[i] = (byte) Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16);
        }
        return b;
    }
    public static void main(String[] args) throws Exception {
        // args: leaf root leafSoft leafNoExt challengeHex pkg expectedHex rootsPem
        //       signedJar tamperedJar unsignedJar jarFp
        byte[] leaf = Files.readAllBytes(Paths.get(args[0]));
        byte[] root = Files.readAllBytes(Paths.get(args[1]));
        byte[] leafSoft = Files.readAllBytes(Paths.get(args[2]));
        byte[] leafNoExt = Files.readAllBytes(Paths.get(args[3]));
        byte[] challenge = hex(args[4]);
        String pkg = args[5];
        byte[] expected = hex(args[6]);
        String rootsPem = new String(Files.readAllBytes(Paths.get(args[7])), "UTF-8");
        byte[][] chain = new byte[][]{leaf, root};

        AttestVerify.Result ok = AttestVerify.verifyWithRoots(
                leaf, chain, challenge, pkg, expected, rootsPem);
        ck(ok.status == AttestVerify.ST_OK, "valid attestation -> OK (" + ok.reason + ")");
        ck(ok.challengeOk && ok.packageOk && ok.digestOk && ok.chainOk, "all sub-checks true");

        byte[] badCh = Arrays.copyOf(challenge, challenge.length);
        badCh[0] ^= 0x55;
        AttestVerify.Result r = AttestVerify.verifyWithRoots(leaf, chain, badCh, pkg, expected, rootsPem);
        ck(r.status == AttestVerify.ST_MISMATCH && r.reason.toLowerCase().contains("challenge"),
                "wrong challenge -> MISMATCH (" + r.reason + ")");

        r = AttestVerify.verifyWithRoots(leaf, chain, challenge, "com.other.app", expected, rootsPem);
        ck(r.status == AttestVerify.ST_MISMATCH && r.reason.contains("package"),
                "wrong package -> MISMATCH (" + r.reason + ")");

        byte[] badDig = Arrays.copyOf(expected, expected.length);
        badDig[31] ^= 0x01;
        r = AttestVerify.verifyWithRoots(leaf, chain, challenge, pkg, badDig, rootsPem);
        ck(r.status == AttestVerify.ST_MISMATCH && r.reason.contains("digest"),
                "wrong cert digest -> MISMATCH (" + r.reason + ")");

        r = AttestVerify.verifyWithRoots(leafSoft, new byte[][]{leafSoft, root},
                challenge, pkg, expected, rootsPem);
        ck(r.status == AttestVerify.ST_NA && r.reason.contains("software"),
                "Software security level -> NA (" + r.reason + ")");

        r = AttestVerify.verifyWithRoots(leafNoExt, new byte[][]{leafNoExt, root},
                challenge, pkg, expected, rootsPem);
        ck(r.status == AttestVerify.ST_NA, "missing extension -> NA (" + r.reason + ")");

        // 畸形 KeyDescription：直接喂坏 DER
        r = AttestVerify.verifyKeyDescription(new byte[]{0x30, 0x05, 0x02, 0x01}, challenge, pkg, expected);
        ck(r.status == AttestVerify.ST_ERR, "malformed DER -> ERR (" + r.reason + ")");

        // 不信任的根（生产 verify 用内嵌 Google 根，测试链必失败）
        r = AttestVerify.verify(leaf, chain, challenge, pkg, expected);
        ck(r.status == AttestVerify.ST_MISMATCH && r.reason.contains("chain"),
                "non-embedded root -> MISMATCH (" + r.reason + ")");

        // 链上证书不匹配
        r = AttestVerify.verifyWithRoots(leaf, new byte[][]{leaf, leafSoft},
                challenge, pkg, expected, rootsPem);
        ck(r.status == AttestVerify.ST_MISMATCH && (r.reason.contains("chain") || r.reason.contains("cert[")),
                "broken chain -> MISMATCH (" + r.reason + ")");

        ck(AttestVerify.EMBEDDED_ROOTS_PEM.split("BEGIN CERTIFICATE").length - 1 == 2,
                "embedded roots count == 2");

        String jarFp = args[11];
        ProbeJarVerify.Result jr = ProbeJarVerify.verify(args[8], jarFp);
        ck(jr.ok && jr.signedEntries > 0, "v1 signed jar + expected fp -> OK (" + jr.reason + ")");
        jr = ProbeJarVerify.verify(args[8], "00".repeat(32));
        ck(!jr.ok, "v1 signed jar + wrong fp -> fail (" + jr.reason + ")");
        jr = ProbeJarVerify.verify(args[9], jarFp);
        ck(!jr.ok, "tampered v1 jar -> fail (" + jr.reason + ")");
        jr = ProbeJarVerify.verify(args[10], jarFp);
        ck(!jr.ok, "unsigned jar -> fail (" + jr.reason + ")");

        if (fail > 0) {
            System.out.println("FAILED " + fail);
            System.exit(1);
        }
        System.out.println("ALL OK");
    }
}
'''


def der_len(n):
    if n < 128:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag, content):
    return tag + der_len(len(content)) + content


def seq(*items):
    return tlv(b"\x30", b"".join(items))


def set_of(*items):
    return tlv(b"\x31", b"".join(items))


def octet(b):
    return tlv(b"\x04", b)


def integer(n):
    return tlv(b"\x02", bytes([n]))


def enum(n):
    return tlv(b"\x0a", bytes([n]))


def make_kd(challenge, pkg, digest, att_level=1, km_level=1):
    appid = seq(
        set_of(seq(octet(pkg.encode()), integer(1))),
        set_of(octet(digest)),
    )
    tag709 = tlv(b"\xbf\x85\x45", octet(appid))  # [709] EXPLICIT OCTET STRING
    return seq(
        integer(3), enum(att_level), integer(4), enum(km_level),
        octet(challenge), octet(b""),
        seq(),          # softwareEnforced
        seq(tag709),    # teeEnforced
    )


def run(cmd, cwd=None, check=True):
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if check and p.returncode != 0:
        raise RuntimeError("cmd failed: %s\n%s\n%s" % (" ".join(cmd), p.stdout, p.stderr))
    return p


def build_fixtures(w):
    challenge = bytes(range(0x10, 0x30))
    pkg = "com.nc.probe"
    digest = bytes((i * 7 + 3) & 0xff for i in range(32))
    kd_ok = make_kd(challenge, pkg, digest)
    kd_soft = make_kd(challenge, pkg, digest, 0, 0)

    def write_cert(name, kd_hex):
        ext = os.path.join(w, name + ".cnf")
        with open(ext, "w") as f:
            f.write("[v3]\nbasicConstraints=CA:FALSE\n")
            if kd_hex is not None:
                f.write("1.3.6.1.4.1.11129.2.1.17=DER:" + kd_hex + "\n")
        key = os.path.join(w, name + ".key")
        csr = os.path.join(w, name + ".csr")
        pem = os.path.join(w, name + ".pem")
        der = os.path.join(w, name + ".der")
        run(["openssl", "req", "-new", "-newkey", "ec", "-pkeyopt",
             "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", key, "-out", csr,
             "-subj", "/CN=" + name])
        run(["openssl", "x509", "-req", "-in", csr, "-CA", os.path.join(w, "root.pem"),
             "-CAkey", os.path.join(w, "root.key"), "-CAcreateserial", "-days", "365",
             "-out", pem, "-extfile", ext, "-extensions", "v3"])
        run(["openssl", "x509", "-in", pem, "-outform", "DER", "-out", der])
        return der

    run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
         "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", os.path.join(w, "root.key"),
         "-out", os.path.join(w, "root.pem"), "-subj", "/CN=TestAttestRoot",
         "-days", "3650", "-addext", "basicConstraints=critical,CA:TRUE",
         "-addext", "keyUsage=critical,keyCertSign"])
    run(["openssl", "x509", "-in", os.path.join(w, "root.pem"), "-outform", "DER",
         "-out", os.path.join(w, "root.der")])

    leaf = write_cert("leaf", kd_ok.hex())
    leaf_soft = write_cert("leafsoft", kd_soft.hex())
    leaf_noext = write_cert("leafnoext", None)

    # v1 signed jar
    jar_dir = os.path.join(w, "jarsrc")
    os.makedirs(jar_dir)
    with open(os.path.join(jar_dir, "classes.dex"), "wb") as f:
        f.write(b"dex\n035\x00" + b"A" * 128)
    unsigned = os.path.join(w, "unsigned.jar")
    with zipfile.ZipFile(unsigned, "w", zipfile.ZIP_DEFLATED) as z:
        z.write(os.path.join(jar_dir, "classes.dex"), "classes.dex")
    ks = os.path.join(w, "jar.jks")
    run(["keytool", "-genkeypair", "-keystore", ks, "-storepass", "android",
         "-keypass", "android", "-alias", "t", "-keyalg", "RSA", "-keysize", "2048",
         "-validity", "3650", "-dname", "CN=JarTest"])
    signed = os.path.join(w, "signed.jar")
    shutil.copyfile(unsigned, signed)
    run(["jarsigner", "-keystore", ks, "-storepass", "android", "-keypass", "android",
         "-sigalg", "SHA256withRSA", "-digestalg", "SHA-256", signed, "t"])
    cert_der = os.path.join(w, "jar.der")
    run(["keytool", "-exportcert", "-alias", "t", "-keystore", ks,
         "-storepass", "android", "-file", cert_der])
    jar_fp = run(["sha256sum", cert_der]).stdout.split()[0].upper()

    tampered = os.path.join(w, "tampered.jar")
    with zipfile.ZipFile(signed) as zin, zipfile.ZipFile(tampered, "w") as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename == "classes.dex":
                data = data[:-1] + b"B"
            zout.writestr(item, data)

    roots_pem = os.path.join(w, "roots.pem")
    shutil.copyfile(os.path.join(w, "root.pem"), roots_pem)
    return {
        "leaf": leaf, "root": os.path.join(w, "root.der"),
        "leafSoft": leaf_soft, "leafNoExt": leaf_noext,
        "challenge": challenge.hex(), "pkg": pkg, "digest": digest.hex(),
        "rootsPem": roots_pem, "signed": signed, "tampered": tampered,
        "unsigned": unsigned, "jarFp": jar_fp,
    }


def run_harness(attest_src, jar_src, w):
    hdir = os.path.join(w, "harness")
    os.makedirs(hdir, exist_ok=True)
    shutil.copyfile(attest_src, os.path.join(hdir, "AttestVerify.java"))
    shutil.copyfile(jar_src, os.path.join(hdir, "ProbeJarVerify.java"))
    open(os.path.join(hdir, "StrengthHarness.java"), "w").write(HARNESS)
    cls = os.path.join(hdir, "classes")
    os.makedirs(cls, exist_ok=True)
    r = subprocess.run(["javac", "-encoding", "UTF-8", "-d", cls,
                        os.path.join(hdir, "AttestVerify.java"),
                        os.path.join(hdir, "ProbeJarVerify.java"),
                        os.path.join(hdir, "StrengthHarness.java")],
                       capture_output=True, text=True)
    if r.returncode != 0:
        return False, "javac failed:\n" + r.stderr
    fx = build_fixtures(w)
    args = ["java", "-cp", cls, "com.nc.probe.StrengthHarness",
            fx["leaf"], fx["root"], fx["leafSoft"], fx["leafNoExt"],
            fx["challenge"], fx["pkg"], fx["digest"], fx["rootsPem"],
            fx["signed"], fx["tampered"], fx["unsigned"], fx["jarFp"]]
    p = subprocess.run(args, capture_output=True, text=True, timeout=120)
    return p.returncode == 0, p.stdout + p.stderr


def source_checks():
    at = open(ATTEST_JAVA, encoding="utf-8").read()
    pj = open(JAR_JAVA, encoding="utf-8").read()
    pc = open(PROCESS_JAVA, encoding="utf-8").read()
    sc = open(SIGN_JAVA, encoding="utf-8").read()
    checks = [
        ("AttestVerify 纯 Java（不 import android）", "\nimport android" not in at),
        ("ProbeJarVerify 纯 Java（不 import android）", "\nimport android" not in pj),
        ("run5 调用 AttestVerify.verify", "AttestVerify.verify(" in pc),
        ("run5 不再用扩展字节搜索 expectedFp", "indexOfBytes(haystack" not in pc),
        ("run15 调用 ProbeJarVerify.verify(path, ex)", "ProbeJarVerify.verify(path, ex)" in sc),
        ("run15 v1 必须验签通过才算有 v1", "boolean v1Ok = !v1Present || jar.ok;" in sc),
        ("run15 至少 v2/v3 之一", "boolean strongOk = hasV2 || hasV3;" in sc),
        ("run15 比对 expectedFp", "matchesExpected(certs, ex)" in sc),
    ]
    bad = 0
    for name, cond in checks:
        print(("  ✅ " if cond else "  ❌ ") + name)
        if not cond:
            bad += 1
    return bad


def main():
    if "--self-mutation" in sys.argv:
        print("=== 反向验证：删掉任一校验必须让宿主测试变红 ===")
        src = open(ATTEST_JAVA, encoding="utf-8").read()
        mutations = [
            ("challenge", 'if (kdBytes[f4.valOff + i] != challenge[i]) {',
             'if (false && kdBytes[f4.valOff + i] != challenge[i]) {'),
            ("package", 'if (!pkgOk) {', 'if (false && !pkgOk) {'),
            ("software", 'if (attLevel == 0 || kmLevel == 0) {',
             'if (false && (attLevel == 0 || kmLevel == 0)) {'),
            ("chain", 'String chainErr = verifyChain(chainDers, rootsPem);',
             'String chainErr = null;'),
        ]
        for name, old, new in mutations:
            if old not in src:
                print("  ❌ 变异未命中生产代码: " + name)
                sys.exit(1)
            with tempfile.TemporaryDirectory(prefix="probe-mut-") as mw:
                mp = os.path.join(mw, "AttestVerify.java")
                open(mp, "w", encoding="utf-8").write(src.replace(old, new, 1))
                ok, out = run_harness(mp, JAR_JAVA, mw)
                red = not ok
                print(("  ✅ " if red else "  ❌ ") + "变异[" + name + "] → "
                      + ("变红" if red else "假绿！"))
                if not red:
                    print(out)
                    sys.exit(1)
        print("✅ 探针强度反向验证通过")
        return

    print("[① 宿主行为测试：AttestVerify / ProbeJarVerify]")
    with tempfile.TemporaryDirectory(prefix="probe-strength-") as w:
        ok, out = run_harness(ATTEST_JAVA, JAR_JAVA, w)
    print(out.strip())
    if not ok:
        sys.exit(1)

    print("[② 源码接线断言]")
    if source_checks():
        sys.exit(1)
    print("✅ test-probe-strength.py 全部通过")


if __name__ == "__main__":
    main()
