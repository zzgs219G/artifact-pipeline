package com.nc.probe;

import java.io.ByteArrayInputStream;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

/**
 * #5 Key Attestation 的纯 Java 校验核心（不 import android，可在宿主机 javac 跑测试）。
 *
 * 旧实现只在扩展原始字节里搜 expectedFp 的 32 字节，不比对随机 challenge、
 * 不校验证书链、不验包名/签名摘要结构，Software 安全级也报 OK —— 重放旧链或
 * 软件伪造都能骗过。这里按 Android KeyDescription ASN.1 严格解析：
 *
 *   KeyDescription ::= SEQUENCE {
 *     attestationVersion INTEGER,
 *     attestationSecurityLevel ENUMERATED,   // 0=Software(判失败) 1=TEE 2=StrongBox
 *     keymasterVersion INTEGER,
 *     keymasterSecurityLevel ENUMERATED,
 *     attestationChallenge OCTET STRING,     // 必须等于本次生成的随机 challenge
 *     uniqueId OCTET STRING,
 *     softwareEnforced AuthorizationList,
 *     teeEnforced AuthorizationList }
 *
 * AuthorizationList 里找 [709] attestationApplicationId：
 *   AttestationApplicationId ::= SEQUENCE {
 *     packageInfos SET OF SEQUENCE { packageName OCTET STRING, version INTEGER },
 *     signatureDigests SET OF OCTET STRING }
 * 包名必须等于当前包名，signatureDigests 必须含原证书 DER 的 SHA-256。
 *
 * 证书链：逐级验签 + 到期时间 + 必须落到内嵌的 Google Hardware Attestation
 * 根证书（RSA / Key Attestation CA1 ECDSA；与 guard C++ attest 同一组根）。
 */
final class AttestVerify {
    private AttestVerify() {
    }

    static final String ATTESTATION_OID = "1.3.6.1.4.1.11129.2.1.17";

    static final int ST_OK = 0;
    static final int ST_MISMATCH = 1;
    static final int ST_ERR = 2;
    static final int ST_NA = 3;

    static final String EMBEDDED_ROOTS_PEM =
            "-----BEGIN CERTIFICATE-----\n" +
            "MIIFHDCCAwSgAwIBAgIJAPHBcqaZ6vUdMA0GCSqGSIb3DQEBCwUAMBsxGTAXBgNV\n" +
            "BAUTEGY5MjAwOWU4NTNiNmIwNDUwHhcNMjIwMzIwMTgwNzQ4WhcNNDIwMzE1MTgw\n" +
            "NzQ4WjAbMRkwFwYDVQQFExBmOTIwMDllODUzYjZiMDQ1MIICIjANBgkqhkiG9w0B\n" +
            "AQEFAAOCAg8AMIICCgKCAgEAr7bHgiuxpwHsK7Qui8xUFmOr75gvMsd/dTEDDJdS\n" +
            "Sxtf6An7xyqpRR90PL2abxM1dEqlXnf2tqw1Ne4Xwl5jlRfdnJLmN0pTy/4lj4/7\n" +
            "tv0Sk3iiKkypnEUtR6WfMgH0QZfKHM1+di+y9TFRtv6y//0rb+T+W8a9nsNL/ggj\n" +
            "nar86461qO0rOs2cXjp3kOG1FEJ5MVmFmBGtnrKpa73XpXyTqRxB/M0n1n/W9nGq\n" +
            "C4FSYa04T6N5RIZGBN2z2MT5IKGbFlbC8UrW0DxW7AYImQQcHtGl/m00QLVWutHQ\n" +
            "oVJYnFPlXTcHYvASLu+RhhsbDmxMgJJ0mcDpvsC4PjvB+TxywElgS70vE0XmLD+O\n" +
            "JtvsBslHZvPBKCOdT0MS+tgSOIfga+z1Z1g7+DVagf7quvmag8jfPioyKvxnK/Eg\n" +
            "sTUVi2ghzq8wm27ud/mIM7AY2qEORR8Go3TVB4HzWQgpZrt3i5MIlCaY504LzSRi\n" +
            "igHCzAPlHws+W0rB5N+er5/2pJKnfBSDiCiFAVtCLOZ7gLiMm0jhO2B6tUXHI/+M\n" +
            "RPjy02i59lINMRRev56GKtcd9qO/0kUJWdZTdA2XoS82ixPvZtXQpUpuL12ab+9E\n" +
            "aDK8Z4RHJYYfCT3Q5vNAXaiWQ+8PTWm2QgBR/bkwSWc+NpUFgNPN9PvQi8WEg5Um\n" +
            "AGMCAwEAAaNjMGEwHQYDVR0OBBYEFDZh4QB8iAUJUYtEbEf/GkzJ6k8SMB8GA1Ud\n" +
            "IwQYMBaAFDZh4QB8iAUJUYtEbEf/GkzJ6k8SMA8GA1UdEwEB/wQFMAMBAf8wDgYD\n" +
            "VR0PAQH/BAQDAgIEMA0GCSqGSIb3DQEBCwUAA4ICAQB8cMqTllHc8U+qCrOlg3H7\n" +
            "174lmaCsbo/bJ0C17JEgMLb4kvrqsXZs01U3mB/qABg/1t5Pd5AORHARs1hhqGIC\n" +
            "W/nKMav574f9rZN4PC2ZlufGXb7sIdJpGiO9ctRhiLuYuly10JccUZGEHpHSYM2G\n" +
            "tkgYbZba6lsCPYAAP83cyDV+1aOkTf1RCp/lM0PKvmxYN10RYsK631jrleGdcdkx\n" +
            "oSK//mSQbgcWnmAEZrzHoF1/0gso1HZgIn0YLzVhLSA/iXCX4QT2h3J5z3znluKG\n" +
            "1nv8NQdxei2DIIhASWfu804CA96cQKTTlaae2fweqXjdN1/v2nqOhngNyz1361mF\n" +
            "mr4XmaKH/ItTwOe72NI9ZcwS1lVaCvsIkTDCEXdm9rCNPAY10iTunIHFXRh+7KPz\n" +
            "lHGewCq/8TOohBRn0/NNfh7uRslOSZ/xKbN9tMBtw37Z8d2vvnXq/YWdsm1+JLVw\n" +
            "n6yYD/yacNJBlwpddla8eaVMjsF6nBnIgQOf9zKSe06nSTqvgwUHosgOECZJZ1Eu\n" +
            "zbH4yswbt02tKtKEFhx+v+OTge/06V+jGsqTWLsfrOCNLuA8H++z+pUENmpqnnHo\n" +
            "vaI47gC+TNpkgYGkkBT6B/m/U01BuOBBTzhIlMEZq9qkDWuM2cA5kW5V3FJUcfHn\n" +
            "w1IdYIg2Wxg7yHcQZemFQg==\n" +
            "-----END CERTIFICATE-----\n" +
            "-----BEGIN CERTIFICATE-----\n" +
            "MIICIjCCAaigAwIBAgIRAISp0Cl7DrWK5/8OgN52BgUwCgYIKoZIzj0EAwMwUjEc\n" +
            "MBoGA1UEAwwTS2V5IEF0dGVzdGF0aW9uIENBMTEQMA4GA1UECwwHQW5kcm9pZDET\n" +
            "MBEGA1UECgwKR29vZ2xlIExMQzELMAkGA1UEBhMCVVMwHhcNMjUwNzE3MjIzMjE4\n" +
            "WhcNMzUwNzE1MjIzMjE4WjBSMRwwGgYDVQQDDBNLZXkgQXR0ZXN0YXRpb24gQ0Ex\n" +
            "MRAwDgYDVQQLDAdBbmRyb2lkMRMwEQYDVQQKDApHb29nbGUgTExDMQswCQYDVQQG\n" +
            "EwJVUzB2MBAGByqGSM49AgEGBSuBBAAiA2IABCPaI3FO3z5bBQo8cuiEas4HjqCt\n" +
            "G/mLFfRT0MsIssPBEEU5Cfbt6sH5yOAxqEi5QagpU1yX4HwnGb7OtBYpDTB57uH5\n" +
            "Eczm34A5FNijV3s0/f0UPl7zbJcTx6xwqMIRq6NCMEAwDwYDVR0TAQH/BAUwAwEB\n" +
            "/zAOBgNVHQ8BAf8EBAMCAQYwHQYDVR0OBBYEFFIyuyz7RkOb3NaBqQ5lZuA0QepA\n" +
            "MAoGCCqGSM49BAMDA2gAMGUCMETfjPO/HwqReR2CS7p0ZWoD/LHs6hDi422opifH\n" +
            "EUaYLxwGlT9SLdjkVpz0UUOR5wIxAIoGyxGKRHVTpqpGRFiJtQEOOTp/+s1GcxeY\n" +
            "uR2zh/80lQyu9vAFCj6E4AXc+osmRg==\n" +
            "-----END CERTIFICATE-----\n";


    static final class Result {
        int status = ST_ERR;
        String reason = "";
        int attestationLevel = -1;
        int keymasterLevel = -1;
        boolean challengeOk;
        boolean packageOk;
        boolean digestOk;
        boolean chainOk;
        String levelText = "未知";
    }

    static Result verify(byte[] leafDer, byte[][] chainDers, byte[] challenge,
                         String packageName, byte[] expectedCertSha256) {
        return verifyWithRoots(leafDer, chainDers, challenge, packageName,
                expectedCertSha256, EMBEDDED_ROOTS_PEM);
    }

    /** 同 verify，但允许注入根证书（宿主机测试用）。 */
    static Result verifyWithRoots(byte[] leafDer, byte[][] chainDers, byte[] challenge,
                                  String packageName, byte[] expectedCertSha256,
                                  String rootsPem) {
        Result r = new Result();
        if (leafDer == null || leafDer.length == 0) {
            return fail(r, ST_ERR, "leaf certificate empty");
        }
        if (challenge == null || challenge.length == 0) {
            return fail(r, ST_ERR, "challenge empty");
        }
        if (packageName == null || packageName.isEmpty()) {
            return fail(r, ST_ERR, "package name empty");
        }
        if (expectedCertSha256 == null || expectedCertSha256.length != 32) {
            return fail(r, ST_ERR, "expected cert sha256 empty/invalid");
        }
        X509Certificate leaf = parseCert(leafDer);
        if (leaf == null) return fail(r, ST_ERR, "leaf certificate parse failed");
        byte[] ext;
        try {
            ext = leaf.getExtensionValue(ATTESTATION_OID);
        } catch (Throwable t) {
            return fail(r, ST_ERR, "getExtensionValue failed: " + t.getMessage());
        }
        if (ext == null || ext.length == 0) {
            return fail(r, ST_NA, "attestation extension missing");
        }
        Result kd = verifyKeyDescription(ext, challenge, packageName, expectedCertSha256);
        if (kd.status != ST_OK) return kd;
        r = kd;
        if (chainDers == null || chainDers.length == 0) {
            return fail(r, ST_MISMATCH, "certificate chain empty");
        }
        if (!Arrays.equals(chainDers[0], leafDer)) {
            return fail(r, ST_ERR, "chain leaf != cert[0]");
        }
        String chainErr = verifyChain(chainDers, rootsPem);
        if (chainErr != null) {
            return fail(r, ST_MISMATCH, chainErr);
        }
        r.chainOk = true;
        r.status = ST_OK;
        r.reason = "ok";
        return r;
    }

    /** 解析并校验 KeyDescription（可带外层 OCTET STRING 包装）。 */
    static Result verifyKeyDescription(byte[] encoded, byte[] challenge,
                                       String packageName, byte[] expectedCertSha256) {
        Result r = new Result();
        if (encoded == null || encoded.length == 0) {
            return fail(r, ST_ERR, "KeyDescription empty");
        }
        byte[] kdBytes = encoded;
        try {
            for (int i = 0; i < 3 && kdBytes.length >= 2 && (kdBytes[0] & 0xff) == 0x04; i++) {
                Der d = readDer(kdBytes, 0, kdBytes.length);
                if (d == null || d.total != kdBytes.length) break;
                byte[] inner = new byte[d.len];
                System.arraycopy(kdBytes, d.valOff, inner, 0, d.len);
                kdBytes = inner;
            }
        } catch (Throwable ignored) {
        }
        Der outer;
        try {
            outer = readDer(kdBytes, 0, kdBytes.length);
        } catch (Throwable t) {
            return fail(r, ST_ERR, "KeyDescription DER: " + t.getMessage());
        }
        if (outer == null || outer.cls != 0 || !outer.constructed || outer.tag != 16
                || outer.total != kdBytes.length) {
            return fail(r, ST_ERR, "invalid KeyDescription SEQUENCE");
        }
        List<Der> fields = new ArrayList<>();
        try {
            int p = outer.valOff;
            int end = outer.valOff + outer.len;
            while (p < end) {
                Der f = readDer(kdBytes, p, end);
                if (f == null) return fail(r, ST_ERR, "truncated KeyDescription");
                fields.add(f);
                p += f.total;
            }
        } catch (Throwable t) {
            return fail(r, ST_ERR, "KeyDescription fields: " + t.getMessage());
        }
        if (fields.size() != 8) {
            return fail(r, ST_ERR, "KeyDescription field count " + fields.size());
        }
        Der f0 = fields.get(0), f1 = fields.get(1), f2 = fields.get(2), f3 = fields.get(3);
        Der f4 = fields.get(4), f5 = fields.get(5), f6 = fields.get(6), f7 = fields.get(7);
        if (!isPrim(f0, 2) || !isPrim(f2, 2) || !isPrim(f5, 4)
                || !isPrim(f1, 10) || f1.len != 1
                || !isPrim(f3, 10) || f3.len != 1
                || f6.cls != 0 || !f6.constructed || f6.tag != 16
                || f7.cls != 0 || !f7.constructed || f7.tag != 16) {
            return fail(r, ST_ERR, "invalid KeyDescription field types");
        }
        int attLevel = kdBytes[f1.valOff] & 0xff;
        int kmLevel = kdBytes[f3.valOff] & 0xff;
        r.attestationLevel = attLevel;
        r.keymasterLevel = kmLevel;
        r.levelText = levelName(attLevel) + "/" + levelName(kmLevel);
        if (attLevel == 0 || kmLevel == 0) {
            // 模拟器/无硬件 KeyMint 设备：属于设备不支持硬件证明，不是篡改证据。
            return fail(r, ST_NA, "software attestation unsupported (" + attLevel + "/" + kmLevel + ")");
        }
        if ((attLevel != 1 && attLevel != 2) || (kmLevel != 1 && kmLevel != 2)) {
            return fail(r, ST_MISMATCH, "invalid security level (" + attLevel + "/" + kmLevel + ")");
        }
        if (!isPrim(f4, 4)) {
            return fail(r, ST_ERR, "invalid attestationChallenge type");
        }
        if (f4.len != challenge.length) {
            return fail(r, ST_MISMATCH, "attestationChallenge length mismatch");
        }
        for (int i = 0; i < f4.len; i++) {
            if (kdBytes[f4.valOff + i] != challenge[i]) {
                return fail(r, ST_MISMATCH, "attestationChallenge mismatch");
            }
        }
        r.challengeOk = true;

        byte[] appId = null;
        int appIdOff = -1, appIdLen = -1;
        int[] found = findTag(kdBytes, f6, 709);
        if (found == null) found = findTag(kdBytes, f7, 709);
        if (found == null) {
            return fail(r, ST_ERR, "attestationApplicationId missing");
        }
        appIdOff = found[0];
        appIdLen = found[1];
        if (appIdLen <= 0) {
            return fail(r, ST_ERR, "attestationApplicationId empty");
        }
        appId = new byte[appIdLen];
        System.arraycopy(kdBytes, appIdOff, appId, 0, appIdLen);
        return checkAppId(appId, packageName, expectedCertSha256, r);
    }

    private static Result checkAppId(byte[] appId, String packageName,
                                     byte[] expectedCertSha256, Result r) {
        Der seq;
        try {
            seq = readDer(appId, 0, appId.length);
        } catch (Throwable t) {
            return fail(r, ST_ERR, "AttestationApplicationId DER: " + t.getMessage());
        }
        if (seq == null || seq.cls != 0 || !seq.constructed || seq.tag != 16
                || seq.total != appId.length) {
            return fail(r, ST_ERR, "invalid AttestationApplicationId SEQUENCE");
        }
        Der pkgs, digs;
        try {
            pkgs = readDer(appId, seq.valOff, seq.valOff + seq.len);
            if (pkgs == null) return fail(r, ST_ERR, "missing packageInfos");
            digs = readDer(appId, seq.valOff + pkgs.total, seq.valOff + seq.len);
            if (digs == null) return fail(r, ST_ERR, "missing signatureDigests");
            if (seq.valOff + pkgs.total + digs.total != seq.valOff + seq.len) {
                return fail(r, ST_ERR, "trailing AttestationApplicationId bytes");
            }
        } catch (Throwable t) {
            return fail(r, ST_ERR, "AttestationApplicationId sets: " + t.getMessage());
        }
        if (pkgs.cls != 0 || !pkgs.constructed || pkgs.tag != 17
                || digs.cls != 0 || !digs.constructed || digs.tag != 17) {
            return fail(r, ST_ERR, "invalid AttestationApplicationId sets");
        }
        boolean pkgOk = false;
        int p = pkgs.valOff, end = pkgs.valOff + pkgs.len;
        while (p < end) {
            Der info;
            try {
                info = readDer(appId, p, end);
            } catch (Throwable t) {
                return fail(r, ST_ERR, "package_info DER: " + t.getMessage());
            }
            if (info == null || info.cls != 0 || !info.constructed || info.tag != 16) {
                return fail(r, ST_ERR, "invalid package_info");
            }
            p += info.total;
            Der name;
            try {
                name = readDer(appId, info.valOff, info.valOff + info.len);
            } catch (Throwable t) {
                return fail(r, ST_ERR, "package_name DER: " + t.getMessage());
            }
            if (name == null || !isPrim(name, 4)) {
                return fail(r, ST_ERR, "invalid package_name");
            }
            byte[] pn = packageName.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            if (name.len == pn.length) {
                boolean same = true;
                for (int i = 0; i < pn.length; i++) {
                    if (appId[name.valOff + i] != pn[i]) { same = false; break; }
                }
                if (same) pkgOk = true;
            }
        }
        boolean digestOk = false;
        p = digs.valOff;
        end = digs.valOff + digs.len;
        while (p < end) {
            Der sig;
            try {
                sig = readDer(appId, p, end);
            } catch (Throwable t) {
                return fail(r, ST_ERR, "signature_digest DER: " + t.getMessage());
            }
            if (sig == null || !isPrim(sig, 4)) {
                return fail(r, ST_ERR, "invalid signature_digest");
            }
            p += sig.total;
            if (sig.len == 32) {
                boolean same = true;
                for (int i = 0; i < 32; i++) {
                    if (appId[sig.valOff + i] != expectedCertSha256[i]) { same = false; break; }
                }
                if (same) digestOk = true;
            }
        }
        r.packageOk = pkgOk;
        r.digestOk = digestOk;
        if (!digestOk) {
            return fail(r, ST_MISMATCH, "attestation signature digest mismatch");
        }
        if (!pkgOk) {
            return fail(r, ST_MISMATCH, "attestation package name mismatch");
        }
        r.status = ST_OK;
        r.reason = "ok";
        return r;
    }

    /** 返回 tag 内容的 {offset,len}；兼容 EXPLICIT（constructed 包一层 OCTET STRING）与 primitive。 */
    private static int[] findTag(byte[] buf, Der list, int tag) {
        try {
            int p = list.valOff;
            int end = list.valOff + list.len;
            while (p < end) {
                Der d = readDer(buf, p, end);
                if (d == null) return null;
                p += d.total;
                if (d.cls == 2 && d.tag == tag) {
                    if (d.constructed) {
                        Der inner = readDer(buf, d.valOff, d.valOff + d.len);
                        if (inner != null && isPrim(inner, 4)) {
                            return new int[]{inner.valOff, inner.len};
                        }
                        return null;
                    }
                    return new int[]{d.valOff, d.len};
                }
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    /** 验证证书链；返回 null=通过，否则返回失败原因。 */
    static String verifyChain(byte[][] chainDers, String rootsPem) {
        if (chainDers == null || chainDers.length < 2) return "certificate chain too short";
        X509Certificate[] chain = new X509Certificate[chainDers.length];
        for (int i = 0; i < chainDers.length; i++) {
            chain[i] = parseCert(chainDers[i]);
            if (chain[i] == null) return "cert[" + i + "] parse failed";
            try {
                chain[i].checkValidity();
            } catch (Throwable t) {
                return "cert[" + i + "] not valid: " + t.getMessage();
            }
        }
        List<X509Certificate> roots = parseRoots(rootsPem);
        if (roots.isEmpty()) return "no embedded roots";
        for (int i = 0; i + 1 < chain.length; i++) {
            try {
                if (!chain[i].getIssuerX500Principal().equals(
                        chain[i + 1].getSubjectX500Principal())) {
                    return "cert[" + i + "] issuer != cert[" + (i + 1) + "] subject";
                }
                chain[i].verify(chain[i + 1].getPublicKey());
            } catch (Throwable t) {
                return "cert[" + i + "] signature invalid: " + t.getMessage();
            }
        }
        X509Certificate last = chain[chain.length - 1];
        byte[] lastDer = chainDers[chainDers.length - 1];
        for (X509Certificate root : roots) {
            try {
                if (Arrays.equals(lastDer, root.getEncoded())) {
                    return null;
                }
            } catch (Throwable ignored) {
            }
        }
        for (X509Certificate root : roots) {
            try {
                if (!last.getIssuerX500Principal().equals(root.getSubjectX500Principal())) {
                    continue;
                }
                last.verify(root.getPublicKey());
                return null;
            } catch (Throwable ignored) {
            }
        }
        return "chain does not terminate at embedded root";
    }

    private static List<X509Certificate> parseRoots(String rootsPem) {
        List<X509Certificate> out = new ArrayList<>();
        if (rootsPem == null || rootsPem.isEmpty()) return out;
        try {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            java.util.Collection<? extends java.security.cert.Certificate> cs =
                    cf.generateCertificates(new ByteArrayInputStream(
                            rootsPem.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
            for (java.security.cert.Certificate c : cs) {
                if (c instanceof X509Certificate) out.add((X509Certificate) c);
            }
        } catch (Throwable ignored) {
        }
        return out;
    }

    private static X509Certificate parseCert(byte[] der) {
        if (der == null || der.length == 0) return null;
        try {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            java.security.cert.Certificate c = cf.generateCertificate(new ByteArrayInputStream(der));
            return (c instanceof X509Certificate) ? (X509Certificate) c : null;
        } catch (Throwable t) {
            return null;
        }
    }

    private static boolean isPrim(Der d, int tag) {
        return d != null && d.cls == 0 && !d.constructed && d.tag == tag;
    }

    private static String levelName(int v) {
        if (v == 0) return "Software";
        if (v == 1) return "TEE";
        if (v == 2) return "StrongBox";
        return "未知(" + v + ")";
    }

    private static Result fail(Result r, int status, String reason) {
        r.status = status;
        r.reason = reason == null ? "error" : reason;
        return r;
    }

    static String sha256Hex(byte[] data) {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(data);
            StringBuilder sb = new StringBuilder(d.length * 2);
            for (byte b : d) sb.append(String.format(Locale.US, "%02X", b & 0xff));
            return sb.toString();
        } catch (Throwable t) {
            return null;
        }
    }

    private static final class Der {
        int cls;
        boolean constructed;
        int tag;
        int valOff;
        int len;
        int total;
    }

    private static Der readDer(byte[] buf, int off, int end) throws Exception {
        if (off < 0 || off >= end || end > buf.length) throw new Exception("DER out of range");
        int p = off;
        int b = buf[p++] & 0xff;
        Der d = new Der();
        d.cls = (b >> 6) & 3;
        d.constructed = ((b >> 5) & 1) != 0;
        d.tag = b & 0x1f;
        if (d.tag == 0x1f) {
            d.tag = 0;
            for (int i = 0; i < 5; i++) {
                if (p >= end) throw new Exception("truncated high tag");
                b = buf[p++] & 0xff;
                d.tag = (d.tag << 7) | (b & 0x7f);
                if ((b & 0x80) == 0) break;
                if (i == 4) throw new Exception("tag too long");
            }
        }
        if (p >= end) throw new Exception("truncated length");
        b = buf[p++] & 0xff;
        int len;
        if ((b & 0x80) != 0) {
            int n = b & 0x7f;
            if (n == 0 || n > 4 || p + n > end) throw new Exception("bad DER length");
            len = 0;
            for (int i = 0; i < n; i++) len = (len << 8) | (buf[p++] & 0xff);
            if (len < 0) throw new Exception("negative DER length");
        } else {
            len = b;
        }
        if (len > end - p) throw new Exception("DER value exceeds buffer");
        d.valOff = p;
        d.len = len;
        d.total = (p - off) + len;
        return d;
    }
}
