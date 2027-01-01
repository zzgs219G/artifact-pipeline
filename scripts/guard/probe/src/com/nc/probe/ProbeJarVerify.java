package com.nc.probe;

import java.io.File;
import java.io.InputStream;
import java.security.MessageDigest;
import java.security.cert.Certificate;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.Locale;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

/**
 * #15 的 v1 JAR 签名真实校验（纯 java.util.jar，不 import android，宿主可测）。
 *
 * 旧 run15 只看 META-INF/*.RSA 能不能解析出证书（c.v1 != null）就当「有 v1」，
 * 伪造一个未签名的 .RSA 或篡改 dex 后 MANIFEST 摘要对不上都能通过。
 * 这里用 JarFile(verify=true) 逐个读取非 META-INF 条目：
 *   - 触发 Android/JDK 自带 JAR 验签（SF 对 MANIFEST 的摘要、RSA 对 SF 的签名、
 *     MANIFEST 对每个条目的摘要）；
 *   - 要求每个条目都带签名证书，且证书 SHA-256 命中 expectedFp；
 *   - 要求 .SF 与 .RSA/.DSA/.EC 块都存在、MANIFEST.MF 可读。
 */
final class ProbeJarVerify {
    private ProbeJarVerify() {
    }

    static final class Result {
        boolean ok;
        String reason = "";
        int signedEntries;
        final List<String> certFps = new ArrayList<>();
    }

    static Result verify(String apkPath, String expectedFp) {
        Result r = new Result();
        String ex = expectedFp == null ? "" :
                expectedFp.replace(":", "").replaceAll("\\s+", "").toUpperCase(Locale.US);
        JarFile jf = null;
        try {
            jf = new JarFile(new File(apkPath), true);
            if (jf.getManifest() == null) {
                return fail(r, "MANIFEST.MF 缺失");
            }
            boolean sawSf = false;
            boolean sawBlock = false;
            Enumeration<JarEntry> en = jf.entries();
            while (en.hasMoreElements()) {
                JarEntry e = en.nextElement();
                String name = e.getName();
                if (e.isDirectory()) continue;
                if (name.startsWith("META-INF/")) {
                    String up = name.toUpperCase(Locale.US);
                    if (up.endsWith(".SF")) sawSf = true;
                    if (up.endsWith(".RSA") || up.endsWith(".DSA") || up.endsWith(".EC")) {
                        sawBlock = true;
                    }
                    continue;
                }
                InputStream in = jf.getInputStream(e);
                try {
                    byte[] buf = new byte[8192];
                    while (in.read(buf) > 0) {
                        // 读完整条目以触发摘要/签名校验
                    }
                } finally {
                    try { in.close(); } catch (Throwable ignored) {}
                }
                Certificate[] certs = e.getCertificates();
                if (certs == null || certs.length == 0) {
                    return fail(r, "条目未签名或摘要不符: " + name);
                }
                boolean matched = ex.isEmpty();
                for (Certificate c : certs) {
                    String fp = sha256Hex(c.getEncoded());
                    if (fp != null && !r.certFps.contains(fp)) r.certFps.add(fp);
                    if (!ex.isEmpty() && ex.equals(fp)) matched = true;
                }
                if (!matched) {
                    return fail(r, "条目签名证书指纹与期望不一致: " + name);
                }
                r.signedEntries++;
            }
            if (!sawSf || !sawBlock) {
                return fail(r, "缺少 META-INF/*.SF 或 *.RSA/.DSA/.EC");
            }
            if (r.signedEntries == 0) {
                return fail(r, "没有可验证的已签名条目");
            }
            r.ok = true;
            r.reason = "v1 JAR 验签通过（" + r.signedEntries + " 个条目）";
            return r;
        } catch (Throwable t) {
            return fail(r, "v1 JAR 验签失败: "
                    + t.getClass().getSimpleName() + ": " + t.getMessage());
        } finally {
            if (jf != null) {
                try { jf.close(); } catch (Throwable ignored) {}
            }
        }
    }

    private static Result fail(Result r, String reason) {
        r.ok = false;
        r.reason = reason == null ? "v1 验签失败" : reason;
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
}
