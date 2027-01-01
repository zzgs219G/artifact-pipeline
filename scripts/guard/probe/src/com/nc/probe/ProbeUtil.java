package com.nc.probe;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.Signature;
import android.content.pm.SigningInfo;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.system.Os;
import android.system.StructStat;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.RandomAccessFile;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/** 探针公共工具：哈希/证书/APK 解析/maps。 */
public final class ProbeUtil {
    private ProbeUtil() {
    }

    public static final String OK = "OK";
    public static final String MISMATCH = "MISMATCH";
    public static final String NA = "NA";
    public static final String ERR = "ERR";

    public static byte[] readAll(InputStream in) throws Exception {
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) > 0) {
                bos.write(buf, 0, n);
            }
            return bos.toByteArray();
        } finally {
            try {
                in.close();
            } catch (Throwable ignored) {
            }
        }
    }

    public static String hex(byte[] b) {
        if (b == null) return null;
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) sb.append(String.format("%02X", x));
        return sb.toString();
    }

    public static String shortHex(String hex, int keep) {
        if (hex == null) return "-";
        String u = hex.toUpperCase(Locale.US);
        if (u.length() <= keep * 2) return u;
        return u.substring(0, keep) + "…" + u.substring(u.length() - keep);
    }

    public static byte[] sha256(byte[] data) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(data);
    }

    public static String sha256Hex(byte[] data) {
        try {
            return hex(sha256(data));
        } catch (Throwable t) {
            return null;
        }
    }

    public static String fp(Signature s) {
        if (s == null) return null;
        return sha256Hex(s.toByteArray());
    }

    public static String norm(String fp) {
        return fp == null ? null : fp.replace(":", "").replaceAll("\\s+", "").toUpperCase(Locale.US);
    }

    public static Signature[] signers(PackageInfo pi) {
        if (pi == null) return null;
        if (Build.VERSION.SDK_INT >= 28) {
            SigningInfo si = pi.signingInfo;
            if (si != null) {
                try {
                    Signature[] arr = si.getApkContentsSigners();
                    if (arr != null && arr.length > 0) return arr;
                } catch (Throwable ignored) {
                }
            }
        }
        return pi.signatures;
    }

    public static List<String> fingerprints(PackageInfo pi) {
        List<String> out = new ArrayList<>();
        Signature[] arr = signers(pi);
        if (arr != null) {
            for (Signature s : arr) {
                String f = fp(s);
                if (f != null) out.add(f);
            }
        }
        return out;
    }

    public static boolean intersects(List<String> a, List<String> b) {
        if (a == null || b == null || a.isEmpty() || b.isEmpty()) return false;
        for (String x : a) {
            String nx = norm(x);
            for (String y : b) {
                if (nx != null && nx.equals(norm(y))) return true;
            }
        }
        return false;
    }

    public static String mapsBaseApk(Context ctx) {
        String pkg = null;
        String source = null;
        try {
            pkg = ctx.getPackageName();
            source = ctx.getApplicationInfo().sourceDir;
        } catch (Throwable ignored) {
        }
        try {
            for (String line : readLines("/proc/self/maps")) {
                String[] p = line.trim().split("\\s+");
                if (p.length < 6) continue;
                String path = p[5];
                if (path.endsWith(" (deleted)")) {
                    path = path.substring(0, path.length() - 10);
                }
                if (path.endsWith("/base.apk")) {
                    if (source != null && path.equals(source)) return path;
                    if (pkg != null && path.contains(pkg)) return path;
                }
            }
        } catch (Throwable ignored) {
        }
        return source;
    }

    public static List<String> readLines(String path) {
        List<String> out = new ArrayList<>();
        try {
            FileInputStream in = new FileInputStream(path);
            try {
                ByteArrayOutputStream bos = new ByteArrayOutputStream();
                byte[] b = new byte[8192];
                int n;
                while ((n = in.read(b)) > 0) {
                    bos.write(b, 0, n);
                }
                String s = new String(bos.toByteArray(), "UTF-8");
                int start = 0;
                for (int i = 0; i < s.length(); i++) {
                    if (s.charAt(i) == '\n') {
                        out.add(s.substring(start, i));
                        start = i + 1;
                    }
                }
                if (start < s.length()) out.add(s.substring(start));
            } finally {
                in.close();
            }
        } catch (Throwable ignored) {
        }
        return out;
    }

    // ───────────────────── APK 解析 ─────────────────────

    public static final class ApkCerts {
        public String v1;
        public String v2;
        public String v3;
        public byte[] v1Der;
        public byte[] v2Der;
        public byte[] v3Der;
        public final List<String> errors = new ArrayList<>();
    }

    private static final byte[] SIG_BLOCK_MAGIC = "APK Sig Block 42".getBytes();

    public static ApkCerts parseApk(String path) {
        ApkCerts c = new ApkCerts();
        try {
            RandomAccessFile raf = new RandomAccessFile(path, "r");
            try {
                FileChannel ch = raf.getChannel();
                long size = ch.size();
                long cdOff = findCentralDirectory(ch, size);
                if (cdOff < 0) {
                    c.errors.add("未找到 EOCD");
                } else if (cdOff >= 32) {
                    parseSigningBlock(ch, cdOff, c);
                }
            } finally {
                raf.close();
            }
        } catch (Throwable t) {
            c.errors.add(t.getClass().getSimpleName() + ": " + t.getMessage());
        }
        // v1：读 META-INF/*.RSA 的 X.509 证书
        try {
            ZipFile zf = new ZipFile(path);
            try {
                java.util.Enumeration<? extends ZipEntry> en = zf.entries();
                while (en.hasMoreElements()) {
                    ZipEntry e = en.nextElement();
                    String n = e.getName().toUpperCase(Locale.US);
                    if (!n.startsWith("META-INF/")) continue;
                    if (!(n.endsWith(".RSA") || n.endsWith(".DSA") || n.endsWith(".EC"))) continue;
                    InputStream in = zf.getInputStream(e);
                    CertificateFactory cf = CertificateFactory.getInstance("X.509");
                    byte[] der = readAll(in);
                    java.util.Collection<? extends java.security.cert.Certificate> certs =
                            cf.generateCertificates(new java.io.ByteArrayInputStream(der));
                    for (java.security.cert.Certificate cc : certs) {
                        byte[] enc = cc.getEncoded();
                        c.v1Der = enc;
                        c.v1 = sha256Hex(enc);
                        break;
                    }
                    if (c.v1 != null) break;
                }
            } finally {
                zf.close();
            }
        } catch (Throwable t) {
            c.errors.add("v1: " + t.getClass().getSimpleName());
        }
        return c;
    }

    private static long findCentralDirectory(FileChannel ch, long size) throws Exception {
        int tail = (int) Math.min(size, 65557L);
        long base = size - tail;
        ByteBuffer bb = ByteBuffer.allocate(tail).order(ByteOrder.LITTLE_ENDIAN);
        ch.read(bb, base);
        bb.flip();
        for (int i = tail - 22; i >= 0; i--) {
            if (bb.getInt(i) == 0x06054b50) {
                int cdOff = bb.getInt(i + 16);
                int cdSize = bb.getInt(i + 12);
                int commentLen = bb.getShort(i + 20) & 0xffff;
                if (i + 22 + commentLen == tail && cdOff > 0 && cdSize > 0) {
                    return cdOff & 0xffffffffL;
                }
            }
        }
        return -1;
    }

    private static void parseSigningBlock(FileChannel ch, long cdOff, ApkCerts c) throws Exception {
        ByteBuffer footer = ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN);
        ch.read(footer, cdOff - 24);
        footer.flip();
        long blockSize = footer.getLong();
        byte[] magic = new byte[16];
        footer.get(magic);
        if (!java.util.Arrays.equals(magic, SIG_BLOCK_MAGIC)) return;
        long total = blockSize + 8;
        if (total < 24 || total > cdOff) return;
        long start = cdOff - total;
        ByteBuffer whole = ByteBuffer.allocate((int) total).order(ByteOrder.LITTLE_ENDIAN);
        ch.read(whole, start);
        whole.flip();
        whole.getLong(); // leading size
        while (whole.remaining() >= 12) {
            long len = whole.getLong();
            if (len < 4 || len > whole.remaining()) break;
            int id = whole.getInt();
            int valueLen = (int) (len - 4);
            int pos = whole.position();
            byte[] value = new byte[valueLen];
            whole.get(value);
            if (id == 0x7109871a || id == 0xf05368c0) {
                try {
                    byte[] der = firstCertFromScheme(value);
                    if (der != null) {
                        if (id == 0x7109871a) {
                            c.v2Der = der;
                            c.v2 = sha256Hex(der);
                        } else {
                            c.v3Der = der;
                            c.v3 = sha256Hex(der);
                        }
                    }
                } catch (Throwable ignored) {
                }
            }
            whole.position(pos + valueLen);
        }
    }

    /** 从 v2/v3 scheme value 里取第一个 signer 的第一张证书 DER。 */
    private static byte[] firstCertFromScheme(byte[] value) throws Exception {
        ByteBuffer b = ByteBuffer.wrap(value).order(ByteOrder.LITTLE_ENDIAN);
        byte[] signers = lenPrefixed(b);
        if (signers == null) return null;
        ByteBuffer sb = ByteBuffer.wrap(signers).order(ByteOrder.LITTLE_ENDIAN);
        byte[] signer = lenPrefixed(sb);
        if (signer == null) return null;
        ByteBuffer sigb = ByteBuffer.wrap(signer).order(ByteOrder.LITTLE_ENDIAN);
        byte[] signedData = lenPrefixed(sigb);
        if (signedData == null) return null;
        ByteBuffer db = ByteBuffer.wrap(signedData).order(ByteOrder.LITTLE_ENDIAN);
        byte[] digests = lenPrefixed(db);
        if (digests == null) return null;
        byte[] certs = lenPrefixed(db);
        if (certs == null) return null;
        ByteBuffer cb = ByteBuffer.wrap(certs).order(ByteOrder.LITTLE_ENDIAN);
        return lenPrefixed(cb);
    }

    private static byte[] lenPrefixed(ByteBuffer b) {
        if (b.remaining() < 4) return null;
        int len = b.getInt();
        if (len < 0 || len > b.remaining()) return null;
        byte[] out = new byte[len];
        b.get(out);
        return out;
    }

    public static X509Certificate certFromDer(byte[] der) {
        if (der == null) return null;
        try {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            return (X509Certificate) cf.generateCertificate(
                    new java.io.ByteArrayInputStream(der));
        } catch (Throwable t) {
            return null;
        }
    }

    public static String pubKeyFp(byte[] certDer) {
        try {
            X509Certificate c = certFromDer(certDer);
            if (c == null) return null;
            return sha256Hex(c.getPublicKey().getEncoded());
        } catch (Throwable t) {
            return null;
        }
    }

    private static String digestAlgorithm(String alg) {
        if (alg == null) return null;
        String u = alg.trim().toUpperCase(Locale.US).replace('_', '-');
        if (u.equals("SHA-256") || u.equals("SHA256")) return "SHA-256";
        if (u.equals("SHA-1") || u.equals("SHA1")) return "SHA-1";
        if (u.equals("SHA-512") || u.equals("SHA512")) return "SHA-512";
        if (u.equals("SHA-384") || u.equals("SHA384")) return "SHA-384";
        if (u.equals("MD5")) return "MD5";
        return null;
    }

    private static List<String> unfoldLines(String text) {
        List<String> out = new ArrayList<>();
        for (String raw : text.split("\\r\\n|\\n|\\r")) {
            if (raw.startsWith(" ") && !out.isEmpty()) {
                int last = out.size() - 1;
                out.set(last, out.get(last) + raw.substring(1));
            } else {
                out.add(raw);
            }
        }
        return out;
    }

    private static String digestEntry(ZipFile zf, ZipEntry e, String jca) throws Exception {
        MessageDigest md = MessageDigest.getInstance(jca);
        InputStream in = zf.getInputStream(e);
        try {
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) > 0) md.update(buf, 0, n);
        } finally {
            try { in.close(); } catch (Throwable ignored) {}
        }
        return android.util.Base64.encodeToString(md.digest(), android.util.Base64.NO_WRAP);
    }

    /** 校验 v1 MANIFEST.MF 条目摘要，返回 {checked, bad}；支持 SHA-1/SHA-256/SHA-384/SHA-512/MD5。 */
    public static int[] verifyV1Manifest(String apkPath) {
        return verifyV1Manifest(apkPath, null);
    }

    public static List<String> v1ManifestBadNames(String apkPath) {
        List<String> bad = new ArrayList<>();
        verifyV1Manifest(apkPath, bad);
        return bad;
    }

    private static int[] verifyV1Manifest(String apkPath, List<String> badOut) {
        int checked = 0;
        int bad = 0;
        try {
            ZipFile zf = new ZipFile(apkPath);
            try {
                ZipEntry mf = zf.getEntry("META-INF/MANIFEST.MF");
                if (mf == null) return new int[]{0, 0};
                InputStream in = zf.getInputStream(mf);
                byte[] all = readAll(in);
                String text = new String(all, "UTF-8");
                String name = null;
                for (String line : unfoldLines(text)) {
                    if (line.startsWith("Name: ")) {
                        name = line.substring(6).trim();
                        continue;
                    }
                    if (name == null) continue;
                    int di = line.indexOf("-Digest: ");
                    if (di <= 0) continue;
                    String jca = digestAlgorithm(line.substring(0, di));
                    if (jca == null) continue;
                    String expected = line.substring(di + 9).trim();
                    ZipEntry e = zf.getEntry(name);
                    checked++;
                    if (e == null) {
                        // MANIFEST 引用了条目但 APK 里已删除：属于篡改，不能静默跳过。
                        bad++;
                        if (badOut != null && !badOut.contains(name)) badOut.add(name);
                        continue;
                    }
                    String actual = digestEntry(zf, e, jca);
                    if (!actual.equals(expected)) {
                        bad++;
                        if (badOut != null && !badOut.contains(name)) badOut.add(name);
                    }
                }
            } finally {
                zf.close();
            }
        } catch (Throwable ignored) {
            return new int[]{-1, 0};
        }
        return new int[]{checked, bad};
    }

    public static Map<String, Object> statInfo(String path) {
        Map<String, Object> m = new LinkedHashMap<>();
        try {
            StructStat st = Os.stat(path);
            m.put("ino", st.st_ino);
            m.put("dev", st.st_dev);
            m.put("uid", st.st_uid);
            m.put("gid", st.st_gid);
            m.put("size", st.st_size);
            m.put("mtime", st.st_mtime * 1000L);
        } catch (Throwable ignored) {
        }
        return m;
    }
}
