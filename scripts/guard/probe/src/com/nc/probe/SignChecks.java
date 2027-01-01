package com.nc.probe;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Build;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/** 签名类探针实现（检查项 1/3/7/13/15/19/20）。 */
public final class SignChecks {
    private SignChecks() {
    }

    /** API>=28 用 GET_SIGNING_CERTIFICATES，否则退回 GET_SIGNATURES。 */
    private static int signFlags() {
        if (Build.VERSION.SDK_INT >= 28) {
            return PackageManager.GET_SIGNING_CERTIFICATES;
        }
        return PackageManager.GET_SIGNATURES;
    }

    private static String fpOrDash(String fp) {
        return fp == null || fp.isEmpty() ? "-" : fp;
    }

    private static String joinFp(List<String> fps) {
        if (fps == null || fps.isEmpty()) return "-";
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < fps.size(); i++) {
            if (i > 0) sb.append(", ");
            sb.append(fps.get(i));
        }
        return sb.toString();
    }

    private static boolean matchesExpected(List<String> actual, String expectedFp) {
        String ex = ProbeUtil.norm(expectedFp);
        if (ex == null || ex.isEmpty()) return false;
        if (actual == null) return false;
        for (String a : actual) {
            if (ex.equals(ProbeUtil.norm(a))) return true;
        }
        return false;
    }

    private static boolean containsFp(List<String> actual, String expectedFp) {
        String ex = ProbeUtil.norm(expectedFp);
        if (ex == null || ex.isEmpty()) return false;
        if (actual == null) return false;
        for (String a : actual) {
            if (ex.equals(ProbeUtil.norm(a))) return true;
        }
        return false;
    }

    // ───────────────────── 1. PackageManager ─────────────────────

    public static ProbeResult run1(Context ctx, String expectedFp, String expectedKeyFp) {
        ProbeResult r = new ProbeResult("PackageManager");
        try {
            String pkg = ctx.getPackageName();
            PackageInfo pi = ctx.getPackageManager().getPackageInfo(pkg, signFlags());
            List<String> actual = ProbeUtil.fingerprints(pi);
            String original = fpOrDash(ProbeUtil.norm(expectedFp));
            r.value("Original: " + original + "\nActual: " + joinFp(actual));

            String ex = ProbeUtil.norm(expectedFp);
            if (ex == null || ex.isEmpty()) {
                return r.status(ProbeUtil.NA).detail("未提供期望指纹");
            }
            if (actual.isEmpty()) {
                return r.status(ProbeUtil.NA)
                        .detail("PackageManager 未返回签名者（pkg=" + pkg + "）");
            }
            boolean ok = matchesExpected(actual, ex);
            return r.status(ok ? ProbeUtil.OK : ProbeUtil.MISMATCH)
                    .detail("来源：PackageManager（" + pkg + "）\n"
                            + "签名比对：" + (ok ? "一致 ✓" : "不一致 ✗"));
        } catch (Throwable t) {
            return r.status(ProbeUtil.ERR)
                    .detail(t.getClass().getSimpleName() + ": " + t.getMessage());
        }
    }

    // ───────────────────── 3. 直接读 APK 文件 ─────────────────────

    public static ProbeResult run3(Context ctx, String expectedFp, String expectedKeyFp) {
        ProbeResult r = new ProbeResult("直接读 APK 文件");
        try {
            String path = ctx.getApplicationInfo().sourceDir;
            ProbeUtil.ApkCerts c = ProbeUtil.parseApk(path);

            // 强检测：用子进程 sh 环境变量传路径读真实安装包（cmdline 不含路径，
            // 绕过 native exec argv 重写 / IO 重定向），与当前进程读到的字节比对。
            // 两边都流式算 SHA-256，不把整个 APK 读进内存（大包不会 OOM）。
            StreamDigest viaProc = digestViaSubprocess(path);
            StreamDigest viaSelf = digestSelf(path);
            boolean ioUntested = viaProc == null || viaSelf == null;
            if (!ioUntested && !viaSelf.sha256.equals(viaProc.sha256)) {
                r.status(ProbeUtil.MISMATCH)
                        .value("v1: " + fpOrDash(c.v1) + "\nv2: " + fpOrDash(c.v2)
                                + "\nv3: " + fpOrDash(c.v3))
                        .detail("IO 重定向/替换检测：进程内读取与真实 base.apk 字节不一致 ✗\n"
                                + "self=" + viaSelf.bytes + " B subprocess=" + viaProc.bytes + " B\n路径：" + path);
                return r;
            }

            r.value("v1: " + fpOrDash(c.v1) + "\n"
                    + "v2: " + fpOrDash(c.v2) + "\n"
                    + "v3: " + fpOrDash(c.v3));

            int[] v1 = ProbeUtil.verifyV1Manifest(path);
            String v1Chain = v1[0] < 0 ? "v1 全链：读取失败"
                    : "v1 全链：校验 " + v1[0] + " 项，异常 " + v1[1] + " 项";
            String errText = c.errors.isEmpty() ? "" : "解析告警：" + c.errors.toString();

            List<String> certs = new ArrayList<>();
            if (c.v1 != null) certs.add(c.v1);
            if (c.v2 != null) certs.add(c.v2);
            if (c.v3 != null) certs.add(c.v3);

            String ex = ProbeUtil.norm(expectedFp);
            if (ex == null || ex.isEmpty()) {
                return r.status(ProbeUtil.NA)
                        .detail("未提供期望指纹\n" + v1Chain
                                + (errText.isEmpty() ? "" : "\n" + errText));
            }
            if (certs.isEmpty()) {
                ProbeResult pr = r.status(errText.isEmpty() ? ProbeUtil.NA : ProbeUtil.ERR)
                        .detail(v1Chain + (errText.isEmpty() ? "" : "\n" + errText));
                return pr;
            }
            boolean match = matchesExpected(certs, ex);
            boolean v1Bad = (v1[0] > 0 && v1[1] > 0) || v1[0] < 0;
            StringBuilder detail = new StringBuilder();
            detail.append("路径：").append(path).append('\n');
            detail.append("签名比对：").append(match ? "一致 ✓" : "不一致 ✗").append('\n');
            detail.append(v1Chain).append(v1Bad ? "（条目摘要异常 ✗）" : "");
            detail.append("\nIO 字节对比：").append(ioUntested
                    ? "不可用（self=" + (viaSelf == null ? "null" : viaSelf.bytes + " B")
                            + " subprocess=" + (viaProc == null ? "null" : viaProc.bytes + " B") + "）"
                    : "一致 ✓");
            if (!errText.isEmpty()) detail.append('\n').append(errText);
            boolean ok = match && !v1Bad;
            if (ok && ioUntested) {
                return r.status(ProbeUtil.NA).detail(detail.toString());
            }
            return r.status(ok ? ProbeUtil.OK : ProbeUtil.MISMATCH)
                    .detail(detail.toString());
        } catch (Throwable t) {
            return r.status(ProbeUtil.ERR)
                    .detail(t.getClass().getSimpleName() + ": " + t.getMessage());
        }
    }

    // ───────────────────── 7. MANIFEST 摘要校验 ─────────────────────

    public static ProbeResult run7(Context ctx, String expectedFp, String expectedKeyFp) {
        ProbeResult r = new ProbeResult("MANIFEST 摘要校验");
        try {
            String path = ctx.getApplicationInfo().sourceDir;
            int[] cnt = ProbeUtil.verifyV1Manifest(path);
            int checked = cnt[0];
            int bad = cnt[1];
            r.value("校验 " + checked + " 项，异常 " + bad + " 项");

            if (checked < 0) {
                return r.status(ProbeUtil.ERR)
                        .detail("读取 MANIFEST.MF 失败（APK 损坏或 IO 异常）");
            }
            if (checked == 0) {
                return r.status(ProbeUtil.NA)
                        .detail("未找到可校验的 v1 MANIFEST.MF 条目摘要（" + path + "）");
            }
            if (bad == 0) {
                return r.status(ProbeUtil.OK).detail("条目摘要全部一致");
            }
            List<String> badNames = collectBadManifestNames(path);
            String names = badNames.isEmpty() ? "不可用" : joinNames(badNames);
            return r.status(ProbeUtil.MISMATCH).detail("被改动：" + names);
        } catch (Throwable t) {
            return r.status(ProbeUtil.ERR)
                    .detail(t.getClass().getSimpleName() + ": " + t.getMessage());
        }
    }

    private static final class StreamDigest {
        String sha256;
        long bytes;
    }

    private static StreamDigest digestSelf(String path) {
        java.io.FileInputStream in = null;
        try {
            in = new java.io.FileInputStream(path);
            return digestStream(in);
        } catch (Throwable t) {
            return null;
        } finally {
            if (in != null) try { in.close(); } catch (Throwable ignored) {}
        }
    }

    private static StreamDigest digestViaSubprocess(String path) {
        Process p = null;
        try {
            ProcessBuilder pb = new ProcessBuilder("sh", "-c", "cat \"$NC_SRC\"", "sh")
                    .redirectErrorStream(false);
            pb.environment().put("NC_SRC", path);
            final Process proc = pb.start();
            p = proc;
            // 排空 stderr，防止子进程写满管道阻塞 waitFor。
            Thread drain = new Thread(new Runnable() {
                @Override
                public void run() {
                    InputStream es = proc.getErrorStream();
                    if (es == null) return;
                    try {
                        byte[] b = new byte[1024];
                        while (es.read(b) > 0) { /* discard */ }
                    } catch (Throwable ignored) {
                    } finally {
                        try { es.close(); } catch (Throwable ignored) {}
                    }
                }
            }, "nc-probe-stderr");
            drain.setDaemon(true);
            drain.start();
            InputStream is = proc.getInputStream();
            StreamDigest d;
            try {
                d = digestStream(is);
            } finally {
                try { is.close(); } catch (Throwable ignored) {}
            }
            int rc = proc.waitFor();
            proc.destroy();
            if (rc != 0) return null;
            return d;
        } catch (Throwable t) {
            if (p != null) try { p.destroy(); } catch (Throwable ignored) {}
            return null;
        }
    }

    private static StreamDigest digestStream(InputStream in) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] b = new byte[8192];
        long total = 0;
        int n;
        while ((n = in.read(b)) > 0) {
            md.update(b, 0, n);
            total += n;
        }
        StreamDigest d = new StreamDigest();
        d.sha256 = ProbeUtil.hex(md.digest());
        d.bytes = total;
        return d;
    }

    /** 独立复扫一遍以列出异常条目名（计数仍以 ProbeUtil.verifyV1Manifest 为准）。 */
    private static List<String> collectBadManifestNames(String apkPath) {
        return ProbeUtil.v1ManifestBadNames(apkPath);
    }

    private static String joinNames(List<String> names) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < names.size(); i++) {
            if (i > 0) sb.append(", ");
            if (i >= 10) {
                sb.append("…（共 ").append(names.size()).append(" 项）");
                break;
            }
            sb.append(names.get(i));
        }
        return sb.toString();
    }

    // ───────────────────── 13. 签名公钥指纹 ─────────────────────

    public static ProbeResult run13(Context ctx, String expectedFp, String expectedKeyFp) {
        ProbeResult r = new ProbeResult("签名公钥指纹");
        try {
            String ex = ProbeUtil.norm(expectedKeyFp);
            String path = ctx.getApplicationInfo().sourceDir;
            ProbeUtil.ApkCerts c = ProbeUtil.parseApk(path);

            String keyFp = null;
            byte[] der = c.v2Der != null ? c.v2Der : (c.v3Der != null ? c.v3Der : c.v1Der);
            if (der != null) keyFp = ProbeUtil.pubKeyFp(der);
            if (keyFp == null && c.v3Der != null && c.v3Der != der) {
                keyFp = ProbeUtil.pubKeyFp(c.v3Der);
            }
            if (keyFp == null && c.v1Der != null && c.v1Der != der) {
                keyFp = ProbeUtil.pubKeyFp(c.v1Der);
            }

            r.value(fpOrDash(keyFp));
            if (ex == null || ex.isEmpty()) {
                return r.status(ProbeUtil.NA)
                        .detail("未提供期望公钥指纹（期望：-）");
            }
            if (keyFp == null) {
                return r.status(ProbeUtil.NA)
                        .detail("无法从 APK 提取证书公钥（" + path + "）"
                                + (c.errors.isEmpty() ? "" : "\n" + c.errors));
            }
            boolean ok = ex.equals(ProbeUtil.norm(keyFp));
            return r.status(ok ? ProbeUtil.OK : ProbeUtil.MISMATCH)
                    .detail("期望：" + ex + "\n实际：" + ProbeUtil.norm(keyFp)
                            + "\n公钥比对：" + (ok ? "一致 ✓" : "不一致 ✗"));
        } catch (Throwable t) {
            return r.status(ProbeUtil.ERR)
                    .detail(t.getClass().getSimpleName() + ": " + t.getMessage());
        }
    }

    // ───────────────────── 15. 签名方案齐全度 ─────────────────────

    public static ProbeResult run15(Context ctx, String expectedFp, String expectedKeyFp) {
        ProbeResult r = new ProbeResult("签名方案齐全度");
        try {
            String path = ctx.getApplicationInfo().sourceDir;
            ProbeUtil.ApkCerts c = ProbeUtil.parseApk(path);
            String ex = ProbeUtil.norm(expectedFp);
            ProbeJarVerify.Result jar = ProbeJarVerify.verify(path, ex);

            boolean v1Present = c.v1 != null;
            boolean hasV2 = c.v2 != null;
            boolean hasV3 = c.v3 != null;
            boolean v1Ok = !v1Present || jar.ok;
            boolean strongOk = hasV2 || hasV3;

            int signerCount = -1;
            String pmErr = null;
            try {
                String pkg = ctx.getPackageName();
                PackageInfo pi = ctx.getPackageManager().getPackageInfo(pkg, signFlags());
                Signature[] arr = ProbeUtil.signers(pi);
                signerCount = arr == null ? 0 : arr.length;
            } catch (Throwable t) {
                pmErr = t.getClass().getSimpleName() + ": " + t.getMessage();
            }

            r.value("v1=" + (v1Present ? "有" : "无")
                    + (v1Present && !jar.ok ? "(验签失败)" : "")
                    + "  v2=" + (hasV2 ? "有" : "无")
                    + "  v3=" + (hasV3 ? "有" : "无")
                    + "  签名者=" + signerCount);

            boolean hasExpected = ex != null && !ex.isEmpty();
            List<String> certs = new ArrayList<>();
            if (c.v1 != null) certs.add(c.v1);
            if (c.v2 != null) certs.add(c.v2);
            if (c.v3 != null) certs.add(c.v3);
            boolean fpOk = hasExpected && !certs.isEmpty() && matchesExpected(certs, ex);
            boolean jarFpOk = !v1Present
                    || (jar.ok && (jar.certFps.isEmpty() || !hasExpected
                    || containsFp(jar.certFps, ex)));
            // v1 可选（v2/v3-only APK 合法）；有 v1 必须验签通过；至少要有 v2 或 v3。
            boolean ok = hasExpected && strongOk && v1Ok
                    && signerCount == 1 && fpOk && jarFpOk;
            if (!hasExpected) {
                r.status(ProbeUtil.NA).detail("未提供期望指纹");
                return r;
            }

            StringBuilder detail = new StringBuilder();
            detail.append("方案：").append(strongOk ? "v2/v3 至少一项 ✓" : "缺 v2/v3 ✗")
                    .append(v1Present ? (jar.ok ? " · v1 验签通过 ✓" : " · v1 验签失败 ✗") : " · 无 v1");
            detail.append("\nv1 JAR 验签：").append(jar.reason);
            detail.append("\n证书指纹比对：").append(fpOk ? "一致 ✓" : "不一致 ✗");
            detail.append("\n签名者唯一：").append(signerCount == 1 ? "是 ✓" : "否 ✗");
            if (pmErr != null) detail.append("\nPackageManager 读取失败：").append(pmErr);
            if (!c.errors.isEmpty()) detail.append("\n解析告警：").append(c.errors);
            return r.status(ok ? ProbeUtil.OK : ProbeUtil.MISMATCH).detail(detail.toString());
        } catch (Throwable t) {
            return r.status(ProbeUtil.ERR)
                    .detail(t.getClass().getSimpleName() + ": " + t.getMessage());
        }
    }

    // ───────────────────── 19. 归档解析 ─────────────────────

    public static ProbeResult run19(Context ctx, String expectedFp, String expectedKeyFp) {
        ProbeResult r = new ProbeResult("归档解析");
        try {
            String path = ctx.getApplicationInfo().sourceDir;
            PackageInfo pi = ctx.getPackageManager().getPackageArchiveInfo(path, signFlags());
            if (pi == null) {
                return r.status(ProbeUtil.NA)
                        .value("getPackageArchiveInfo 返回 null")
                        .detail(path);
            }
            List<String> actual = ProbeUtil.fingerprints(pi);
            r.value("Original: " + fpOrDash(ProbeUtil.norm(expectedFp))
                    + "\nActual: " + joinFp(actual));

            // 强检测：反射调用 getPackageArchiveInfo 不会被构建期 smali 调用点改写覆盖
            String refNote = "";
            try {
                java.lang.reflect.Method m = PackageManager.class.getMethod(
                        "getPackageArchiveInfo", String.class, int.class);
                Object rpi = m.invoke(ctx.getPackageManager(), path, signFlags());
                if (rpi == null) {
                    return r.status(ProbeUtil.MISMATCH)
                            .detail("反射调用 getPackageArchiveInfo 返回 null（调用点改写未覆盖反射路径）");
                }
                List<String> ractual = ProbeUtil.fingerprints((PackageInfo) rpi);
                refNote = "\n反射路径：" + joinFp(ractual);
                String rex = ProbeUtil.norm(expectedFp);
                if (rex != null && !rex.isEmpty() && !matchesExpected(ractual, rex)) {
                    return r.status(ProbeUtil.MISMATCH)
                            .detail("反射调用 getPackageArchiveInfo 签名不一致：" + joinFp(ractual));
                }
            } catch (Throwable t) {
                refNote = "\n反射路径异常：" + t.getClass().getSimpleName() + ": " + t.getMessage();
            }

            String ex = ProbeUtil.norm(expectedFp);
            if (ex == null || ex.isEmpty()) {
                return r.status(ProbeUtil.NA).detail("未提供期望指纹（" + path + "）");
            }
            if (actual.isEmpty()) {
                return r.status(ProbeUtil.NA)
                        .detail("归档解析未取出签名者（" + path + "）");
            }
            boolean ok = matchesExpected(actual, ex);
            return r.status(ok ? ProbeUtil.OK : ProbeUtil.MISMATCH)
                    .detail("路径：" + path + "\n签名比对："
                            + (ok ? "一致 ✓" : "不一致 ✗") + refNote);
        } catch (Throwable t) {
            return r.status(ProbeUtil.ERR)
                    .detail(t.getClass().getSimpleName() + ": " + t.getMessage());
        }
    }

    // ───────────────────── 20. 私有副本签名解析 ─────────────────────

    public static ProbeResult run20(Context ctx, String expectedFp, String expectedKeyFp) {
        ProbeResult r = new ProbeResult("私有副本签名解析");
        File dst = null;
        try {
            String sourceDir = ctx.getApplicationInfo().sourceDir;
            String mapsPath = ProbeUtil.mapsBaseApk(ctx);
            if (mapsPath == null || mapsPath.isEmpty()) {
                return r.status(ProbeUtil.NA)
                        .value("maps 未定位到 base.apk")
                        .detail("sourceDir=" + sourceDir);
            }
            File dir = ctx.getDir("hcc", 0);
            if (dir == null) {
                return r.status(ProbeUtil.ERR)
                        .value("无法创建私有目录")
                        .detail("mapsPath=" + mapsPath);
            }
            if (!dir.exists()) dir.mkdirs();
            dst = new File(dir, "hc");
            if (dst.exists()) dst.delete();

            Process proc = new ProcessBuilder("cp", mapsPath, dst.getAbsolutePath())
                    .redirectErrorStream(true)
                    .start();
            int rc = proc.waitFor();
            try {
                InputStream in = proc.getInputStream();
                if (in != null) in.close();
                proc.getErrorStream().close();
                proc.getOutputStream().close();
            } catch (Throwable ignored) {
            }
            if (rc != 0 || !dst.exists()) {
                return r.status(ProbeUtil.ERR)
                        .value("复制失败 rc=" + rc)
                        .detail("src=" + mapsPath + "\ndst=" + dst.getAbsolutePath());
            }

            // 通道 A：PackageManager 解析副本
            List<String> fpA = new ArrayList<>();
            PackageInfo pi = ctx.getPackageManager().getPackageArchiveInfo(
                    dst.getAbsolutePath(), signFlags());
            if (pi != null) fpA = ProbeUtil.fingerprints(pi);

            // 通道 B：纯 Java 解析副本（v2/v3 优先，退回 v1）
            ProbeUtil.ApkCerts certs = ProbeUtil.parseApk(dst.getAbsolutePath());
            List<String> fpB = new ArrayList<>();
            if (certs.v2 != null) fpB.add(certs.v2);
            if (certs.v3 != null && !fpB.contains(certs.v3)) fpB.add(certs.v3);
            if (fpB.isEmpty() && certs.v1 != null) fpB.add(certs.v1);

            boolean crossOk = ProbeUtil.intersects(fpA, fpB);
            String ex = ProbeUtil.norm(expectedFp);
            boolean hasExpected = ex != null && !ex.isEmpty();
            boolean expectedOk = hasExpected
                    && (matchesExpected(fpA, ex) || matchesExpected(fpB, ex));
            boolean mtimeOk = mtimeEquals(sourceDir, mapsPath);

            r.value("A: " + joinFp(fpA) + "\nB: " + joinFp(fpB));

            StringBuilder detail = new StringBuilder();
            detail.append("通道A 系统解析：").append(joinFp(fpA))
                    .append("（").append(fpA.isEmpty() ? "无结果" : "已取到").append("）\n");
            detail.append("通道B 纯Java解析：").append(joinFp(fpB))
                    .append("（").append(fpB.isEmpty() ? "无结果" : "已取到").append("）\n");
            detail.append("通道交叉：").append(crossOk ? "一致 ✓" : "不一致 ✗").append('\n');
            if (!hasExpected) {
                detail.append("签名比对：未提供期望指纹\n");
            } else {
                detail.append("签名比对：")
                        .append(expectedOk ? "与 Original 一致 ✓" : "与 Original 不一致 ✗")
                        .append('\n');
            }
            detail.append("mtime 交叉：").append(mtimeOk ? "通过" : "不通过");

            if (fpA.isEmpty() && fpB.isEmpty()) {
                return r.status(ProbeUtil.ERR).detail(detail.toString());
            }
            boolean ok = crossOk && mtimeOk && (!hasExpected || expectedOk);
            return r.status(ok ? ProbeUtil.OK : ProbeUtil.MISMATCH)
                    .detail(detail.toString());
        } catch (Throwable t) {
            return r.status(ProbeUtil.ERR)
                    .detail(t.getClass().getSimpleName() + ": " + t.getMessage());
        }
    }

    private static boolean mtimeEquals(String a, String b) {
        try {
            if (a == null || b == null) return false;
            File fa = new File(a);
            File fb = new File(b);
            if (!fa.exists() || !fb.exists()) return false;
            long ma = fa.lastModified();
            long mb = fb.lastModified();
            return ma > 0 && mb > 0 && ma == mb;
        } catch (Throwable t) {
            return false;
        }
    }
}
