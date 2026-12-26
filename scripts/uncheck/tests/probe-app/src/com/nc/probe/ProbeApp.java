/*
 * ProbeApp.java — uncheck 红绿测试的探针 Application。
 *
 * ==== 为什么需要它（2026-11-28，docs/操作手册/签名校验接手文档.md §6 待办 1）====
 * uncheck 的"生效"此前只有两个判据：
 *   ① adb logcat | grep USign 看到 "native hook install OK"（只证明 hook 装上了）
 *   ② 目标 App 业务正常（黑盒，且被 Java 层掩盖过 native 层失效 —— 见
 *      2026-11-27 extractNativeLibs 那个藏了 4 天的事故）
 * 唯一能独立证明"native 重定向真的生效"的是【红绿测试】：
 * 探针 App 自己读自己 APK 的证书指纹，对比：
 *   原签名包(A)         → 指纹 A
 *   直接 B 重签的包      → 指纹 B（对照组，证明探针能分辨）
 *   uncheck(A) + B 重签  → 指纹 A（hook 重定向读 origin.apk 的 A 证书）
 *
 * ==== 输出契约（红绿驱动脚本按这个解析，改动必须同步改脚本）====
 *   logcat tag "ProbeApp"：RESULT file=<hex> pm=<hex>
 *   文件兜底：<外部files>/probe_result.txt 同内容（logcat 丢失时用）
 *
 * ==== 测两条路径（对应 uncheck 的两层 hook）====
 *   file=  ZipFile(getPackageResourcePath()) 读 META-INF/*.[RSA|EC|DSA]
 *          → native IO 重定向层（libusign.so 把 base.apk 的 open 重定向
 *            到 origin.apk，origin 内含原包的 Signing Block）
 *   pm=    PackageManager signingInfo → Java 层三层 hook（CREATOR/PMS 代理/
 *          signingInfo patch）
 * 两条都回到原证书 = 红转绿；任何一条读到 B = 那一层 hook 失效。
 */
package com.nc.probe;

import android.app.Application;
import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.util.Log;

import java.io.File;
import java.io.FileOutputStream;
import java.security.MessageDigest;

public class ProbeApp extends Application {

    private static final String TAG = "ProbeApp";

    @Override
    public void onCreate() {
        super.onCreate();
        try {
            String file = measureFile(this);
            String pm = measurePm(this);
            String line = "RESULT file=" + file + " pm=" + pm;
            Log.i(TAG, line);
            writeFile(this, line);
        } catch (Throwable t) {
            /* 失败也必须留下可判定的行 —— 空输出比错误输出更难排查 */
            String line = "RESULT error=" + t.getClass().getName() + ":" + t.getMessage();
            Log.e(TAG, line);
            try {
                writeFile(this, line);
            } catch (Throwable ignored) {
                /* 连文件都写不了时只剩 logcat 一条路 */
            }
        }
    }

    /** 文件路径：自读 APK 的 Signing Block 里的证书。
     *
     * ⚠️ 为什么必须解析 Signing Block 而不是读 META-INF/*.RSA：
     *   uncheck 的 IO 重定向保的是【Signing Block 里的证书 DER】，
     *   而 .RSA 是 PKCS#7 签名块（v1 遗留），内容与证书 DER 不同。
     *   本测试第一版读 .RSA 拼接 —— 结果"file 路径永远对不上"，因为
     *   它测的对象和 uncheck 保的对象根本不是同一个东西。
     *   现在与 scripts/guard/hash/extract-cert-fp.py 同源：EOCD →
     *   Signing Block → v3(0xf05368c0) 优先 / v2(0x7109871a) →
     *   signer 五层长度前缀 → 第一张证书 DER → SHA-256。
     *
     * IO 走 RandomAccessFile（底层 native open）—— 与 "native so 直接
     * open(base.apk)" 的目标场景同一条被 hook 路径。 */
    static String measureFile(Context ctx) throws Exception {
        String apkPath = ctx.getPackageResourcePath();
        byte[] cert = readFirstCertDer(apkPath);
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        md.update(cert);
        return hex(md.digest());
    }

    /** Signing Block 解析（extract-cert-fp.py 的 Java 对等实现）。
     *
     * 布局（APK v2/v3 规范，全小端）：
     *   EOCD 在文件尾部：PK\x05\x06，cd_off @ +16
     *   Signing Block 紧邻 CD 前：[size:8][pairs...][size:8][magic:16]
     *   pair = [len:8][id:4][value:len-4]
     *   v2/v3 value = [len signers][signers][len signer][signer]
     *                  [len signed_data][signed_data]...
     *   signed_data = [len digests][digests][len certs_blob][certs_blob]
     *   certs_blob  = [len cert][cert]...
     */
    static byte[] readFirstCertDer(String apkPath) throws Exception {
        /* 实现已抽到 SigBlockReader（与宿主对拍测试共用同一份代码，避免抄重复逻辑） */
        return SigBlockReader.readFirstCertDer(apkPath);
    }

    /** PM 路径：问系统"我的签名是什么"。
     *
     * API 28+ 走 signingInfo（含轮换历史，apkContentsSigners 是当前集）；
     * 老系统退 signatures 字段。测试设备 API 37 走前者。 */
    static String measurePm(Context ctx) throws Exception {
        PackageManager pmgr = ctx.getPackageManager();
        PackageInfo pi = pmgr.getPackageInfo(ctx.getPackageName(),
                PackageManager.GET_SIGNING_CERTIFICATES);
        Signature[] sigs;
        if (pi.signingInfo != null) {
            sigs = pi.signingInfo.getApkContentsSigners();
        } else {
            sigs = pi.signatures;
        }
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        if (sigs != null) {
            for (int i = 0; i < sigs.length; i++) {
                md.update(sigs[i].toByteArray());
            }
        }
        return hex(md.digest());
    }

    private static void writeFile(Context ctx, String line) throws Exception {
        File dir = ctx.getExternalFilesDir(null);
        if (dir == null) return;
        if (!dir.exists()) dir.mkdirs();
        FileOutputStream fo = new FileOutputStream(new File(dir, "probe_result.txt"));
        try {
            fo.write((line + "\n").getBytes("UTF-8"));
        } finally {
            fo.close();
        }
    }

    private static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (int i = 0; i < b.length; i++) {
            sb.append(Character.forDigit((b[i] >> 4) & 0xF, 16));
            sb.append(Character.forDigit(b[i] & 0xF, 16));
        }
        return sb.toString();
    }
}