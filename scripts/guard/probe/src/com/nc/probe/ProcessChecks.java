package com.nc.probe;

import android.content.Context;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.content.pm.SigningInfo;
import android.os.Binder;
import android.os.Build;
import android.os.IBinder;
import android.os.IInterface;
import android.os.Parcel;
import android.os.Process;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import java.io.ByteArrayInputStream;
import java.lang.reflect.Array;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 进程/系统层探针：#2 IPackageManager 直连、#4 隔离进程解析、#5 Key Attestation、
 * #14 自实现 Binder 事务取签名、#17 多进程状态一致性、#18 系统类身份自检。
 */
public final class ProcessChecks {

    private ProcessChecks() {
    }

    private static final String CHECK2_TITLE = "IPackageManager 直连";
    private static final String CHECK4_TITLE = "隔离进程解析";
    private static final String CHECK5_TITLE = "Key Attestation";
    private static final String CHECK14_TITLE = "自实现 Binder 事务取签名";
    private static final String CHECK17_TITLE = "多进程状态一致性";
    private static final String CHECK18_TITLE = "系统类身份自检";

    private static final int FLAGS_SIGNING_CERTS = 0x08000000;
    private static final int FLAGS_SIGNATURES = 0x40;
    private static final String ATTESTATION_OID = "1.3.6.1.4.1.11129.2.1.17";
    private static final String ATTEST_ALIAS = "nc_probe_attest";

    // ───────────────────── #2 IPackageManager 直连 ─────────────────────

    public static ProbeResult run2(Context ctx, String expectedFp, String expectedKeyFp) {
        ProbeResult r = new ProbeResult(CHECK2_TITLE);
        try {
            String pkg = ctx.getPackageName();
            int userId = Process.myUid() / 100000;
            int flags = Build.VERSION.SDK_INT >= 28 ? FLAGS_SIGNING_CERTS : FLAGS_SIGNATURES;

            Class<?> at = Class.forName("android.app.ActivityThread");
            Method current = at.getMethod("currentActivityThread");
            Object thread = current.invoke(null);
            if (thread == null) {
                r.status(ProbeUtil.NA).detail(
                        "被拦住：NullPointerException：currentActivityThread 为空（hidden API 限制，本身就是检测信号）");
                return r;
            }
            Method getPm = at.getMethod("getPackageManager");
            Object pm = getPm.invoke(thread);
            if (pm == null) {
                r.status(ProbeUtil.NA).detail(
                        "被拦住：NullPointerException：getPackageManager 为空（hidden API 限制，本身就是检测信号）");
                return r;
            }
            // Android 17 hidden API 会过滤掉 IPackageManager 实现类的 getPackageInfo 反射方法；
            // 改成 asBinder() 后直接 binder.transact(3)（AIDL 签名 String,long,int）。
            IBinder binder = null;
            try {
                binder = ((IInterface) pm).asBinder();
            } catch (Throwable ignored) {
            }
            if (binder == null) {
                try {
                    Method asB = pm.getClass().getMethod("asBinder");
                    asB.setAccessible(true);
                    binder = (IBinder) asB.invoke(pm);
                } catch (Throwable ignored) {
                }
            }
            if (binder == null) {
                r.status(ProbeUtil.NA).detail(
                        "被拦住：NoSuchMethodException：asBinder 不可用（hidden API 限制，本身就是检测信号）");
                return r;
            }
            PackageInfo pi;
            try {
                pi = transactGetPackageInfo(binder, pkg, flags);
            } catch (Throwable t) {
                Throwable c = unwrap(t);
                if (c instanceof CreatorTamperException) {
                    r.status(ProbeUtil.MISMATCH).detail("PackageInfo.CREATOR 异常：" + c.getMessage());
                } else {
                    r.status(ProbeUtil.NA).detail("直连事务不可用：" + c.getClass().getSimpleName() + ": " + c.getMessage());
                }
                return r;
            }
            if (pi == null) {
                r.status(ProbeUtil.NA).value("Original: " + safe(expectedFp) + "\nActual: null")
                        .detail("binder=" + binder.getClass().getName()
                                + " transact(3) 返回 null flags=0x"
                                + Integer.toHexString(flags) + " userId=" + userId);
                return r;
            }
            List<String> actual = ProbeUtil.fingerprints(pi);
            String exp = ProbeUtil.norm(expectedFp);
            boolean ok = (exp != null && !exp.isEmpty())
                    ? containsFp(actual, exp)
                    : !actual.isEmpty();
            r.status(ok ? ProbeUtil.OK : ProbeUtil.MISMATCH)
                    .value("Original: " + safe(expectedFp) + "\nActual: " + join(actual))
                    .detail("ActivityThread#getPackageManager → binder.transact(3) 原始 PackageInfo，binder="
                            + binder.getClass().getName() + " flags=0x"
                            + Integer.toHexString(flags) + " userId=" + userId);
            return r;
        } catch (Throwable t) {
            Throwable c = unwrap(t);
            if (isHiddenApi(c)) {
                r.status(ProbeUtil.NA).detail("被拦住：" + c.getClass().getSimpleName()
                        + "：" + c.getMessage() + "（hidden API 限制，本身就是检测信号）");
            } else {
                r.status(ProbeUtil.ERR).detail(c.getClass().getSimpleName()
                        + ": " + c.getMessage());
            }
            return r;
        }
    }

    private static Method findGetPackageInfo(Class<?> cls) {
        Method fallback = null;
        Class<?> c = cls;
        while (c != null) {
            Method[] ms;
            try {
                ms = c.getDeclaredMethods();
            } catch (Throwable t) {
                ms = new Method[0];
            }
            for (Method m : ms) {
                if (!"getPackageInfo".equals(m.getName())) continue;
                Class<?>[] p = m.getParameterTypes();
                if (p.length != 3) continue;
                if (p[0] != String.class) continue;
                boolean flagOk = p[1] == int.class || p[1] == long.class
                        || p[1] == Integer.class || p[1] == Long.class;
                if (!flagOk || p[2] != int.class) continue;
                if (p[1] == long.class) return m;
                if (fallback == null) fallback = m;
            }
            c = c.getSuperclass();
        }
        if (fallback != null) return fallback;
        try {
            for (Method m : cls.getMethods()) {
                if (!"getPackageInfo".equals(m.getName())) continue;
                Class<?>[] p = m.getParameterTypes();
                if (p.length == 3 && p[0] == String.class
                        && (p[1] == int.class || p[1] == long.class)
                        && p[2] == int.class) {
                    return m;
                }
            }
        } catch (Throwable ignored) {
        }
        return null;
    }

    // ───────────────────── #4 隔离进程解析 ─────────────────────

    public static ProbeResult run4(Context ctx, String expectedFp, String expectedKeyFp) {
        ProbeResult r = new ProbeResult(CHECK4_TITLE);
        Parcel data = Parcel.obtain();
        Parcel reply = Parcel.obtain();
        try {
            String pkg = ctx.getPackageName();
            String sourceDir = ctx.getApplicationInfo().sourceDir;
            data.writeInterfaceToken(ProbeIsolatedBinder.DESCRIPTOR);
            data.writeString(pkg);
            data.writeString(sourceDir);
            String res = transactIsolated(ctx, ProbeIsolatedBinder.TRANSACT_PARSE_APK,
                    data, reply);
            if (res == null) throw new IllegalStateException("隔离服务无返回");
            Map<String, String> kv = ProbeIsolatedBinder.parseKv(res);
            String err = kv.get("err");
            String path = kv.get("path");
            if ((path == null || path.isEmpty()) && err != null && !err.isEmpty()) {
                r.status(ProbeUtil.NA).detail("隔离进程方案不可用：ServiceError(" + err + ")");
                return r;
            }
            if (!eq(path, sourceDir)) {
                r.status(ProbeUtil.ERR)
                        .value("Original: " + safe(sourceDir) + "\nActual: " + safe(path))
                        .detail("打开的 APK 不是本应用：" + safe(path)
                                + "（期望 " + safe(sourceDir) + "）");
                return r;
            }
            String fdlink = kv.get("fdlink");
            if (fdlink != null && !fdlink.isEmpty()
                    && !eq(fdlink, sourceDir)
                    && !fdlink.startsWith("readlink-failed:")) {
                r.status(ProbeUtil.MISMATCH)
                        .value("fdlink=" + safe(fdlink))
                        .detail("隔离进程打开 sourceDir 的 fd 实际指向 " + safe(fdlink)
                                + "（期望 " + safe(sourceDir) + "）— 疑似 IO 重定向");
                return r;
            }
            List<String> actual = new ArrayList<>();
            addIfNonEmpty(actual, kv.get("v1"));
            addIfNonEmpty(actual, kv.get("v2"));
            addIfNonEmpty(actual, kv.get("v3"));
            String exp = ProbeUtil.norm(expectedFp);
            boolean ok;
            if (exp != null && !exp.isEmpty()) {
                ok = containsFp(actual, exp);
            } else {
                try {
                    int flags = Build.VERSION.SDK_INT >= 28
                            ? FLAGS_SIGNING_CERTS : FLAGS_SIGNATURES;
                    PackageInfo pi = ctx.getPackageManager().getPackageInfo(pkg, flags);
                    ok = ProbeUtil.intersects(actual, ProbeUtil.fingerprints(pi));
                } catch (Throwable t) {
                    ok = !actual.isEmpty();
                }
            }
            r.status(ok ? ProbeUtil.OK : ProbeUtil.MISMATCH)
                    .value("Original: " + safe(expectedFp)
                            + "\nActual: v1=" + safe(kv.get("v1"))
                            + " v2=" + safe(kv.get("v2"))
                            + " v3=" + safe(kv.get("v3")))
                    .detail("子进程 uid=" + safe(kv.get("uid"))
                            + "（isolated=" + safe(kv.get("isolated")) + "）");
            return r;
        } catch (Throwable t) {
            Throwable c = unwrap(t);
            r.status(ProbeUtil.NA)
                    .detail("隔离进程方案不可用：" + c.getClass().getSimpleName());
            return r;
        } finally {
            try {
                data.recycle();
            } catch (Throwable ignored) {
            }
            try {
                reply.recycle();
            } catch (Throwable ignored) {
            }
        }
    }

    // ───────────────────── #5 Key Attestation ─────────────────────

    public static ProbeResult run5(Context ctx, String expectedFp, String expectedKeyFp) {
        ProbeResult r = new ProbeResult(CHECK5_TITLE);
        KeyStore ks = null;
        try {
            ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);
            try {
                if (ks.containsAlias(ATTEST_ALIAS)) ks.deleteEntry(ATTEST_ALIAS);
            } catch (Throwable ignored) {
            }

            String normFp = ProbeUtil.norm(expectedFp);
            byte[] expectedBytes = hexToBytes(normFp);
            // ⚠️ challenge 必须随机，不能塞 expectedFp：否则认证扩展里的
            // challenge 字段会把期望指纹带回来，造成「被去签后仍 OK」的假阴性。
            byte[] challenge = new byte[32];
            new SecureRandom().nextBytes(challenge);

            KeyPairGenerator kpg = KeyPairGenerator.getInstance(
                    KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
            KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder(
                    ATTEST_ALIAS,
                    KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_VERIFY);
            b.setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"));
            b.setDigests(KeyProperties.DIGEST_SHA256);
            b.setAttestationChallenge(challenge);
            kpg.initialize(b.build());
            kpg.generateKeyPair();

            KeyStore.Entry ent = ks.getEntry(ATTEST_ALIAS, null);
            if (!(ent instanceof KeyStore.PrivateKeyEntry)) {
                r.status(ProbeUtil.NA).detail("无 attestation：KeyStore 条目为空");
                return r;
            }
            Certificate[] chain = ((KeyStore.PrivateKeyEntry) ent).getCertificateChain();
            if (chain == null || chain.length == 0 || !(chain[0] instanceof X509Certificate)) {
                r.status(ProbeUtil.NA).detail("无 attestation：证书链为空");
                return r;
            }
            X509Certificate leaf = (X509Certificate) chain[0];
            byte[] ext = null;
            try {
                ext = leaf.getExtensionValue(ATTESTATION_OID);
            } catch (Throwable t) {
                ext = null;
            }
            if (ext == null || ext.length == 0) {
                r.status(ProbeUtil.NA).detail("无 attestation：未找到扩展 "
                        + ATTESTATION_OID + "（密钥可能是软件实现）");
                return r;
            }

            boolean found = false;
            String matchedHex = "未匹配";
            byte[] haystack = ext;
            if (expectedBytes != null && expectedBytes.length > 0) {
                found = indexOfBytes(haystack, expectedBytes) >= 0;
                if (!found) {
                    // 链上其余证书的扩展也一并搜
                    for (int i = 1; i < chain.length; i++) {
                        if (!(chain[i] instanceof X509Certificate)) continue;
                        try {
                            byte[] e2 = ((X509Certificate) chain[i])
                                    .getExtensionValue(ATTESTATION_OID);
                            if (e2 != null && indexOfBytes(e2, expectedBytes) >= 0) {
                                found = true;
                                break;
                            }
                        } catch (Throwable ignored) {
                        }
                    }
                }
                if (found) matchedHex = ProbeUtil.hex(expectedBytes);
            }

            String level = securityLevel(ext);
            String pkg;
            try {
                pkg = ctx.getPackageName();
            } catch (Throwable t) {
                pkg = "-";
            }
            r.status(found ? ProbeUtil.OK : ProbeUtil.MISMATCH)
                    .value("Original: " + safe(expectedFp) + "\nActual: " + matchedHex)
                    .detail("安全等级：" + level + " · " + chain.length + " 级证书链\n包名：" + pkg);
            return r;
        } catch (Throwable t) {
            Throwable c = unwrap(t);
            r.status(ProbeUtil.ERR).detail(c.getClass().getSimpleName()
                    + ": " + c.getMessage());
            return r;
        } finally {
            try {
                if (ks == null) {
                    ks = KeyStore.getInstance("AndroidKeyStore");
                    ks.load(null);
                }
                ks.deleteEntry(ATTEST_ALIAS);
            } catch (Throwable ignored) {
            }
        }
    }

    private static String securityLevel(byte[] ext) {
        try {
            byte[] der = ext;
            // 剥外层 OCTET STRING（getExtensionValue 返回的是 OCTET STRING 包 OCTET STRING）
            for (int i = 0; i < 3 && der != null && der.length >= 2 && der[0] == 0x04; i++) {
                int[] lv = readDerLength(der, 1);
                if (lv == null) break;
                int len = lv[0];
                int off = lv[1];
                if (len < 0 || off + len > der.length) break;
                byte[] inner = new byte[len];
                System.arraycopy(der, off, inner, 0, len);
                der = inner;
            }
            if (der == null || der.length < 3 || der[0] != 0x30) return "未知";
            int pos = 1;
            int[] lv = readDerLength(der, pos);
            if (lv == null) return "未知";
            pos = lv[1];
            // KeyDescription ::= SEQUENCE { attestationVersion INTEGER,
            //   attestationSecurityLevel ENUMERATED, ... }
            if (pos >= der.length || der[pos] != 0x02) return "未知";
            int[] intLv = readDerLength(der, pos + 1);
            if (intLv == null) return "未知";
            pos = intLv[1] + intLv[0];
            if (pos + 2 >= der.length || der[pos] != 0x0a) return "未知";
            int sl = der[pos] + 1;
            int[] enumLv = readDerLength(der, sl);
            if (enumLv == null || enumLv[1] >= der.length) return "未知";
            int val = der[enumLv[1]] & 0xff;
            if (val == 0) return "Software（可伪造）";
            if (val == 1) return "TEE";
            if (val == 2) return "StrongBox";
            return "未知(" + val + ")";
        } catch (Throwable t) {
            return "未知";
        }
    }

    // [length, valueOffset]
    private static int[] readDerLength(byte[] d, int pos) {
        if (d == null || pos >= d.length) return null;
        int first = d[pos] & 0xff;
        if (first < 0x80) return new int[]{first, pos + 1};
        int n = first & 0x7f;
        if (n == 0 || n > 4 || pos + 1 + n > d.length) return null;
        int len = 0;
        for (int i = 0; i < n; i++) {
            len = (len << 8) | (d[pos + 1 + i] & 0xff);
        }
        return new int[]{len, pos + 1 + n};
    }

    // ───────────────────── #14 自实现 Binder 事务取签名 ─────────────────────


    private static Object defaultValue(Class<?> t) {
        if (!t.isPrimitive()) return null;
        if (t == boolean.class) return Boolean.FALSE;
        if (t == byte.class) return (byte) 0;
        if (t == short.class) return (short) 0;
        if (t == int.class) return 0;
        if (t == long.class) return 0L;
        if (t == float.class) return 0f;
        if (t == double.class) return 0d;
        if (t == char.class) return (char) 0;
        return null;
    }

    private static final class CreatorTamperException extends Exception {
        CreatorTamperException(String m) { super(m); }
    }

    /**
     * 用原始 Binder 事务调 IPackageManager.getPackageInfo(code=3)。
     *
     * 为什么必须手写 Parcel（不能反射 IPackageManager.Stub.asInterface + getPackageInfo）：
     *   Android 17 的 hidden API 过滤会隐藏 IPackageManager 实现类的 getPackageInfo 方法，
     *   getMethods() 找不到它（真机实测 #2/#14 直接 NA）。所以只能手写事务 3 的 Parcel 布局。
     *   跨版本布局按 AOSP IPackageManager.aidl 历史自适应：flags 在 API 33 由 int 改 long，
     *   userId 参数一直存在；事务码 3 自 AOSP 初版固定至今，OEM 不改（改了系统 App 全废）。
     */
    private static PackageInfo transactGetPackageInfo(IBinder binder, String pkg, int flags)
            throws Exception {
        Parcel data = null, reply = null;
        try {
            data = Parcel.obtain();
            reply = Parcel.obtain();
            data.writeInterfaceToken("android.content.pm.IPackageManager");
            data.writeString(pkg);
            if (Build.VERSION.SDK_INT >= 33) data.writeLong(flags);
            else data.writeInt(flags);
            data.writeInt(Process.myUid() / 100000);
            if (!binder.transact(3, data, reply, 0)) {
                throw new android.os.RemoteException("transact(3) returned false");
            }
            if (reply.dataSize() < 8) {
                throw new android.os.ParcelFormatException("reply dataSize=" + reply.dataSize());
            }
            reply.readException();
            int present = reply.readInt();
            if (present == 0) return null;
            int bodyPos = reply.dataPosition();

            Object creator = null;
            Class<?> creatorCls = null;
            try {
                Class<?> c1 = Class.forName("android.content.pm.PackageInfo$1");
                for (Constructor<?> ctor : c1.getDeclaredConstructors()) {
                    try {
                        ctor.setAccessible(true);
                        Class<?>[] pts = ctor.getParameterTypes();
                        Object[] argv = new Object[pts.length];
                        for (int i = 0; i < pts.length; i++) argv[i] = defaultValue(pts[i]);
                        creator = ctor.newInstance(argv);
                        break;
                    } catch (Throwable ignored) {
                    }
                }
                if (creator == null) {
                    // Unsafe.allocateInstance 绕过 hidden 构造器/访问检查
                    Class<?> u = Class.forName("sun.misc.Unsafe");
                    java.lang.reflect.Field uf = u.getDeclaredField("theUnsafe");
                    uf.setAccessible(true);
                    Object unsafe = uf.get(null);
                    Method alloc = u.getMethod("allocateInstance", Class.class);
                    creator = alloc.invoke(unsafe, c1);
                }
                if (creator != null) creatorCls = creator.getClass();
            } catch (Throwable ignored) {
                creator = null;
                creatorCls = null;
            }

            if (creator instanceof android.os.Parcelable.Creator<?>) {
                try {
                    reply.setDataPosition(bodyPos);
                    PackageInfo pi = (PackageInfo) ((android.os.Parcelable.Creator<?>) creator)
                            .createFromParcel(reply);
                    if (pi != null) return pi;
                } catch (Throwable ignored) {
                    // fresh creator 解析失败，复位游标后走原生 PackageInfo.CREATOR 兜底
                }
            }

            reply.setDataPosition(bodyPos);
            Object cur = PackageInfo.CREATOR;
            String cn = cur == null ? "null" : cur.getClass().getName();
            ClassLoader pkgCl = PackageInfo.class.getClassLoader();
            ClassLoader curCl = cur == null ? null : cur.getClass().getClassLoader();
            if (!(cur instanceof android.os.Parcelable.Creator<?>) || curCl != pkgCl) {
                throw new CreatorTamperException("PackageInfo.CREATOR 类型/加载器异常(" + cn + ")");
            }
            if (creatorCls != null) {
                if (cur.getClass() != creatorCls) {
                    throw new CreatorTamperException("PackageInfo.CREATOR 类不匹配(" + cn + ")");
                }
            } else if (!cn.startsWith("android.content.pm.PackageInfo")) {
                // curCl == pkgCl（boot 加载器）已在上面校验
                throw new CreatorTamperException("PackageInfo.CREATOR 类名异常(" + cn + ")");
            }
            reply.setDataPosition(bodyPos);
            return (PackageInfo) ((android.os.Parcelable.Creator<?>) cur).createFromParcel(reply);
        } finally {
            if (data != null) {
                try { data.recycle(); } catch (Throwable ignored) {}
            }
            if (reply != null) {
                try { reply.recycle(); } catch (Throwable ignored) {}
            }
        }
    }

    public static ProbeResult run14(Context ctx, String expectedFp, String expectedKeyFp) {
        ProbeResult r = new ProbeResult(CHECK14_TITLE);
        try {
            Object raw = null;
            boolean rawIsPackageService = false;
            Throwable biErr = null;
            for (String clsName : new String[]{
                    "com.android.internal.os.BinderInternal",
                    "android.os.BinderInternal"}) {
                try {
                    Class<?> bi = Class.forName(clsName);
                    Method gco = bi.getDeclaredMethod("getContextObject");
                    gco.setAccessible(true);
                    raw = gco.invoke(null);
                    if (raw != null) break;
                } catch (Throwable t) {
                    biErr = unwrap(t);
                }
            }
            if (!(raw instanceof IBinder)) {
                // 兜底：ServiceManager.getService("package") 反射拿 binder
                try {
                    Class<?> sm = Class.forName("android.os.ServiceManager");
                    Method gs = sm.getDeclaredMethod("getService", String.class);
                    gs.setAccessible(true);
                    raw = gs.invoke(null, "package");
                    rawIsPackageService = true;
                } catch (Throwable t) {
                    Throwable c = unwrap(t);
                    r.status(ProbeUtil.NA).detail("直连不可用："
                            + (biErr != null ? biErr.getClass().getSimpleName()
                               : c.getClass().getSimpleName()));
                    return r;
                }
            }
            if (!(raw instanceof IBinder)) {
                r.status(ProbeUtil.NA).detail("直连不可用：contextObject 不是 IBinder");
                return r;
            }

            IBinder binder = null;
            Object sm = null;
            Throwable firstErr = null;
            try {
                Class<?> smn = Class.forName("android.os.ServiceManagerNative");
                Method as = smn.getDeclaredMethod("asInterface", IBinder.class);
                as.setAccessible(true);
                sm = as.invoke(null, raw);
            } catch (Throwable t) {
                firstErr = unwrap(t);
            }
            if (sm == null) {
                try {
                    Class<?> stub = Class.forName("android.os.IServiceManager$Stub");
                    Method as = stub.getMethod("asInterface", IBinder.class);
                    as.setAccessible(true);
                    sm = as.invoke(null, raw);
                } catch (Throwable t) {
                    firstErr = unwrap(t);
                }
            }
            if (binder == null && (rawIsPackageService || sm == null)) {
                // 如果 raw 本身已经是 package 服务 binder（兜底路径），直接用
                try {
                    String d = ((IBinder) raw).getInterfaceDescriptor();
                    if ("android.content.pm.IPackageManager".equals(d)) {
                        binder = (IBinder) raw;
                    }
                } catch (Throwable ignored) {
                }
            }
            if (binder == null) {
                if (sm == null) {
                    r.status(ProbeUtil.NA).detail("直连不可用："
                            + (firstErr != null ? firstErr.getClass().getSimpleName() : "IServiceManager=null"));
                    return r;
                }
                try {
                    Method gs = sm.getClass().getMethod("getService", String.class);
                    gs.setAccessible(true);
                    Object bObj = gs.invoke(sm, "package");
                    if (!(bObj instanceof IBinder)) {
                        r.status(ProbeUtil.NA).detail("直连不可用：package 服务为空");
                        return r;
                    }
                    binder = (IBinder) bObj;
                } catch (Throwable t) {
                    Throwable c = unwrap(t);
                    r.status(ProbeUtil.NA).detail("直连不可用：" + c.getClass().getSimpleName());
                    return r;
                }
            }

            List<String> detections = new ArrayList<>();
            String descriptor;
            boolean descReadFailed = false, wrongDescriptor = false;
            try {
                descriptor = binder.getInterfaceDescriptor();
            } catch (Throwable t) {
                descriptor = "读取失败(" + t.getClass().getSimpleName() + ")";
                descReadFailed = true;
            }
            if (descriptor == null) {
                descReadFailed = true;
            } else if (!"android.content.pm.IPackageManager".equals(descriptor)) {
                wrongDescriptor = true;
                detections.add("descriptor 不符：" + descriptor);
            }

            String pkg = null;
            try {
                pkg = ctx.getPackageName();
            } catch (Throwable ignored) {
            }
            int sdk = Build.VERSION.SDK_INT;
            int flags = sdk >= 28 ? FLAGS_SIGNING_CERTS : FLAGS_SIGNATURES;
            String exp = ProbeUtil.norm(expectedFp);
            boolean expValid = exp != null && exp.length() == 64 && isHex64(exp);

            // 契约不可用（事务/版本差异）记未测成，不提前 return：
            // 分发到任意设备时「测不了」和「检测到篡改」是两回事，最后统一汇总。
            boolean directUntested = false;
            List<String> directFps = new ArrayList<>();
            String directErr = null;
            if (wrongDescriptor) {
                directUntested = true;
            } else {
                try {
                    PackageInfo directPi = transactGetPackageInfo(binder, pkg, flags);
                    if (directPi != null) {
                        directFps = ProbeUtil.fingerprints(directPi);
                        if (directFps == null) directFps = new ArrayList<>();
                    }
                    if (directFps.isEmpty()) directUntested = true;
                } catch (Throwable t) {
                    Throwable c = unwrap(t);
                    if (c instanceof CreatorTamperException) {
                        detections.add("PackageInfo.CREATOR 被替换/非原生：" + c.getMessage());
                    } else {
                        directUntested = true;
                        directErr = c.getClass().getSimpleName() + ": " + c.getMessage();
                    }
                }
            }

            boolean normalUntested = false;
            String normalErr = null;
            List<String> normalFps = new ArrayList<>();
            PackageInfo normalPi = null;
            try {
                normalPi = ctx.getPackageManager().getPackageInfo(pkg, flags);
                normalFps = ProbeUtil.fingerprints(normalPi);
                if (normalFps == null) normalFps = new ArrayList<>();
            } catch (Throwable t) {
                Throwable c = unwrap(t);
                normalUntested = true;
                normalErr = c.getClass().getSimpleName() + ": " + c.getMessage();
            }

            if (!directFps.isEmpty()) {
                if (expValid && !containsFp(directFps, exp)) {
                    detections.add("直连指纹与预期不一致：" + ProbeUtil.shortHex(join(directFps), 8));
                }
                if (!normalFps.isEmpty() && !ProbeUtil.intersects(directFps, normalFps)) {
                    detections.add("直连指纹与 PackageManager 不一致：直连="
                            + ProbeUtil.shortHex(join(directFps), 8) + " PM="
                            + ProbeUtil.shortHex(join(normalFps), 8));
                }
            }

            String proxyBinderCls = "-";
            boolean asBinderUntested = false;
            try {
                Class<?> at = Class.forName("android.app.ActivityThread");
                Object thread = at.getMethod("currentActivityThread").invoke(null);
                Object pm = at.getMethod("getPackageManager").invoke(thread);
                Method asBinder = pm.getClass().getMethod("asBinder");
                asBinder.setAccessible(true);
                Object asB = asBinder.invoke(pm);
                proxyBinderCls = asB == null ? "null" : asB.getClass().getName();
                // 精确 Class 对象相等即同时包含加载器身份（ART 中 Class 由 类名+ClassLoader 唯一标识），
                // 不要再写 bpCls.getClassLoader()==null——ART 的 BootClassLoader 实例非 null 会误杀。
                Class<?> bpCls = Class.forName("android.os.BinderProxy");
                boolean okBinder = (asB != null) && (asB.getClass() == Binder.class
                        || asB.getClass() == bpCls);
                if (!okBinder) {
                    detections.add("Proxy.asBinder() 返回 " + proxyBinderCls
                            + "，不是原生 BinderProxy/Binder");
                }
            } catch (Throwable t) {
                Throwable c = unwrap(t);
                asBinderUntested = true;
                proxyBinderCls = "反射失败(" + c.getClass().getSimpleName() + ")";
            }

            String rt;
            boolean rtUntested = false;
            if (normalPi == null) {
                rt = "跳过(normalPi=null)";
                rtUntested = true;
            } else {
                try {
                    Parcel p = Parcel.obtain();
                    PackageInfo back = null;
                    try {
                        p.writeParcelable(normalPi, 0);
                        p.setDataPosition(0);
                        back = p.readParcelable(PackageInfo.class.getClassLoader());
                    } finally {
                        try {
                            p.recycle();
                        } catch (Throwable ignored) {
                        }
                    }
                    boolean same = back != null
                            && eq(back.packageName, normalPi.packageName)
                            && new java.util.HashSet<>(ProbeUtil.fingerprints(back))
                                    .equals(new java.util.HashSet<>(ProbeUtil.fingerprints(normalPi)));
                    rt = "本地 PackageInfo 往返写/读回 " + (back == null ? "null" : "PackageInfo")
                            + (same ? " 一致" : " 不一致");
                    if (!same) detections.add("本地 PackageInfo Parcel 往返不一致");
                } catch (Throwable t) {
                    Throwable c = unwrap(t);
                    rt = "失败(" + c.getClass().getSimpleName() + ": " + c.getMessage() + ")";
                    rtUntested = true;
                }
            }

            boolean untested = descReadFailed || directUntested || normalUntested
                    || asBinderUntested || rtUntested || !expValid;
            StringBuilder detail = new StringBuilder();
            detail.append("直连 binder：").append(binder.getClass().getName())
                    .append(" descriptor = ").append(descriptor)
                    .append(" 本地 PackageInfo 往返：").append(rt)
                    .append(" proxy.asBinder=").append(proxyBinderCls);
            if (directErr != null) detail.append(" 直连异常=").append(directErr);
            if (normalErr != null) detail.append(" PM对照异常=").append(normalErr);
            if (!expValid) detail.append(" expectedFp格式无效");
            if (!detections.isEmpty()) {
                detail.append("\n检测：");
                for (String d : detections) detail.append("\n  · ").append(d);
            }
            r.status(!detections.isEmpty() ? ProbeUtil.MISMATCH : (untested ? ProbeUtil.NA : ProbeUtil.OK))
                    .value("Original: " + safe(expectedFp)
                            + "\nActual: " + join(directFps))
                    .detail(detail.toString());
            return r;
        } catch (Throwable t) {
            Throwable c = unwrap(t);
            r.status(ProbeUtil.ERR).detail(c.getClass().getSimpleName()
                    + ": " + c.getMessage());
            return r;
        }
    }

    // ───────────────────── #17 多进程状态一致性 ─────────────────────

    public static ProbeResult run17(Context ctx, String expectedFp, String expectedKeyFp) {
        ProbeResult r = new ProbeResult(CHECK17_TITLE);
        Parcel data = Parcel.obtain();
        Parcel reply = Parcel.obtain();
        try {
            byte[] nonce = new byte[16];
            new SecureRandom().nextBytes(nonce);
            ProbeIsolatedBinder.StateInfo mainState =
                    ProbeIsolatedBinder.computeDexState(ctx, nonce);
            if (mainState.err != null || mainState.elements == 0) {
                r.status(ProbeUtil.NA)
                        .detail("状态校验不可用/主进程无 dexElements："
                                + (mainState.err == null ? "elements=0" : mainState.err));
                return r;
            }

            String pkg = ctx.getPackageName();
            data.writeInterfaceToken(ProbeIsolatedBinder.DESCRIPTOR);
            data.writeByteArray(nonce);
            data.writeString(pkg);
            String res = transactIsolated(ctx, ProbeIsolatedBinder.TRANSACT_DEX_STATE,
                    data, reply);
            if (res == null) throw new IllegalStateException("隔离服务无返回");
            Map<String, String> kv = ProbeIsolatedBinder.parseKv(res);
            String err = kv.get("err");
            String isoHash = kv.get("hash");
            if (err != null && !err.isEmpty()) {
                r.status(ProbeUtil.NA).detail("状态校验不可用：" + err
                        + "（主进程 elements=" + mainState.elements + "）");
                return r;
            }
            if (isoHash == null || isoHash.isEmpty()) {
                r.status(ProbeUtil.NA)
                        .detail("状态校验不可用：隔离进程无 dexElements"
                                + "（主进程 elements=" + mainState.elements + "）");
                return r;
            }
            boolean isolated = "true".equalsIgnoreCase(kv.get("isolated"));
            boolean same = ProbeUtil.norm(mainState.hash).equals(ProbeUtil.norm(isoHash));
            StringBuilder detail = new StringBuilder();
            detail.append("nonce=").append(ProbeUtil.hex(nonce))
                    .append("\n主进程：uid=").append(Process.myUid())
                    .append(" pid=").append(Process.myPid())
                    .append(" elements=").append(mainState.elements)
                    .append(" cookies=").append(mainState.cookies)
                    .append(" unstable=").append(mainState.unstable)
                    .append(" zero=").append(mainState.zero)
                    .append(" hash=").append(ProbeUtil.shortHex(mainState.hash, 8))
                    .append("\n隔离进程：uid=").append(safe(kv.get("uid")))
                    .append(" pid=").append(safe(kv.get("pid")))
                    .append(" isolated=").append(safe(kv.get("isolated")))
                    .append(" elements=").append(safe(kv.get("elements")))
                    .append(" cookies=").append(safe(kv.get("cookies")))
                    .append(" unstable=").append(safe(kv.get("unstable")))
                    .append(" zero=").append(safe(kv.get("zero")))
                    .append(" hash=").append(ProbeUtil.shortHex(isoHash, 8));
            if (!isolated) {
                r.status(ProbeUtil.MISMATCH)
                        .value("隔离进程未隔离（isolated=false）")
                        .detail(detail.toString());
                return r;
            }
            if (same) {
                r.status(ProbeUtil.OK)
                        .value("状态哈希一致 " + ProbeUtil.shortHex(mainState.hash, 8))
                        .detail(detail.toString());
            } else {
                r.status(ProbeUtil.MISMATCH)
                        .value("状态哈希不一致")
                        .detail(detail.toString());
            }
            return r;
        } catch (Throwable t) {
            Throwable c = unwrap(t);
            r.status(ProbeUtil.NA)
                    .detail("状态校验不可用：" + c.getClass().getSimpleName());
            return r;
        } finally {
            try {
                data.recycle();
            } catch (Throwable ignored) {
            }
            try {
                reply.recycle();
            } catch (Throwable ignored) {
            }
        }
    }

    // ───────────────────── #18 系统类身份自检 ─────────────────────

    public static ProbeResult run18(Context ctx, String expectedFp, String expectedKeyFp) {
        ProbeResult r = new ProbeResult(CHECK18_TITLE);
        try {
            List<String> detections = new ArrayList<>();
            StringBuilder detail = new StringBuilder();
            String[][] classes = {
                    {"PackageInfo", "android.content.pm.PackageInfo"},
                    {"Signature", "android.content.pm.Signature"},
                    {"Parcel", "android.os.Parcel"},
                    {"PackageManager", "android.content.pm.PackageManager"},
                    {"ApplicationInfo", "android.content.pm.ApplicationInfo"},
                    {"Binder", "android.os.Binder"},
                    {"BinderProxy", "android.os.BinderProxy"},
                    {"ActivityThread", "android.app.ActivityThread"},
                    {"SigningInfo", "android.content.pm.SigningInfo"}
            };
            for (String[] pair : classes) {
                String simple = pair[0];
                String fqn = pair[1];
                try {
                    Class<?> c = Class.forName(fqn);
                    ClassLoader cl = c.getClassLoader();
                    String clName = cl == null ? "null(Boot)" : cl.getClass().getName();
                    boolean boot = cl == null || clName.endsWith("BootClassLoader");
                    detail.append(simple).append(" ClassLoader=").append(clName)
                            .append(boot ? " ✅" : " ❌").append("\n");
                    if (!boot) {
                        detections.add(simple + " 的 ClassLoader 被替换：" + clName);
                    }
                } catch (Throwable t) {
                    detail.append(simple).append(" 加载失败：")
                            .append(t.getClass().getSimpleName()).append("\n");
                    detections.add(simple + " 加载失败：" + t.getClass().getSimpleName());
                }
            }

            String pkgCreatorCls = "null";
            String sigCreatorCls = "null";
            try {
                Field f = PackageInfo.class.getField("CREATOR");
                Object v = f.get(null);
                pkgCreatorCls = v == null ? "null" : v.getClass().getName();
                if (!pkgCreatorCls.startsWith("android.content.pm.PackageInfo")) {
                    detections.add("PackageInfo.CREATOR 类名异常：" + pkgCreatorCls);
                }
            } catch (Throwable t) {
                pkgCreatorCls = "读取失败(" + t.getClass().getSimpleName() + ")";
                detections.add("PackageInfo.CREATOR 读取失败：" + t.getClass().getSimpleName());
            }
            try {
                Field f = Signature.class.getField("CREATOR");
                Object v = f.get(null);
                sigCreatorCls = v == null ? "null" : v.getClass().getName();
                if (!sigCreatorCls.startsWith("android.content.pm.Signature")) {
                    detections.add("Signature.CREATOR 类名异常：" + sigCreatorCls);
                }
            } catch (Throwable t) {
                sigCreatorCls = "读取失败(" + t.getClass().getSimpleName() + ")";
                detections.add("Signature.CREATOR 读取失败：" + t.getClass().getSimpleName());
            }
            detail.append("CREATOR 类名：Pkg=").append(pkgCreatorCls)
                    .append(" / Sig=").append(sigCreatorCls).append("\n");

            boolean invokeNative = false;
            try {
                Method inv = Method.class.getDeclaredMethod("invoke",
                        Object.class, Object[].class);
                invokeNative = Modifier.isNative(inv.getModifiers());
                if (!invokeNative) detections.add("Method.invoke 不是 native");
            } catch (Throwable t) {
                detections.add("Method.invoke 读取失败：" + t.getClass().getSimpleName());
            }
            detail.append("Method.invoke native=").append(invokeNative).append("\n");

            boolean getPkgAbstract = false;
            try {
                Method gpi = PackageManager.class.getDeclaredMethod(
                        "getPackageInfo", String.class, int.class);
                getPkgAbstract = Modifier.isAbstract(gpi.getModifiers());
                if (!getPkgAbstract) detections.add("PackageManager.getPackageInfo 不是 abstract");
            } catch (Throwable t) {
                detections.add("PackageManager.getPackageInfo 读取失败："
                        + t.getClass().getSimpleName());
            }
            detail.append("PackageManager.getPackageInfo abstract=")
                    .append(getPkgAbstract).append("\n");

            String parcelFields;
            try {
                Field[] fs = Parcel.class.getDeclaredFields();
                List<String> names = new ArrayList<>();
                for (Field f : fs) names.add(f.getName());
                parcelFields = names.toString();
            } catch (Throwable t) {
                parcelFields = "读取失败(" + t.getClass().getSimpleName() + ")";
            }
            detail.append("Parcel fields=").append(parcelFields).append("\n");

            String unsafeCl = "不存在";
            try {
                Class<?> u = Class.forName("sun.misc.Unsafe");
                ClassLoader cl = u.getClassLoader();
                unsafeCl = cl == null ? "null(Boot)" : cl.getClass().getName();
                if (cl != null && !unsafeCl.endsWith("BootClassLoader")) {
                    detections.add("Unsafe ClassLoader 被替换：" + unsafeCl);
                }
            } catch (Throwable t) {
                // Android 上个别版本不存在该名字，不视为篡改
                unsafeCl = "不存在(" + t.getClass().getSimpleName() + ")";
            }
            detail.append("Unsafe ClassLoader=").append(unsafeCl).append("\n");

            if (!detections.isEmpty()) {
                detail.append("异常：");
                for (String d : detections) detail.append("\n  · ").append(d);
            }

            r.status(detections.isEmpty() ? ProbeUtil.OK : ProbeUtil.MISMATCH)
                    .value("8 项类身份 + CREATOR + Unsafe，异常 " + detections.size() + " 项")
                    .detail(detail.toString().trim());
            return r;
        } catch (Throwable t) {
            Throwable c = unwrap(t);
            r.status(ProbeUtil.ERR).detail(c.getClass().getSimpleName()
                    + ": " + c.getMessage());
            return r;
        }
    }

    // ───────────────────── helpers ─────────────────────

    private static String transactIsolated(Context ctx, int code, Parcel data, Parcel reply)
            throws Exception {
        ProbeIsolatedBinder.Bind conn = new ProbeIsolatedBinder.Bind();
        boolean bound = false;
        try {
            boolean ok = ctx.bindService(
                    new Intent(ctx, ProbeIsolatedService.class),
                    conn, Context.BIND_AUTO_CREATE);
            bound = true;
            if (!ok) throw new IllegalStateException("bindService 返回 false");
            IBinder binder = conn.await(4000L);
            binder.transact(code, data, reply, 0);
            reply.readException();
            return reply.readString();
        } finally {
            if (bound) {
                try {
                    ctx.unbindService(conn);
                } catch (Throwable ignored) {
                }
            }
        }
    }

    private static Throwable unwrap(Throwable t) {
        Throwable cur = t;
        for (int i = 0; i < 6 && cur != null; i++) {
            if (cur instanceof InvocationTargetException) {
                Throwable cause = ((InvocationTargetException) cur).getTargetException();
                if (cause != null) {
                    cur = cause;
                    continue;
                }
            }
            break;
        }
        return cur == null ? t : cur;
    }

    private static boolean isHiddenApi(Throwable t) {
        if (t == null) return false;
        if (t instanceof NoSuchMethodException) return true;
        if (t instanceof NoSuchFieldException) return true;
        if (t instanceof IllegalAccessException) return true;
        if (t instanceof SecurityException) return true;
        if (t instanceof ClassNotFoundException) return true;
        if (t instanceof NullPointerException) return true;
        String msg = t.getMessage();
        if (msg == null) return false;
        String m = msg.toLowerCase(Locale.US);
        return m.contains("hidden") || m.contains("non-sdk") || m.contains("blocked")
                || m.contains("access denied") || m.contains("not accessible");
    }

    private static boolean containsFp(List<String> list, String expectedNorm) {
        if (list == null || expectedNorm == null) return false;
        for (String s : list) {
            if (expectedNorm.equals(ProbeUtil.norm(s))) return true;
        }
        return false;
    }

    private static boolean isHex64(String s) {
        if (s == null || s.length() != 64) return false;
        for (int i = 0; i < 64; i++) {
            char c = s.charAt(i);
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
                    || (c >= 'A' && c <= 'F'))) {
                return false;
            }
        }
        return true;
    }

    private static void addIfNonEmpty(List<String> list, String s) {
        if (s != null && !s.isEmpty()) list.add(s);
    }

    private static boolean eq(String a, String b) {
        return a == null ? b == null : a.equals(b);
    }

    private static String safe(String s) {
        return s == null ? "" : s;
    }

    private static String join(List<String> list) {
        if (list == null || list.isEmpty()) return "-";
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < list.size(); i++) {
            if (i > 0) sb.append(", ");
            sb.append(list.get(i));
        }
        return sb.toString();
    }

    private static byte[] hexToBytes(String hex) {
        if (hex == null) return null;
        String s = hex.replace(":", "").replace(" ", "").trim();
        if (s.isEmpty() || (s.length() & 1) != 0) return null;
        try {
            byte[] out = new byte[s.length() / 2];
            for (int i = 0; i < out.length; i++) {
                int hi = Character.digit(s.charAt(i * 2), 16);
                int lo = Character.digit(s.charAt(i * 2 + 1), 16);
                if (hi < 0 || lo < 0) return null;
                out[i] = (byte) ((hi << 4) | lo);
            }
            return out;
        } catch (Throwable t) {
            return null;
        }
    }

    private static int indexOfBytes(byte[] hay, byte[] needle) {
        if (hay == null || needle == null || needle.length == 0 || hay.length < needle.length) {
            return -1;
        }
        outer:
        for (int i = 0; i <= hay.length - needle.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (hay[i + j] != needle[j]) continue outer;
            }
            return i;
        }
        return -1;
    }
}
