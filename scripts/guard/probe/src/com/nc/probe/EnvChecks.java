package com.nc.probe;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.Signature;
import android.os.Build;
import android.os.Parcel;
import android.os.ParcelFileDescriptor;
import android.system.Os;
import android.system.StructStat;

import java.io.File;
import java.io.RandomAccessFile;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.channels.FileChannel;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/** 环境检测探针（6/8/9/10/11/12/16/21/22/23）。 */
public final class EnvChecks {
    private EnvChecks() {
    }

    private static final int MODE_READ_ONLY = 0x10000000;

    private static final String[] BLACKLIST = {
            "lspatch", "npatch", "frida", "xposed", "substrate",
            "signaturekiller", "killerapplication", "fancybypass"
    };

    private static final String[] ACF_STUB_CLASSES = {
            "org.lsposed.lspatch.loader.LSPAppComponentFactoryStub",
            "org.lsposed.lspatch.appstub.LSPAppComponentFactoryStub",
            "org.lsposed.npatch.loader.NpatchAppComponentFactoryStub"
    };

    // 允许作为 Application 基类的常见框架/库命名空间，避免 #10 把正常库基类误判成
    // 去签工具的桩 Application。不在表里的外部包类仍然按原逻辑报异常。
    private static final String[] LIB_APP_PREFIXES = {
            "android.", "androidx.", "android.support.", "com.android.",
            "com.google.", "io.flutter.", "kotlin.", "kotlinx.",
            "org.jetbrains.", "com.facebook.", "com.tencent.", "com.alibaba.",
            "com.bytedance.", "com.squareup.", "dagger.", "javax.",
            "org.chromium.", "com.microsoft.", "com.amazon.", "com.huawei.",
            "com.xiaomi.", "com.miui.", "com.samsung.", "com.oplus.",
            "com.vivo.", "com.meizu."
    };

    private static boolean isKnownLibraryAppClass(String name) {
        if (name == null) return false;
        for (String p : LIB_APP_PREFIXES) {
            if (name.startsWith(p)) return true;
        }
        return false;
    }

    private static String desc(Throwable t) {
        if (t == null) return "null";
        Throwable c = t;
        if (t instanceof InvocationTargetException && t.getCause() != null) c = t.getCause();
        String msg = c.getMessage();
        return c.getClass().getSimpleName() + (msg == null ? "" : ": " + msg);
    }

    private static String join(List<String> list, String sep) {
        if (list == null || list.isEmpty()) return "";
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < list.size(); i++) {
            if (i > 0) sb.append(sep);
            sb.append(list.get(i));
        }
        return sb.toString();
    }

    private static String stripDeleted(String path) {
        if (path == null) return null;
        if (path.endsWith(" (deleted)")) return path.substring(0, path.length() - 10);
        return path;
    }

    private static String devToString(long dev) {
        long major = ((dev >> 8) & 0xfffL) | ((dev >> 32) & 0xfffff000L);
        long minor = (dev & 0xffL) | (((dev >> 12) & 0xffffffffL) & 0xffffff00L);
        return Long.toHexString(major) + ":" + Long.toHexString(minor);
    }

    private static boolean isFrameworkLoader(ClassLoader cl) {
        if (cl == null) return true;
        if (cl == PackageInfo.class.getClassLoader()) return true;
        return cl.getClass().getName().endsWith("BootClassLoader");
    }

    private static String loaderDesc(ClassLoader cl) {
        if (cl == null) return "null(boot)";
        return cl.getClass().getName() + "@" + Integer.toHexString(System.identityHashCode(cl));
    }

    private static final class MapsLine {
        String line;
        String range;
        String perms;
        String offset;
        String dev;
        long inode = -1;
        String path;
    }

    private static List<MapsLine> parseMaps() {
        List<MapsLine> out = new ArrayList<>();
        for (String line : ProbeUtil.readLines("/proc/self/maps")) {
            String t = line.trim();
            if (t.isEmpty()) continue;
            String[] p = t.split("\\s+", 6);
            if (p.length < 5) continue;
            MapsLine m = new MapsLine();
            m.line = t;
            m.range = p[0];
            m.perms = p[1];
            m.offset = p[2];
            m.dev = p[3];
            try {
                m.inode = Long.parseLong(p[4]);
            } catch (Throwable ignored) {
                m.inode = -1;
            }
            m.path = p.length >= 6 ? p[5] : "";
            out.add(m);
        }
        return out;
    }

    private static final class CreatorInfo {
        Object creator;
        String className = "-";
        String loaderName = "-";
        boolean classOk;
        boolean loaderOk;
        Throwable err;
    }

    private static CreatorInfo inspectCreator() {
        CreatorInfo ci = new CreatorInfo();
        try {
            Field f = PackageInfo.class.getField("CREATOR");
            ci.creator = f.get(null);
            Class<?> c = ci.creator.getClass();
            ci.className = c.getName();
            ClassLoader cl = c.getClassLoader();
            ci.loaderName = loaderDesc(cl);
            ci.classOk = ci.className.startsWith("android.content.pm.PackageInfo");
            ci.loaderOk = isFrameworkLoader(cl);
        } catch (Throwable t) {
            ci.err = t;
        }
        return ci;
    }

    private static final class RoundtripInfo {
        String fakeFp;
        String readFp;
        boolean changed;
        boolean threw;
        String err;
    }

    private static RoundtripInfo roundtripFakeSignature(Context ctx) {
        RoundtripInfo ri = new RoundtripInfo();
        try {
            Signature fakeSig = new Signature("doubihuaji".getBytes("UTF-8"));
            ri.fakeFp = ProbeUtil.fp(fakeSig);
            PackageInfo pi = new PackageInfo();
            pi.packageName = ctx.getPackageName();
            pi.signatures = new Signature[]{fakeSig};
            Parcel p = Parcel.obtain();
            PackageInfo rb = null;
            try {
                pi.writeToParcel(p, 0);
                p.setDataPosition(0);
                rb = PackageInfo.CREATOR.createFromParcel(p);
            } finally {
                p.recycle();
            }
            if (rb != null) {
                Signature[] arr = ProbeUtil.signers(rb);
                if (arr != null && arr.length > 0 && arr[0] != null) {
                    ri.readFp = ProbeUtil.fp(arr[0]);
                }
            }
            ri.changed = ri.fakeFp == null || ri.readFp == null || !ri.fakeFp.equals(ri.readFp);
        } catch (Throwable t) {
            ri.threw = true;
            ri.err = desc(t);
            ri.changed = true;
        }
        return ri;
    }

    // ───────────────────── 6：IO 重定向 / fd 完整性 ─────────────────────

    public static ProbeResult run6(Context ctx, String expectedFp, String expectedKeyFp) {
        long t0 = System.currentTimeMillis();
        ProbeResult r = new ProbeResult("IO 重定向 / fd 完整性");
        ParcelFileDescriptor pfd = null;
        try {
            ApplicationInfo ai = ctx.getApplicationInfo();
            String sourceDir = ai.sourceDir;
            if (sourceDir == null || sourceDir.isEmpty()) {
                throw new IllegalStateException("sourceDir 为空");
            }
            String canon = sourceDir;
            try {
                canon = new File(sourceDir).getCanonicalPath();
            } catch (Throwable ignored) {
            }

            pfd = ParcelFileDescriptor.open(new File(sourceDir), MODE_READ_ONLY);
            int fd = pfd.getFd();
            StructStat fst = Os.fstat(pfd.getFileDescriptor());
            StructStat st = Os.stat(sourceDir);

            String link = null;
            try {
                link = Os.readlink("/proc/self/fd/" + fd);
            } catch (Throwable t) {
                link = "读取失败：" + t.getClass().getSimpleName();
            }
            String linkClean = stripDeleted(link);
            if (linkClean == null) linkClean = "-";

            boolean pathOk = sourceDir.equals(ai.sourceDir)
                    && (sourceDir.endsWith("/base.apk") || linkClean.equals(sourceDir));
            boolean inoOk = st.st_ino == fst.st_ino && st.st_dev == fst.st_dev;
            boolean linkOk = linkClean.equals(sourceDir) || linkClean.equals(canon);

            String mapsLineFound = null;
            boolean mapsOk = true;
            long expectMajor = ((st.st_dev >> 8) & 0xfffL) | ((st.st_dev >> 32) & 0xfffff000L);
            long expectMinor = (st.st_dev & 0xffL)
                    | (((st.st_dev >> 12) & 0xffffffffL) & 0xffffff00L);
            for (MapsLine m : parseMaps()) {
                String p = stripDeleted(m.path);
                if (p == null) continue;
                if (p.equals(sourceDir) || p.equals(canon)) {
                    if (mapsLineFound == null) mapsLineFound = m.line;
                    // maps 的 dev 是固定宽度十六进制（如 "00:137"），devToString 去前导零
                    // 后成 "0:137"，字符串比较会误判 → 拆成 major/minor 数值比较
                    boolean devOk = false;
                    if (m.dev != null) {
                        String[] mp = m.dev.split(":");
                        if (mp.length == 2) {
                            try {
                                devOk = Long.parseLong(mp[0], 16) == expectMajor
                                        && Long.parseLong(mp[1], 16) == expectMinor;
                            } catch (NumberFormatException ignored) {
                            }
                        }
                    }
                    boolean inoMapsOk = m.inode >= 0 && m.inode == st.st_ino;
                    if (!devOk || !inoMapsOk) mapsOk = false;
                }
            }
            if (mapsLineFound == null) {
                // memfd 场景不误报
                mapsLineFound = "（无 sourceDir 映射，可能 memfd，跳过）";
            }

            List<String> otherApks = new ArrayList<>();
            File[] fds = new File("/proc/self/fd").listFiles();
            if (fds != null) {
                String myFdName = String.valueOf(fd);
                for (File f : fds) {
                    if (f == null) continue;
                    if (myFdName.equals(f.getName())) continue;
                    String p = null;
                    try {
                        p = Os.readlink(f.getAbsolutePath());
                    } catch (Throwable ignored) {
                    }
                    String clean = stripDeleted(p);
                    if (clean == null || !clean.endsWith(".apk")) continue;
                    if (clean.equals(sourceDir) || clean.equals(canon)) continue;
                    if (clean.startsWith("/data/data/")
                            || clean.startsWith("/data/user/")
                            || clean.startsWith("/data/user_de/")
                            || clean.startsWith("/data/local/tmp/")
                            || clean.startsWith("/sdcard/")
                            || clean.startsWith("/storage/")) {
                        otherApks.add("fd " + f.getName() + " -> " + clean);
                    }
                }
            }

            boolean ok = pathOk && inoOk && linkOk && mapsOk && otherApks.isEmpty();
            r.status(ok ? ProbeUtil.OK : ProbeUtil.MISMATCH);
            r.value(ok ? "fd/maps 一致" : "疑似 IO 重定向");
            r.detail("sourceDir：" + sourceDir
                    + "\nfd 路径：" + linkClean
                    + "\nstat inode/dev：" + st.st_ino + "/" + st.st_dev + " (" + devToString(st.st_dev) + ")"
                    + "\nfstat inode/dev：" + fst.st_ino + "/" + fst.st_dev + " (" + devToString(fst.st_dev) + ")"
                    + "\nuid:gid：" + st.st_uid + ":" + st.st_gid
                    + "\nmaps：" + mapsLineFound
                    + "\n其他 apk fd：" + (otherApks.isEmpty() ? "无" : join(otherApks, "；")));
        } catch (Throwable t) {
            r.status(ProbeUtil.ERR).detail("异常：" + desc(t));
        } finally {
            if (pfd != null) {
                try {
                    pfd.close();
                } catch (Throwable ignored) {
                }
            }
            r.ms = System.currentTimeMillis() - t0;
        }
        return r;
    }

    // ───────────────────── 8：CREATOR 代理检测 ─────────────────────

    public static ProbeResult run8(Context ctx, String expectedFp, String expectedKeyFp) {
        long t0 = System.currentTimeMillis();
        ProbeResult r = new ProbeResult("CREATOR 代理检测");
        try {
            CreatorInfo ci = inspectCreator();
            RoundtripInfo ri = roundtripFakeSignature(ctx);
            boolean classBad = ci.err != null || !ci.classOk || !ci.loaderOk;

            String fakeShort = ProbeUtil.shortHex(ri.fakeFp, 6);
            String readShort = ProbeUtil.shortHex(ri.readFp, 6);
            r.value("写入 " + fakeShort + " / 读回 " + readShort);

            StringBuilder d = new StringBuilder();
            if (classBad) {
                d.append("CREATOR 类/加载器异常：类=").append(ci.className)
                        .append(" 加载器=").append(ci.loaderName);
                if (ci.err != null) d.append(" 反射异常=").append(desc(ci.err));
                if (ri.changed) d.append("\n假签名写入后被改变：写入=").append(ri.fakeFp)
                        .append(" 读回=").append(ri.readFp);
                r.status(ProbeUtil.MISMATCH).detail(d.toString());
            } else if (ri.changed) {
                d.append("CREATOR 被代理，假签名被换回真值");
                if (ri.threw) d.append("（roundtrip 异常：").append(ri.err).append("）");
                d.append("\n写入=").append(ri.fakeFp).append("\n读回=").append(ri.readFp);
                r.status(ProbeUtil.MISMATCH).detail(d.toString());
            } else {
                d.append("CREATOR 未被代理")
                        .append("\n类=").append(ci.className)
                        .append("\n加载器=").append(ci.loaderName)
                        .append("\n写入=").append(ri.fakeFp)
                        .append("\n读回=").append(ri.readFp);
                r.status(ProbeUtil.OK).detail(d.toString());
            }
        } catch (Throwable t) {
            r.status(ProbeUtil.ERR).detail("异常：" + desc(t));
        } finally {
            r.ms = System.currentTimeMillis() - t0;
        }
        return r;
    }

    // ───────────────────── 9：安装路径检测 ─────────────────────

    public static ProbeResult run9(Context ctx, String expectedFp, String expectedKeyFp) {
        long t0 = System.currentTimeMillis();
        ProbeResult r = new ProbeResult("安装路径检测");
        try {
            ApplicationInfo ai = ctx.getApplicationInfo();
            String src = ai.sourceDir;
            String pub = ai.publicSourceDir;
            boolean same = src != null && src.equals(pub);

            String srcCanon = "";
            String filesCanon = "";
            if (src != null && !src.isEmpty()) {
                try {
                    srcCanon = new File(src).getCanonicalPath();
                } catch (Throwable t) {
                    srcCanon = src;
                }
            }
            File filesDir = ctx.getFilesDir();
            if (filesDir != null) {
                try {
                    filesCanon = filesDir.getCanonicalPath();
                } catch (Throwable t) {
                    filesCanon = filesDir.getAbsolutePath();
                }
            }

            String[] forbidden = {"/virtual/", "/data/local/tmp", "/data/adb", "/sdcard", "/storage"};
            List<String> hits = new ArrayList<>();
            for (String f : forbidden) {
                if (srcCanon.contains(f)) hits.add("sourceDir canonical 含 " + f);
                if (filesCanon.contains(f)) hits.add("filesDir canonical 含 " + f);
            }

            boolean ok = same && hits.isEmpty();
            r.status(ok ? ProbeUtil.OK : ProbeUtil.MISMATCH);
            r.value((src == null ? "null" : src) + " / " + (pub == null ? "null" : pub));
            r.detail("sourceDir==publicSourceDir：" + (same ? "是 ✓" : "否 ✗")
                    + "\nsourceDir canonical：" + srcCanon
                    + "\nfilesDir canonical：" + filesCanon
                    + "\n越界路径：" + (hits.isEmpty() ? "无 ✓" : join(hits, "；")));
        } catch (Throwable t) {
            r.status(ProbeUtil.ERR).detail("异常：" + desc(t));
        } finally {
            r.ms = System.currentTimeMillis() - t0;
        }
        return r;
    }

    // ───────────────────── 10：Application 类名校验 ─────────────────────

    public static ProbeResult run10(Context ctx, String expectedFp, String expectedKeyFp) {
        long t0 = System.currentTimeMillis();
        ProbeResult r = new ProbeResult("Application 类名校验");
        try {
            ApplicationInfo ai = ctx.getApplicationInfo();
            String declared = ai.className;
            if (declared == null || declared.trim().isEmpty()) declared = "android.app.Application";

            Context appCtx = ctx.getApplicationContext();
            if (appCtx == null) appCtx = ctx;
            Class<?> appClass = appCtx.getClass();
            String actual = appClass.getName();
            String pkg = ctx.getPackageName();

            boolean nameOk = declared.equals(actual);
            // 合法库基类（MultiDexApplication / Flutter / 厂商 SDK 等）不应被当成
            // “外部包 Application”误杀；只放行已知框架/库前缀，其余外部类仍报异常。
            boolean pkgOwn = actual.equals("android.app.Application")
                    || actual.equals(pkg)
                    || actual.startsWith(pkg + ".")
                    || isKnownLibraryAppClass(actual);
            ClassLoader cl = appClass.getClassLoader();
            ClassLoader ctxCl = ctx.getClassLoader();
            if (ctxCl == null && ctx.getApplicationContext() != null) {
                ctxCl = ctx.getApplicationContext().getClassLoader();
            }
            boolean loaderOk = cl == null
                    || cl == ctxCl
                    || cl.getClass().getName().endsWith("BootClassLoader");
            Class<?> sup = appClass.getSuperclass();
            boolean superOk = sup != null && sup.getName().indexOf('.') >= 0;

            boolean loadedChecked = false;
            boolean loadedOk = false;
            String loadedDetail;
            try {
                Class<?> atClass = Class.forName("android.app.ActivityThread");
                Method cur = atClass.getDeclaredMethod("currentActivityThread");
                cur.setAccessible(true);
                Object thread = cur.invoke(null);
                if (thread == null) throw new IllegalStateException("currentActivityThread=null");
                Field mbaF = atClass.getDeclaredField("mBoundApplication");
                mbaF.setAccessible(true);
                Object ba = mbaF.get(thread);
                if (ba == null) throw new IllegalStateException("mBoundApplication=null");
                Field infoF = ba.getClass().getDeclaredField("info");
                infoF.setAccessible(true);
                Object info = infoF.get(ba);
                if (info == null) throw new IllegalStateException("info=null");
                Field mAppF = info.getClass().getDeclaredField("mApplication");
                mAppF.setAccessible(true);
                Object mApp = mAppF.get(info);
                loadedChecked = true;
                loadedOk = (mApp == appCtx);
                loadedDetail = (mApp == null ? "null" : mApp.getClass().getName())
                        + (loadedOk ? "（同一实例）" : "（非同一实例，实际 app=" + actual + "）");
            } catch (Throwable t) {
                loadedDetail = "反射不可用（不据此判异常）：" + desc(t);
            }

            boolean coreOk = nameOk && pkgOwn && loaderOk && superOk;
            String status;
            if (!coreOk) {
                // 已检测到类名/包名/ClassLoader/父类异常时必须先报 MISMATCH，
                // 不能被“LoadedApk 反射不可用”降级成 NA 吞掉。
                status = ProbeUtil.MISMATCH;
            } else if (!loadedChecked) {
                // 核心项正常但 LoadedApk 反射被拦：测不了，返回 NA。
                status = ProbeUtil.NA;
            } else {
                status = loadedOk ? ProbeUtil.OK : ProbeUtil.MISMATCH;
            }
            r.status(status);
            r.value("声明：" + declared + "\n实际：" + actual);
            r.detail("类名一致：" + (nameOk ? "是 ✓" : "否 ✗")
                    + "\n包名归属：" + (pkgOwn ? "在本应用包/已知库基类内 ✓"
                            : "不在本应用包内（" + actual + "）✗")
                    + "\nClassLoader：" + loaderDesc(cl) + (loaderOk ? " ✓" : " ✗")
                    + "\n父类：" + (sup == null ? "null" : sup.getName()) + (superOk ? " ✓" : " ✗")
                    + "\nLoadedApk.mApplication：" + loadedDetail
                    + (loadedChecked ? (loadedOk ? " ✓" : " ✗") : "（NA）"));
        } catch (Throwable t) {
            r.status(ProbeUtil.ERR).detail("异常：" + desc(t));
        } finally {
            r.ms = System.currentTimeMillis() - t0;
        }
        return r;
    }

    // ───────────────────── 11：AppComponentFactory 检测 ─────────────────────

    public static ProbeResult run11(Context ctx, String expectedFp, String expectedKeyFp) {
        long t0 = System.currentTimeMillis();
        ProbeResult r = new ProbeResult("AppComponentFactory 检测");
        try {
            if (Build.VERSION.SDK_INT < 28) {
                r.status(ProbeUtil.NA).value("API " + Build.VERSION.SDK_INT + " < 28")
                        .detail("低版本无 appComponentFactory 字段");
                return r;
            }
            ApplicationInfo ai = ctx.getApplicationInfo();
            String declared = null;
            String reflectNote = "";
            boolean manifestReadOk = false;
            try {
                Field f = ApplicationInfo.class.getField("appComponentFactory");
                Object v = f.get(ai);
                declared = v == null ? null : String.valueOf(v);
                reflectNote = "清单反射读取成功";
                manifestReadOk = true;
            } catch (Throwable t) {
                reflectNote = "清单反射失败：" + desc(t);
            }
            if (!manifestReadOk) {
                r.status(ProbeUtil.NA).detail("无法读取 ApplicationInfo.appComponentFactory：" + reflectNote);
                return r;
            }
            String runtimeName = null;
            String runtimeNote;
            try {
                Class<?> atClass = Class.forName("android.app.ActivityThread");
                Method cur = atClass.getDeclaredMethod("currentActivityThread");
                cur.setAccessible(true);
                Object thread = cur.invoke(null);
                if (thread == null) throw new IllegalStateException("currentActivityThread=null");
                Field mbaF = atClass.getDeclaredField("mBoundApplication");
                mbaF.setAccessible(true);
                Object ba = mbaF.get(thread);
                if (ba == null) throw new IllegalStateException("mBoundApplication=null");
                Field infoF = ba.getClass().getDeclaredField("info");
                infoF.setAccessible(true);
                Object loadedApk = infoF.get(ba);
                if (loadedApk == null) throw new IllegalStateException("LoadedApk=null");
                Object factory = null;
                String habNote = "";
                for (Class<?> k = loadedApk.getClass(); k != null && k != Object.class && factory == null;
                     k = k.getSuperclass()) {
                    for (String fn : new String[]{"mAppComponentFactory", "mAppFactory"}) {
                        try {
                            Field f = k.getDeclaredField(fn);
                            f.setAccessible(true);
                            factory = f.get(loadedApk);
                            if (factory != null) break;
                        } catch (NoSuchFieldException ignored) {
                        } catch (Throwable ignored) {
                            // hidden API 拦截 setAccessible/get，继续尝试 public getter
                        }
                    }
                }
                if (factory == null) {
                    // hidden API 把 mAppComponentFactory 标成 max-target-o（targetSdk>26 被拦）。
                    // 用 LSPosed AndroidHiddenApiBypass（Apache-2.0，纯 Java）拿真实 Field，
                    // 这样 targetSdk 34 也能读到运行时工厂。
                    try {
                        java.util.List<Field> all = org.lsposed.hiddenapibypass.HiddenApiBypass
                                .getInstanceFields(loadedApk.getClass());
                        habNote = "HAB fields=" + all.size();
                        for (Field f : all) {
                            if ("mAppComponentFactory".equals(f.getName())) {
                                try { f.setAccessible(true); } catch (Throwable ignored) {}
                                try {
                                    factory = f.get(loadedApk);
                                    habNote += " read=" + (factory == null ? "null" : factory.getClass().getName());
                                } catch (Throwable t) {
                                    habNote += " getErr=" + desc(t);
                                }
                                break;
                            }
                        }
                    } catch (Throwable t) {
                        habNote = "HAB err=" + desc(t);
                    }
                }
                if (factory == null) {
                    try {
                        Method getF = loadedApk.getClass().getMethod("getAppFactory");
                        factory = getF.invoke(loadedApk);
                    } catch (Throwable ignored) {
                    }
                }
                if (factory != null) runtimeName = factory.getClass().getName();
                runtimeNote = runtimeName == null ? "运行时工厂未取到（字段/getter 不可用或为空）"
                        + (habNote.isEmpty() ? "" : " · " + habNote)
                        : "运行时工厂=" + runtimeName + (habNote.isEmpty() ? "" : " · " + habNote);
            } catch (Throwable t) {
                runtimeNote = "运行时工厂反射不可用：" + desc(t);
            }
            String shown = (declared == null || declared.trim().isEmpty()) ? "（空）" : declared.trim();
            String runtime = runtimeName != null ? runtimeName
                    : (shown.equals("（空）") ? "默认" : shown);
            String lowerDeclared = declared == null ? "" : declared.toLowerCase(Locale.US);
            String lowerRuntime = runtimeName == null ? "" : runtimeName.toLowerCase(Locale.US);
            String hit = null;
            for (String b : BLACKLIST) {
                if ((!lowerDeclared.isEmpty() && lowerDeclared.contains(b))
                        || (!lowerRuntime.isEmpty() && lowerRuntime.contains(b))) {
                    hit = b;
                    break;
                }
            }
            boolean mismatch = false;
            if (runtimeName != null) {
                if (declared == null || declared.trim().isEmpty()) {
                    // 清单为空时系统应使用默认工厂 android.app.AppComponentFactory。
                    mismatch = !"android.app.AppComponentFactory".equals(runtimeName);
                } else {
                    mismatch = !declared.trim().equals(runtimeName);
                }
            }
            // 多信号交叉（参考 Catched/CheckBeer 的本地检测思路）：即使运行时字段被
            // hidden API 拦住，也能抓 NPatch/LSPatch 等改 AppComponentFactory 的重打包。
            List<String> signals = new ArrayList<>();
            try {
                ApplicationInfo pmAi = ctx.getPackageManager()
                        .getApplicationInfo(ctx.getPackageName(), 0);
                String pmAcf = pmAi == null ? null : pmAi.appComponentFactory;
                String selfAcf = ctx.getApplicationInfo().appComponentFactory;
                String a = selfAcf == null ? "" : selfAcf.trim();
                String b = pmAcf == null ? "" : pmAcf.trim();
                if (!a.equals(b)) {
                    signals.add("ApplicationInfo 与 PackageManager 的 appComponentFactory 不一致："
                            + a + " vs " + b);
                }
            } catch (Throwable ignored) {
            }
            try {
                ClassLoader cl = ctx.getClassLoader();
                if (cl != null) {
                    for (String stub : ACF_STUB_CLASSES) {
                        try {
                            cl.loadClass(stub);
                            signals.add("加载到已知 ACF Stub 类：" + stub);
                        } catch (Throwable ignored) {
                        }
                    }
                }
            } catch (Throwable ignored) {
            }
            try {
                String src = ctx.getApplicationInfo().sourceDir;
                if (src != null && (src.contains("/cache/") || src.contains("/npatch/")
                        || src.contains("/lspatch/"))) {
                    signals.add("sourceDir 指向缓存/重打包路径：" + src);
                }
            } catch (Throwable ignored) {
            }
            try {
                for (String p : new String[]{"npatch", "lspatch", "npatch/config.json",
                        "lspatch/config.json"}) {
                    boolean found = false;
                    try {
                        java.io.InputStream in = ctx.getAssets().open(p);
                        in.close();
                        found = true;
                    } catch (Throwable ignored) {
                    }
                    if (!found) {
                        try {
                            String[] ls = ctx.getAssets().list(p);
                            if (ls != null && ls.length > 0) found = true;
                        } catch (Throwable ignored) {
                        }
                    }
                    if (found) signals.add("assets 中存在重打包痕迹：" + p);
                }
            } catch (Throwable ignored) {
            }
            try {
                android.os.Bundle meta = ctx.getApplicationInfo().metaData;
                if (meta != null) {
                    for (String k : meta.keySet()) {
                        String lk = k == null ? "" : k.toLowerCase(Locale.US);
                        if (lk.contains("npatch") || lk.contains("lspatch")) {
                            signals.add("metadata 含重打包键：" + k);
                        }
                    }
                }
            } catch (Throwable ignored) {
            }
            try {
                for (String line : ProbeUtil.readLines("/proc/self/maps")) {
                    String ll = line.toLowerCase(Locale.US);
                    if (ll.contains("libnpatch") || ll.contains("liblspatch")
                            || ll.contains("libspd")) {
                        signals.add("maps 存在重打包注入库：" + line.trim());
                        break;
                    }
                }
            } catch (Throwable ignored) {
            }
            r.value("清单：" + shown + "\n运行时：" + runtime);
            if (hit != null || mismatch || !signals.isEmpty()) {
                r.status(ProbeUtil.MISMATCH);
                StringBuilder d = new StringBuilder();
                if (hit != null) d.append("命中黑名单桩类特征：").append(hit).append('\n');
                if (mismatch) d.append("清单与运行时 AppComponentFactory 不一致：")
                        .append(shown).append(" vs ").append(runtime).append('\n');
                for (String s : signals) d.append("信号：").append(s).append('\n');
                d.append(reflectNote).append('\n').append(runtimeNote);
                r.detail(d.toString().trim());
            } else if (runtimeName == null) {
                // 运行时工厂没取到：不能只看清单就报 OK，否则隐藏 API 被拦时是假绿。
                r.status(ProbeUtil.NA);
                r.detail("运行时 AppComponentFactory 未验证（NA）\n" + reflectNote
                        + "\n" + runtimeNote);
            } else {
                r.status(ProbeUtil.OK);
                r.detail("未命中黑名单桩类特征\n" + reflectNote + "\n" + runtimeNote);
            }
        } catch (Throwable t) {
            r.status(ProbeUtil.ERR).detail("异常：" + desc(t));
        } finally {
            r.ms = System.currentTimeMillis() - t0;
        }
        return r;
    }

    // ───────────────────── 12：ClassLoader dex 来源 ─────────────────────

    public static ProbeResult run12(Context ctx, String expectedFp, String expectedKeyFp) {
        long t0 = System.currentTimeMillis();
        ProbeResult r = new ProbeResult("ClassLoader dex 来源");
        try {
            String sourceDir = ctx.getApplicationInfo().sourceDir;
            ClassLoader cl = ctx.getClassLoader();
            if (cl == null) cl = Thread.currentThread().getContextClassLoader();
            if (cl == null) throw new IllegalStateException("ClassLoader 为空");

            Field pathListF = null;
            for (Class<?> c = cl.getClass(); c != null; c = c.getSuperclass()) {
                try {
                    pathListF = c.getDeclaredField("pathList");
                    break;
                } catch (NoSuchFieldException ignored) {
                }
            }
            if (pathListF == null) {
                Class<?> base = Class.forName("dalvik.system.BaseDexClassLoader");
                pathListF = base.getDeclaredField("pathList");
            }
            pathListF.setAccessible(true);
            Object pathList = pathListF.get(cl);
            if (pathList == null) throw new IllegalStateException("pathList=null");

            Field dexElementsF = null;
            for (Class<?> c = pathList.getClass(); c != null; c = c.getSuperclass()) {
                try {
                    dexElementsF = c.getDeclaredField("dexElements");
                    break;
                } catch (NoSuchFieldException ignored) {
                }
            }
            if (dexElementsF == null) throw new NoSuchFieldException("dexElements");
            dexElementsF.setAccessible(true);
            Object arrObj = dexElementsF.get(pathList);
            if (!(arrObj instanceof Object[])) throw new IllegalStateException("dexElements 非数组");
            Object[] elements = (Object[]) arrObj;

            List<String> paths = new ArrayList<>();
            List<String> extras = new ArrayList<>();
            for (Object el : elements) {
                if (el == null) continue;
                String p = null;
                try {
                    Field pf = el.getClass().getDeclaredField("path");
                    pf.setAccessible(true);
                    Object pv = pf.get(el);
                    if (pv instanceof File) p = ((File) pv).getPath();
                    else if (pv != null) p = String.valueOf(pv);
                } catch (Throwable ignored) {
                }
                if (p == null || p.isEmpty()) {
                    try {
                        Field df = el.getClass().getDeclaredField("dexFile");
                        df.setAccessible(true);
                        Object dv = df.get(el);
                        if (dv != null) {
                            try {
                                Method getName = dv.getClass().getMethod("getName");
                                Object n = getName.invoke(dv);
                                if (n != null) p = String.valueOf(n);
                            } catch (Throwable ignored) {
                                p = String.valueOf(dv);
                            }
                        }
                    } catch (Throwable ignored) {
                    }
                }
                if (p == null) p = "";
                paths.add(p);
                String apkDir = "";
                if (sourceDir != null && !sourceDir.isEmpty()) {
                    File parent = new File(sourceDir).getParentFile();
                    if (parent != null) apkDir = parent.getAbsolutePath();
                }
                boolean inOwnApkDir = !apkDir.isEmpty() && p.startsWith(apkDir + "/")
                        && (p.endsWith("/base.apk") || p.contains("/split_"));
                // 只放行本包安装目录下的 base/split，不能放行任意路径的 base.apk 或 split_。
                boolean white = p.equals(sourceDir)
                        || inOwnApkDir
                        || p.startsWith("/system/")
                        || p.startsWith("/apex/")
                        || p.startsWith("/data/dalvik-cache/");
                if (!white) extras.add(p.isEmpty() ? "（空路径）" : p);
            }

            List<String> first3 = new ArrayList<>();
            for (int i = 0; i < paths.size() && i < 3; i++) first3.add(paths.get(i));
            r.value("dexElements：" + elements.length + " 个");
            r.status(extras.isEmpty() ? ProbeUtil.OK : ProbeUtil.MISMATCH);
            r.detail("dexElements 总数：" + elements.length
                    + "\n前 3 个路径：" + (first3.isEmpty() ? "无" : join(first3, "\n  "))
                    + "\n非白名单路径：" + (extras.isEmpty() ? "无 ✓" : join(extras, "；")));
        } catch (Throwable t) {
            boolean hidden = t instanceof NoSuchFieldException
                    || t instanceof IllegalAccessException
                    || t instanceof SecurityException
                    || t instanceof NoSuchMethodException;
            r.status(hidden ? ProbeUtil.NA : ProbeUtil.ERR)
                    .detail((hidden ? "隐藏 API 不可用：" : "异常：") + desc(t));
        } finally {
            r.ms = System.currentTimeMillis() - t0;
        }
        return r;
    }

    // ───────────────────── 16：so 来源与完整性 ─────────────────────

    public static ProbeResult run16(Context ctx, String expectedFp, String expectedKeyFp) {
        long t0 = System.currentTimeMillis();
        ProbeResult r = new ProbeResult("so 来源与完整性");
        try {
            String sourceDir = ctx.getApplicationInfo().sourceDir;
            String apkDir = sourceDir == null ? "" : String.valueOf(new File(sourceDir).getParent());
            String pkg = ctx.getPackageName();

            int wxTotal = 0;
            List<String> wxSus = new ArrayList<>();
            int inodeMismatch = 0;
            List<String> inodeBad = new ArrayList<>();
            Set<String> ownSo = new HashSet<>();
            Set<String> privSo = new LinkedHashSet<>();

            for (MapsLine m : parseMaps()) {
                String path = stripDeleted(m.path);
                if (path == null) path = "";
                String lp = path.toLowerCase(Locale.US);
                boolean isMemfd = lp.startsWith("/memfd:") || lp.contains("/memfd:") || lp.startsWith("memfd:");
                boolean isSystemOat = lp.endsWith(".oat") || lp.endsWith(".odex")
                        || lp.endsWith(".vdex") || lp.startsWith("/data/dalvik-cache/");

                if (m.perms != null && m.perms.length() >= 3
                        && m.perms.indexOf('w') >= 0 && m.perms.indexOf('x') >= 0) {
                    wxTotal++;
                    // 匿名 W+X 可能是 ART JIT / V8 / GPU 驱动的正常映射，不能一律判可疑；
                    // 只把有路径且非 memfd 的 W+X 映射计入可疑。
                    if (!isMemfd && !path.isEmpty()) wxSus.add(m.line);
                }
                if (path.isEmpty() || isMemfd || isSystemOat) continue;

                boolean appOwned = false;
                if (!apkDir.isEmpty() && path.startsWith(apkDir + "/")) {
                    appOwned = true;
                } else if (path.startsWith("/data/") || path.startsWith("/storage/") || path.startsWith("/sdcard/")) {
                    if (path.contains("/code_cache/") || path.contains("/files/") || path.contains("/app_")) {
                        appOwned = true;
                    }
                }
                if (appOwned) {
                    try {
                        StructStat st = Os.stat(path);
                        if (m.inode >= 0 && st.st_ino != m.inode) {
                            inodeMismatch++;
                            if (inodeBad.size() < 12) {
                                inodeBad.add(path + " maps=" + m.inode + " stat=" + st.st_ino);
                            }
                        }
                    } catch (Throwable ignored) {
                    }
                }

                if (path.endsWith(".so")) {
                    if (!apkDir.isEmpty() && path.startsWith(apkDir + "/")) ownSo.add(path);
                    boolean privateWritable = path.startsWith("/data/user/0/" + pkg)
                            || path.startsWith("/data/data/" + pkg)
                            || path.startsWith("/data/local/tmp/")
                            || path.startsWith("/sdcard/")
                            || path.startsWith("/storage/emulated/");
                    if (privateWritable) privSo.add(path);
                }
            }

            int suspicious = wxSus.size() + inodeMismatch + privSo.size();
            boolean ok = suspicious == 0;
            r.status(ok ? ProbeUtil.OK : ProbeUtil.MISMATCH);
            r.value("本包 so " + ownSo.size() + " 个 · 可疑 " + suspicious + " 项");

            StringBuilder d = new StringBuilder();
            d.append("W+X 映射总数：").append(wxTotal)
                    .append("（非 memfd 可疑：").append(wxSus.size()).append("）");
            d.append("\ninode 不一致（本包路径）：").append(inodeMismatch);
            d.append("\n私有可写目录 so：").append(privSo.size());
            d.append("\n本包 so 路径：").append(ownSo.isEmpty() ? "无" : join(new ArrayList<>(ownSo), "；"));
            if (!wxSus.isEmpty()) {
                d.append("\n可疑 W+X 映射：");
                for (int i = 0; i < wxSus.size() && i < 8; i++) d.append("\n  ").append(wxSus.get(i));
                if (wxSus.size() > 8) d.append("\n  … 共 ").append(wxSus.size()).append(" 条");
            }
            if (!inodeBad.isEmpty()) {
                d.append("\ninode 不一致列表：");
                for (String s : inodeBad) d.append("\n  ").append(s);
            }
            if (!privSo.isEmpty()) {
                d.append("\n私有可写目录 so 列表：");
                for (String s : privSo) d.append("\n  ").append(s);
            }
            r.detail(d.toString());
        } catch (Throwable t) {
            r.status(ProbeUtil.ERR).detail("异常：" + desc(t));
        } finally {
            r.ms = System.currentTimeMillis() - t0;
        }
        return r;
    }

    // ───────────────────── 21：多通道文件元数据交叉 ─────────────────────

    public static ProbeResult run21(Context ctx, String expectedFp, String expectedKeyFp) {
        long t0 = System.currentTimeMillis();
        ProbeResult r = new ProbeResult("多通道文件元数据交叉");
        RandomAccessFile raf = null;
        ParcelFileDescriptor pfd = null;
        try {
            String path = ctx.getApplicationInfo().sourceDir;
            File f = new File(path);

            raf = new RandomAccessFile(path, "r");
            pfd = ParcelFileDescriptor.open(f, MODE_READ_ONLY);

            long a = f.length();
            long b = raf.length();
            FileChannel ch = raf.getChannel();
            long c = ch.size();
            StructStat st = Os.stat(path);
            long d = st.st_size;
            StructStat fst = Os.fstat(pfd.getFileDescriptor());
            long e = fst.st_size;
            long fsz = pfd.getStatSize();

            boolean sizesOk = a == b && b == c && c == d && d == e && e == fsz;
            boolean inodeOk = st.st_ino == fst.st_ino && st.st_dev == fst.st_dev;
            long fileMtime = f.lastModified();
            boolean mtimeOk = (fileMtime / 1000L) == st.st_mtime;

            long fileLen = raf.length();
            int tail = (int) Math.min(fileLen, 65557L);
            byte[] buf = new byte[tail];
            raf.seek(fileLen - tail);
            raf.readFully(buf);
            boolean eocdOk = false;
            int eocdPos = -1;
            int eocdComment = -1;
            for (int i = tail - 22; i >= 0; i--) {
                if (buf[i] == 0x50 && buf[i + 1] == 0x4b
                        && buf[i + 2] == 0x05 && buf[i + 3] == 0x06) {
                    int commentLen = (buf[i + 20] & 0xff) | ((buf[i + 21] & 0xff) << 8);
                    if (i + 22 + commentLen == tail) {
                        eocdOk = true;
                        eocdPos = i;
                        eocdComment = commentLen;
                        break;
                    }
                }
            }

            boolean ok = sizesOk && inodeOk && mtimeOk && eocdOk;
            r.status(ok ? ProbeUtil.OK : ProbeUtil.MISMATCH);
            r.value(ok ? "6 通道 size 一致 · " + a + " 字节"
                    : "6 通道 size 不一致 · A=" + a + " B=" + b + " C=" + c
                    + " D=" + d + " E=" + e + " F=" + fsz);
            r.detail("A File.length：" + a
                    + "\nB RandomAccessFile.length：" + b
                    + "\nC FileChannel.size：" + c
                    + "\nD Os.stat.st_size：" + d
                    + "\nE PFD fstat.st_size：" + e
                    + "\nF PFD.getStatSize：" + fsz
                    + "\nG inode：" + st.st_ino + " / " + fst.st_ino
                    + "（dev " + st.st_dev + " / " + fst.st_dev + "）" + (inodeOk ? " ✓" : " ✗")
                    + "\nH mtime：File=" + fileMtime + " stat=" + (st.st_mtime * 1000L)
                    + "（秒级 " + (fileMtime / 1000L) + " vs " + st.st_mtime + "）"
                    + (mtimeOk ? " ✓" : " ✗")
                    + "\nI EOCD：" + (eocdOk
                    ? "自洽 ✓（tail=" + tail + " pos=" + eocdPos + " comment=" + eocdComment + "）"
                    : "未找到/不自洽 ✗（fileLen=" + fileLen + " tail=" + tail + "）"));
        } catch (Throwable t) {
            r.status(ProbeUtil.ERR).detail("异常：" + desc(t));
        } finally {
            if (raf != null) {
                try {
                    raf.close();
                } catch (Throwable ignored) {
                }
            }
            if (pfd != null) {
                try {
                    pfd.close();
                } catch (Throwable ignored) {
                }
            }
            r.ms = System.currentTimeMillis() - t0;
        }
        return r;
    }

    // ───────────────────── 22：PMS 动态代理检测 ─────────────────────

    private static boolean isNativeBinder(Object b) {
        if (b == null) return false;
        Class<?> bc = b.getClass();
        if (bc == android.os.Binder.class
                || android.os.Binder.class.isAssignableFrom(bc)) {
            return true;
        }
        // BinderProxy 必须和 Binder 同一个（boot）ClassLoader，防同名伪造类。
        return "android.os.BinderProxy".equals(bc.getName())
                && bc.getClassLoader() == android.os.Binder.class.getClassLoader();
    }

    private static int judgePmsObject(Object pm, String[] reason) {
        if (pm == null) {
            reason[0] = "值为 null";
            return -1;
        }
        Class<?> c = pm.getClass();
        ClassLoader cl = c.getClassLoader();
        boolean isProxy = Proxy.isProxyClass(c);
        boolean loaderOk = isFrameworkLoader(cl);
        if (isProxy) {
            reason[0] = "java.lang.reflect.Proxy 代理类 " + c.getName()
                    + "，加载器=" + loaderDesc(cl);
            return 0;
        }
        if (!loaderOk) {
            reason[0] = "非框架加载器 " + c.getName()
                    + "，加载器=" + loaderDesc(cl);
            return 0;
        }
        boolean checked = false;
        // 强检测：外层类正常也可能是被换了内部 IBinder（SRPatch FakeIBinder / mRemote 包装）。
        // 字段反射被 hidden API 拦住时不能静默当正常，下面用公开的 asBinder() 兜底。
        for (Class<?> k = c; k != null && k != Object.class; k = k.getSuperclass()) {
            try {
                for (Field f : k.getDeclaredFields()) {
                    if (!android.os.IBinder.class.isAssignableFrom(f.getType())) continue;
                    f.setAccessible(true);
                    Object v = f.get(pm);
                    if (v == null) continue;
                    checked = true;
                    if (!isNativeBinder(v)) {
                        reason[0] = "内部 IBinder 字段 " + f.getName() + " 被替换为 "
                                + v.getClass().getName() + "（非 BinderProxy）";
                        return 0;
                    }
                }
            } catch (Throwable ignored) {
                // 字段访问被拦，继续尝试 asBinder()
            }
        }
        try {
            if (pm instanceof android.os.IInterface) {
                android.os.IBinder b = ((android.os.IInterface) pm).asBinder();
                checked = true;
                if (b != null && !isNativeBinder(b)) {
                    reason[0] = "asBinder() 返回 " + b.getClass().getName()
                            + "（非原生 BinderProxy/Binder）";
                    return 0;
                }
            }
        } catch (Throwable ignored) {
        }
        if (!checked) {
            reason[0] = "无法检查内部 IBinder（字段与 asBinder 均不可用）";
            return -1;
        }
        reason[0] = "非代理 " + c.getName() + "，加载器=" + loaderDesc(cl);
        return 1;
    }

    public static ProbeResult run22(Context ctx, String expectedFp, String expectedKeyFp) {
        long t0 = System.currentTimeMillis();
        ProbeResult r = new ProbeResult("PMS 动态代理检测");
        try {
            int abnormal = 0;
            int normal = 0;
            int skipped = 0;
            int pmsNormal = 0;
            int pmsSkipped = 0;
            List<String> detailLines = new ArrayList<>();

            // A: ActivityThread.sPackageManager
            int aState;
            String aMsg;
            try {
                Class<?> at = Class.forName("android.app.ActivityThread");
                Field target = null;
                for (Field f : at.getDeclaredFields()) {
                    if (f.getType().getName().equals("android.content.pm.IPackageManager")) {
                        target = f;
                        break;
                    }
                }
                if (target == null) {
                    aState = -1;
                    aMsg = "未找到 IPackageManager 类型字段";
                } else {
                    target.setAccessible(true);
                    Object pmA = target.get(null);
                    String[] reason = new String[1];
                    aState = judgePmsObject(pmA, reason);
                    aMsg = reason[0];
                }
            } catch (Throwable t) {
                aState = -1;
                aMsg = "反射失败：" + desc(t);
            }
            if (aState == 0) abnormal++;
            else if (aState == 1) { normal++; pmsNormal++; }
            else { skipped++; pmsSkipped++; }
            detailLines.add("A 通道（ActivityThread.sPackageManager）："
                    + (aState == 0 ? "异常" : aState == 1 ? "正常" : "跳过") + " — " + aMsg);

            // B: ApplicationPackageManager 内的 IPackageManager 字段
            int bState;
            String bMsg;
            try {
                Object apm = ctx.getPackageManager();
                Field target = null;
                for (Class<?> k = apm.getClass(); k != null && target == null; k = k.getSuperclass()) {
                    for (Field f : k.getDeclaredFields()) {
                        if (f.getType().getName().equals("android.content.pm.IPackageManager")) {
                            target = f;
                            break;
                        }
                    }
                }
                if (target == null) {
                    bState = -1;
                    bMsg = "未找到 IPackageManager 类型字段";
                } else {
                    target.setAccessible(true);
                    Object pmB = target.get(apm);
                    String[] reason = new String[1];
                    bState = judgePmsObject(pmB, reason);
                    bMsg = reason[0];
                }
            } catch (Throwable t) {
                bState = -1;
                bMsg = "反射失败：" + desc(t);
            }
            if (bState == 0) abnormal++;
            else if (bState == 1) { normal++; pmsNormal++; }
            else { skipped++; pmsSkipped++; }
            detailLines.add("B 通道（ApplicationPackageManager）："
                    + (bState == 0 ? "异常" : bState == 1 ? "正常" : "跳过") + " — " + bMsg);

            // C: PackageInfo.CREATOR classloader + roundtrip
            CreatorInfo ci = inspectCreator();
            RoundtripInfo ri = roundtripFakeSignature(ctx);
            boolean cBad = ci.err != null || !ci.classOk || !ci.loaderOk || ri.changed;
            String cMsg = "类=" + ci.className + "，加载器=" + ci.loaderName
                    + "，写入=" + ProbeUtil.shortHex(ri.fakeFp, 6)
                    + "，读回=" + ProbeUtil.shortHex(ri.readFp, 6);
            if (ci.err != null) cMsg += "，反射异常=" + desc(ci.err);
            if (ri.threw) cMsg += "，roundtrip 异常=" + ri.err;
            if (cBad) abnormal++;
            else normal++;
            detailLines.add("C 通道（PackageInfo.CREATOR）："
                    + (cBad ? "异常" : "正常") + " — " + cMsg);

            if (abnormal > 0) {
                r.status(ProbeUtil.MISMATCH);
                r.value("PMS 疑似被动态代理（" + abnormal + " 路异常）");
            } else if (pmsNormal == 0) {
                // A/B 才是 PMS 代理检测主通道；两路都测不了时 C 路正常也不能算通过。
                r.status(ProbeUtil.NA);
                r.value("PMS 动态代理无法判定（A/B 均跳过 " + pmsSkipped + " 路）");
            } else {
                r.status(ProbeUtil.OK);
                r.value("PMS 未被动态代理（A/B 正常 " + pmsNormal + " 路"
                        + (pmsSkipped > 0 ? " / 跳过 " + pmsSkipped + " 路" : "") + "）");
            }
            r.detail(join(detailLines, "\n")
                    + "\n统计：正常 " + normal + " 路 / 异常 " + abnormal + " 路 / 跳过 " + skipped
                    + " 路（A/B 正常 " + pmsNormal + " / 跳过 " + pmsSkipped + "）");
        } catch (Throwable t) {
            r.status(ProbeUtil.ERR).detail("异常：" + desc(t));
        } finally {
            r.ms = System.currentTimeMillis() - t0;
        }
        return r;
    }

    // ───────────────────── 23：hidden API 政策探针 ─────────────────────

    public static ProbeResult run23(Context ctx, String expectedFp, String expectedKeyFp) {
        long t0 = System.currentTimeMillis();
        ProbeResult r = new ProbeResult("hidden API 政策探针");
        try {
            // (1) ApplicationInfo.appComponentFactory 字段反射
            String c1;
            try {
                Field f = ApplicationInfo.class.getDeclaredField("appComponentFactory");
                f.setAccessible(true);
                Object v = f.get(ctx.getApplicationInfo());
                c1 = "反射可读，值=" + (v == null ? "null" : String.valueOf(v));
            } catch (Throwable t) {
                c1 = "被拦截/不存在（" + desc(t) + "）✓";
            }

            // (2) VMRuntime.setHiddenApiExemptions：只测是否被拦截，且必须恢复原豁免，
            // 不能把宿主已有的 hidden API exemptions 清空（探针副作用）。
            String c2;
            try {
                Class<?> vm = Class.forName("dalvik.system.VMRuntime");
                Method getRuntime = vm.getDeclaredMethod("getRuntime");
                getRuntime.setAccessible(true);
                Object rt = getRuntime.invoke(null);
                String[] original = null;
                boolean haveGetter = false;
                try {
                    Method get = vm.getDeclaredMethod("getHiddenApiExemptions");
                    get.setAccessible(true);
                    original = (String[]) get.invoke(rt);
                    haveGetter = true;
                } catch (Throwable ignored) {
                }
                if (!haveGetter) {
                    c2 = "跳过（getHiddenApiExemptions 不可用，避免清空宿主豁免）";
                } else {
                    try {
                        Method set = vm.getDeclaredMethod("setHiddenApiExemptions", String[].class);
                        set.setAccessible(true);
                        set.invoke(rt, new Object[]{original});
                        c2 = "调用成功（未拦截，已恢复原值）";
                    } catch (Throwable t) {
                        Throwable cause = (t instanceof InvocationTargetException && t.getCause() != null)
                                ? t.getCause() : t;
                        c2 = "已拦截/不存在（" + cause.getClass().getSimpleName() + "）✓";
                    }
                }
            } catch (Throwable t) {
                Throwable cause = (t instanceof InvocationTargetException && t.getCause() != null)
                        ? t.getCause() : t;
                c2 = "已拦截/不存在（" + cause.getClass().getSimpleName() + "）✓";
            }

            // (3) PackageInfo.CREATOR 类名/加载器
            CreatorInfo ci = inspectCreator();
            boolean c3Bad = ci.err != null || !ci.classOk || !ci.loaderOk;
            String c3 = ci.err != null
                    ? "反射失败：" + desc(ci.err)
                    : "类=" + ci.className + "，加载器=" + ci.loaderName
                    + (c3Bad ? " ✗" : " ✓");

            // (4) Parcel.class 关键字段存在性（不能硬编码字段总数：不同 Android/OEM
            // 的 Parcel 字段数与 getDeclaredFields() 可见性不同，硬编码 2 会误报）
            String c4;
            boolean c4Bad = false;
            boolean c4Err = false;
            try {
                Field[] fs = Parcel.class.getDeclaredFields();
                List<String> names = new ArrayList<>();
                boolean hasStringCreator = false;
                boolean hasNativePtr = false;
                for (Field f : fs) {
                    String n = f.getName();
                    names.add(n);
                    if ("STRING_CREATOR".equals(n)) hasStringCreator = true;
                    if ("mNativePtr".equals(n)) hasNativePtr = true;
                }
                c4 = "声明字段 " + fs.length + " 个：" + join(names, ",");
                // 官方文档确认 Class.getDeclaredFields() 会过滤非 SDK 成员；AOSP Parcel
                // 字段数跨版本 97~129，本机只暴露 public-api 的 STRING_CREATOR 与
                // unsupported 的 mNativePtr。只要求公开字段 STRING_CREATOR 存在，
                // mNativePtr 仅展示，避免不同 Android/OEM 上误报。
                c4Bad = !hasStringCreator;
                c4 += hasStringCreator ? "（STRING_CREATOR ✓" : "（缺 STRING_CREATOR ✗";
                c4 += hasNativePtr ? " · mNativePtr ✓）" : " · mNativePtr 未暴露）";
            } catch (Throwable t) {
                c4 = "反射失败：" + desc(t);
                c4Err = true;
            }

            int anomalies = (c3Bad ? 1 : 0) + (c4Bad ? 1 : 0);
            if (anomalies > 0) {
                r.status(ProbeUtil.MISMATCH);
                r.value("hidden API / 去签 API 异常（" + anomalies + " 项命中）");
            } else if (c4Err) {
                r.status(ProbeUtil.NA);
                r.value("Parcel 字段无法读取（未知）");
            } else {
                r.status(ProbeUtil.OK);
                r.value("hidden API 正常 · API 未替换 · Parcel 正常");
            }
            r.detail("1) ApplicationInfo.appComponentFactory：" + c1
                    + "\n2) VMRuntime.setHiddenApiExemptions：" + c2
                    + "\n3) PackageInfo.CREATOR：" + c3
                    + "\n4) Parcel 字段：" + c4);
        } catch (Throwable t) {
            r.status(ProbeUtil.ERR).detail("异常：" + desc(t));
        } finally {
            r.ms = System.currentTimeMillis() - t0;
        }
        return r;
    }
}
