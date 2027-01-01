package com.nc.uncheck;

import android.app.Application;
import android.content.Context;
import android.util.Log;

/**
 * SigFix —— 通用去签名校验载荷的**引导器**（bootstrap）。
 *
 * ⚠️ 这个类必须待在 App 自己的 ClassLoader 里（也就是和别的类一起被打进
 * classes.dex 或我们新增的 classesN.dex）。它的唯一职责是：
 *
 *   1. 把「真正干活的类」反序列化成一个**独立的 dex 文件**写到私有目录；
 *   2. 用 `dalvik.system.DexFile` 的废弃构造方法 `DexFile(String)`
 *      加载那个 dex —— 这条路径会让 ART 用 **BootClassLoader** 加载它；
 *   3. 反射调用真正干活的类。
 *
 * ==== 为什么要这么绕 ====
 *
 * 目标是反射访问隐藏 API（`ActivityThread` / `IPackageManager` 等）。
 * Android 9+ 对「应用代码」反射隐藏 API 做了拦截，判定依据是
 * **加载该 Class 的 ClassLoader / DexFile 的 domain**。
 * 而由 BootClassLoader 加载的 dex 被视为系统代码，不受拦截。
 *
 * 直接调 `VMRuntime.setHiddenApiExemptions("L")` 这条路在 Android 15+
 * （实机测的是 Android 17 / SDK 37）上被标成 `blocked`，
 * 报 `NoSuchMethodException`，纯反射拿不到。
 *
 * 业界已验证的纯 Java 绕法有两条：
 *   a) 把类的 `Class.classLoader` 置为 null —— **Android Q 起失效**
 *      （Q 之后判定的是"DexFile 的 ClassLoader"，不是"类的"）
 *   b) `new DexFile(path)`（不传 ClassLoader）让 BootClassLoader 加载
 *      —— Android P~U 已验证有效，本类采用这条
 *
 * ==== 已知风险（如实记录） ====
 * · `DexFile(String)` 已被标记 @Deprecated，官方随时可能删除。
 *   Android 17 上经 dexdump 实测仍存在（`<init>(Ljava/lang/String;)V`）。
 *   若未来版本删掉，本类会在引导阶段失败 —— 但**不会闪退**：
 *   所有路径都 try/catch，失败只记日志，App 照常启动（校验照旧）。
 * · 写 dex 到 codeCacheDir 需要文件系统可写，正常情况下 App 私有目录必然可写。
 * · 本类只负责引导，不写任何业务逻辑，便于单独审查。
 */
public final class SigFix {

    private static final String TAG = "SigFix";

    /** 真正干活的类：位于我们另行投放的 dex 里，由 BootClassLoader 加载。 */
    private static final String PAYLOAD_CLASS = "com.nc.uncheck.SigFixImpl";

    /** 投放的 dex 文件名（放在 codeCacheDir 下）。 */
    private static final String PAYLOAD_DEX = "sigfix-payload.dex";

    /** 资产名：注入时由 scripts/uncheck/inject.py 放进 assets/。 */
    private static final String PAYLOAD_ASSET = "nc_sigfix/payload.dex";

    /**
     * 原版证书 DER 的 Base64 —— **运行时从 assets/nc_sigfix/sigfix.json 读**，
     * 不再烘焙进 dex。
     *
     * 为什么改（2026-11-21）：烘焙进 dex 需要重建字符串池（证书长度不固定，
     * 不能原位替换），对"只消费编译好 dex"的场景不友好，且每换一个目标
     * App 就要重编一次 dex。挪到 JSON 后 dex 变成静态资产。
     */
    private static final String CONFIG_ASSET = "nc_sigfix/sigfix.json";

    /** 兼容旧路径：仍接受由 SigFixApp 传入的证书（它已经从 JSON 读好了）。 */
    private static String CERT_B64 = null;

    private static volatile boolean sDone;

    /** payload.dex 的 SigFixImpl Class（BootClassLoader 域），供 Application 代理调用平台域工具。 */
    private static volatile Class<?> sPayloadImpl;

    /** 保存宿主 Context，供 getPackageArchiveInfo fallback 用 */
    private static Context sAppCtx;
    private static String sOriginalApp = "";
    /** 原版证书的 Signature[] 缓存（伪造用） */
    private static android.content.pm.Signature[] sFakeSig;

    /** hook 分层（2026-11-27；2027-01-01 复测更正）：1=核心 2=+at/readlink
     *  3=同2 4=+openat2 5=+statx 6=+opendir/exec(缺省)。
     *  历史记录「JMComic 两层模式图片/网络失败」当时 extractNativeLibs 未修、
     *  native 实际从未加载，且旧版无条件投双 ABI 会翻转主 ABI；修复后
     *  JMComic 2.1.17 默认 level 6 真机 WebView 首页/图片/网络均正常。
     *  仍保留分档：遇到异常可用 --hook-level 降档排障。 */
    private static int sHookLevel = 6;

    private SigFix() {
    }

    /**
     * 唯一对外入口。可重复调用（多注入点会各调一次），内部幂等。
     *
     * @param ctx 目标 App 的 Context（Activity / Application 本身即是）
     */
    public static void install(Context ctx) {
        Log.i(TAG, "install() 进入，ctx=" + (ctx == null ? "null" : ctx.getClass().getName()));
        if (ctx == null) {
            return;
        }
        if (sAppCtx == null) {
            sAppCtx = ctx;
        }
        if (sDone) {
            Log.i(TAG, "已安装过，跳过");
            return;
        }

        // 隔离进程：私有 code_cache 不可写，不能释放 payload.dex/origin.apk。
        // 只需 native 重定向（origin 放 memfd）即可让纯 Java 解析读到原签名块。
        boolean isolated = false;
        try {
            isolated = android.os.Process.isIsolated();
        } catch (Throwable ignored) {
        }
        if (isolated) {
            try {
                readCertFromConfig(ctx); // 顺带读 hookLevel；失败用默认
            } catch (Throwable ignored) {
            }
            try {
                // 只有 memfd native 重定向真成功才标记完成（原实现无论成败都置
                // sDone，半生效后永不重试）。
                if (installNativeRedirectMemfd(ctx)) {
                    sDone = true;
                } else {
                    Log.e(TAG, "隔离进程 native 重定向失败，等待下次重试");
                }
            } catch (Throwable t) {
                Log.e(TAG, "隔离进程 native 重定向异常", t);
            }
            return;
        }

        if (CERT_B64 == null || CERT_B64.isEmpty()) {
            CERT_B64 = readCertFromConfig(ctx);
        }
        if (CERT_B64 == null || CERT_B64.isEmpty()) {
            Log.e(TAG, "没有可用证书（sigfix.json 缺失或无 cert 字段），放弃");
            return;
        }

        // ⚠️ 关键：Application.attachBaseContext 阶段 Context 还没就绪。
        //
        // 实测（简盒 v2.1.2 / Android 17）：
        //   在 Application.attachBaseContext 里调 ctx.getCodeCacheDir() →
        //   NullPointerException: ContextWrapper.getCodeCacheDir() on a null object
        //   原因：Application.attach() 先调 attachBaseContext，此时 mBase 刚设置，
        //   依赖 mBase 的那些 API（getCodeCacheDir / getFilesDir / getAssets 等）
        //   尚不可用。
        //
        // 所以：拿不到目录时**不标记完成**，等下一个注入点（onCreate）再来。
        // 注入器会往多个生命周期方法各插一份调用，天然形成重试链。
        try {
            ctx.getCodeCacheDir();
        } catch (Throwable t) {
            Log.i(TAG, "Context 尚未就绪（" + t.getClass().getSimpleName()
                    + "），等待下一个注入点重试");
            return;   // 注意：没有设置 sDone，下一处调用会重新尝试
        }

        try {
            if (boot(ctx)) {
                sDone = true;
                Log.i(TAG, "去校验引导完成（native + Java PM hook 均生效）");
            } else {
                Log.e(TAG, "去校验未完整生效（不置完成，等待下一个注入点重试）");
            }
        } catch (Throwable t) {
            // 引导失败：只记日志。校验没绕过是"没生效"，不能让 App 崩；
            // 不置 sDone，下一个注入点还能重试。
            Log.e(TAG, "引导失败（去校验未生效，App 可正常使用）", t);
        }
    }

    private static boolean boot(Context ctx) throws Throwable {
        // 0) native 层：APK 路径重定向（让 so 读到 origin.apk 的签名块）
        //
        // ⚠️ 必须在**这里**（app 域）做，不能在 SigFixImpl（boot 域）里做：
        //    System.loadLibrary 按"调用类的 ClassLoader"查找 nativeLibraryDir，
        //    BootClassLoader 域找不到导航库目录，会静默失败。
        //
        // 这一层解决的是 Java 层 hook 覆盖不到的两条路径：
        //   ① App 自己 ZipFile(base.apk) 读 META-INF/*.RSA
        //   ② native so 直接解析 APK Signing Block（__open_2 + fstat + mmap 读签名块）
        // 不同目标 so 的导入符号不同（有的不含 openat，有的 fopen 走 PLT），
        // 所以 native 侧用 shadowhook 的 inline hook，覆盖路径类函数全集：
        // open/open64/__open_2/openat/openat64/fopen/fopen64/access/faccessat/stat/lstat/readlink/opendir。
        if (!installNativeRedirect(ctx)) {
            Log.e(TAG, "native 重定向未生效（不继续装 Java，避免 PM 与文件读取跨源不一致）");
            return false;
        }

        // 1) 投放 payload dex 到私有目录（已存在且大小一致则跳过）
        java.io.File dexOut = new java.io.File(ctx.getCodeCacheDir(), PAYLOAD_DEX);
        boolean needWrite = true;
        try {
            long expect = assetSize(ctx, PAYLOAD_ASSET);
            if (dexOut.isFile() && dexOut.length() == expect && expect > 0) {
                needWrite = false;
                Log.i(TAG, "payload dex 已存在且大小一致，跳过投放");
            }
        } catch (Throwable ignored) {
        }
        if (needWrite) {
            // 写入走「同目录唯一临时文件 + 只读 + 原子 rename」：不再先删旧文件，
            // 多进程并发冷启动时别的进程只会看到旧完整文件或新完整文件。
            extractAsset(ctx, PAYLOAD_ASSET, dexOut);
            Log.i(TAG, "payload dex 已投放: " + dexOut.getAbsolutePath()
                    + " (" + dexOut.length() + " B)");
        }

        // 2) 用 DexFile(String) 让 BootClassLoader 加载 → 里面的类天然享有系统权限
        //
        // ⚠️ 必须用「不传 ClassLoader」的那个重载。传了 ClassLoader 就退回
        //    普通应用域，隐藏 API 照样被拦，等于白绕。
        Object dexFile = null;
        Class<?> impl;
        try {
            Class<?> clsDexFile = Class.forName("dalvik.system.DexFile");
            java.lang.reflect.Constructor<?> ctor =
                    clsDexFile.getDeclaredConstructor(String.class);
            ctor.setAccessible(true);
            dexFile = ctor.newInstance(dexOut.getAbsolutePath());
            Log.i(TAG, "DexFile(String) 构造成功");

            java.lang.reflect.Method loadClass =
                    clsDexFile.getDeclaredMethod("loadClass", String.class, ClassLoader.class);
            loadClass.setAccessible(true);
            impl = (Class<?>) loadClass.invoke(dexFile, PAYLOAD_CLASS, null);
            if (impl == null) {
                throw new IllegalStateException("loadClass 返回 null: " + PAYLOAD_CLASS);
            }
            sPayloadImpl = impl;
            Log.i(TAG, "payload 类已加载（BootClassLoader 域）: " + impl.getName());
        } catch (Throwable t) {
            Log.e(TAG, "DexFile 引导失败", t);
            throw t;
        }

        // 3) 先告诉实现类 payload.dex 在哪 —— 它建 Proxy 时需要知道
        //    （Proxy 的 ClassLoader 必须同时看到系统接口与本 dex 里的 handler 类）
        try {
            java.lang.reflect.Method setPath =
                    impl.getDeclaredMethod("setPayloadPath", String.class);
            setPath.setAccessible(true);
            setPath.invoke(null, dexOut.getAbsolutePath());
        } catch (Throwable t) {
            Log.e(TAG, "setPayloadPath 失败（Proxy 无法构建）", t);
            throw new IllegalStateException("setPayloadPath 失败", t);
        }

        // 4) 反射调用真正的 install；返回 false 表示 Java hook 未完整生效，
        //    由 install() 保持 sDone=false 在下一注入点重试。
        java.lang.reflect.Method install =
                impl.getDeclaredMethod("install", Context.class, String.class, String.class);
        install.setAccessible(true);
        Object ret = install.invoke(null, ctx, CERT_B64, sOriginalApp);
        boolean javaOk = Boolean.TRUE.equals(ret);
        Log.i(TAG, "payload install() 调用完成: javaOk=" + javaOk);
        return javaOk;
    }

    /**
     * 经平台域（BootClassLoader）的 SigFixImpl 调用原 AppComponentFactory
     * 创建原 Application。payload 未就绪时返回 null（调用方走反射兜底）。
     */
    public static Application instantiateOriginalApplication(Context base, ClassLoader cl,
                                                              String className) throws Throwable {
        Class<?> impl = sPayloadImpl;
        if (impl == null) return null;
        java.lang.reflect.Method m = impl.getDeclaredMethod(
                "instantiateOriginalApplication",
                Context.class, ClassLoader.class, String.class);
        m.setAccessible(true);
        Object r;
        try {
            r = m.invoke(null, base, cl, className);
        } catch (java.lang.reflect.InvocationTargetException ite) {
            throw (ite.getCause() != null ? ite.getCause() : ite);
        }
        return r instanceof Application ? (Application) r : null;
    }

    /** 平台域替换 Application 身份；返回 false 时调用方可走 app 域兜底。 */
    public static boolean swapApplicationIdentity(Context base, Application original,
                                                    Application shell) {
        Class<?> impl = sPayloadImpl;
        if (impl == null) return false;
        try {
            java.lang.reflect.Method m = impl.getDeclaredMethod(
                    "swapApplicationIdentity",
                    Context.class, Application.class, Application.class);
            m.setAccessible(true);
            Object r = m.invoke(null, base, original, shell);
            return Boolean.TRUE.equals(r);
        } catch (Throwable t) {
            Log.w(TAG, "平台域 swapApplicationIdentity 调用失败", t);
            return false;
        }
    }

    /** 从 assets/nc_sigfix/sigfix.json 读 cert 字段。失败返回空串。 */
    private static String readCertFromConfig(Context ctx) {
        java.io.InputStream in = null;
        try {
            in = ctx.getAssets().open(CONFIG_ASSET);
            java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = in.read(buf)) > 0) {
                bos.write(buf, 0, n);
            }
            org.json.JSONObject o =
                    new org.json.JSONObject(new String(bos.toByteArray(), "UTF-8"));
            String c = o.optString("cert", "");
            sOriginalApp = o.optString("originalApp", "");
            /* hook 分层（2026-11-27）：同一次读取顺带取 hookLevel，
             * 缺省 3=全量（与历史行为一致）。越界值由 native 侧钳位。 */
            sHookLevel = o.optInt("hookLevel", 6);
            Log.i(TAG, "从 sigfix.json 读到证书: " + (c.isEmpty() ? "空" : c.length() + " 字符")
                    + "，hookLevel=" + sHookLevel);
            return c;
        } catch (Throwable t) {
            Log.e(TAG, "读 sigfix.json 失败", t);
            return "";
        } finally {
            if (in != null) {
                try {
                    in.close();
                } catch (Throwable ignored) {
                }
            }
        }
    }


    // ─────────────────── getPackageArchiveInfo 修正 ───────────────────

    /**
     * 注入器把目标 App 里所有 `PackageManager.getPackageArchiveInfo(String,int)`
     * 调用点改写成调用本方法。
     *
     * 为什么需要：去签包的 origin.apk 是"改过内容的中间包 + 旧签名块"，
     * 签名与内容不自洽，Android 17 上 getPackageArchiveInfo 解析它返回 null；
     * 而 Java 层的 CREATOR / PMS 代理都覆盖不到这个进程内解析 API。
     *
     * 处理：
     *   ① 先正常调一次；若返回非 null 直接修签名；
     *   ② 返回 null 时用子进程 cp 把真实已安装 APK 拷到私有目录（子进程不受
     *      native IO 重定向影响），再解析；解析出的新签名再替换成原证书。
     */
    public static android.content.pm.PackageInfo getPackageArchiveInfo(
            android.content.pm.PackageManager pm, String path, int flags) {
        return getPackageArchiveInfoInternal(pm, path, flags, null);
    }

    /**
     * API 33+ 的 `getPackageArchiveInfo(String, PackageInfoFlags)` 重载。
     * 第三个参数故意用 Object：Android <33 没有 PackageInfoFlags 这个类，
     * 若在方法描述符里直接引用它，老系统类验证阶段就会失败。
     */
    public static android.content.pm.PackageInfo getPackageArchiveInfoFlags(
            android.content.pm.PackageManager pm, String path, Object flags) {
        return getPackageArchiveInfoInternal(pm, path, 0, flags);
    }

    private static android.content.pm.PackageInfo callGetPackageArchiveInfo(
            android.content.pm.PackageManager pm, String path, int flags, Object flagsObj) {
        try {
            if (flagsObj != null) {
                Class<?> flagsCls = Class.forName(
                        "android.content.pm.PackageManager$PackageInfoFlags");
                java.lang.reflect.Method m = pm.getClass().getMethod(
                        "getPackageArchiveInfo", String.class, flagsCls);
                return (android.content.pm.PackageInfo) m.invoke(pm, path, flagsObj);
            }
            return pm.getPackageArchiveInfo(path, flags);
        } catch (Throwable t) {
            Log.w(TAG, "getPackageArchiveInfo 原始调用失败", t);
            return null;
        }
    }

    private static android.content.pm.PackageInfo getPackageArchiveInfoInternal(
            android.content.pm.PackageManager pm, String path, int flags, Object flagsObj) {
        if (pm == null) {
            return null;
        }
        android.content.pm.PackageInfo pi = callGetPackageArchiveInfo(pm, path, flags, flagsObj);
        if (pi == null) {
            java.io.File dst = null;
            try {
                Context c = sAppCtx;
                String srcDir = null;
                boolean shouldFallback = false;
                String copyFrom = path;
                if (c != null && path != null && path.length() > 0) {
                    try {
                        srcDir = c.getApplicationInfo() == null ? null
                                : c.getApplicationInfo().sourceDir;
                    } catch (Throwable ignored) {
                    }
                    if (srcDir != null && path.equals(srcDir)) {
                        shouldFallback = true;
                        copyFrom = srcDir;
                    } else if (srcDir != null) {
                        // 探针 #20 / 部分 App 会把自身 APK 复制到私有目录再解析；
                        // 这些副本若被 native 重定向成 origin.apk 会解析失败。
                        // 仅在「位于本应用 dataDir 下 + 与自身 APK 等长」时用真实 base 兜底。
                        try {
                            String dataDir = c.getApplicationInfo().dataDir;
                            java.io.File f = new java.io.File(path);
                            java.io.File sf = new java.io.File(srcDir);
                            if (dataDir != null && path.startsWith(dataDir + "/")
                                    && f.length() > 0 && f.length() == sf.length()) {
                                shouldFallback = true;
                                copyFrom = srcDir;
                            }
                        } catch (Throwable ignored) {
                        }
                    }
                }
                if (shouldFallback) {
                    dst = java.io.File.createTempFile("nc_arch_", ".apk", c.getCodeCacheDir());
                    dst.delete();
                    // ⚠️ 不能直接 `cp <base.apk> <dst>`：native exec hook（#20）会把
                    // argv 里的 base.apk 改写成 origin.apk，兜底拿到的就不是真实安装包。
                    // 把源路径放环境变量、经 sh 展开，argv 里不出现 base.apk。
                    java.lang.ProcessBuilder pb = new java.lang.ProcessBuilder(
                            "sh", "-c", "cp \"$NC_ARCHIVE_SRC\" \"$1\"",
                            "sh", dst.getAbsolutePath())
                            .redirectErrorStream(true);
                    pb.environment().put("NC_ARCHIVE_SRC", copyFrom);
                    Process pr = pb.start();
                    try {
                        java.io.InputStream pin = pr.getInputStream();
                        if (pin != null) {
                            byte[] pbuf = new byte[256];
                            while (pin.read(pbuf) >= 0) { /* drain */ }
                            pin.close();
                        }
                    } catch (Throwable ignored) {
                    }
                    int rc = pr.waitFor();
                    pr.destroy();
                    if (rc == 0 && dst.isFile() && dst.length() > 0) {
                        pi = callGetPackageArchiveInfo(
                                pm, dst.getAbsolutePath(), flags, flagsObj);
                    }
                }
            } catch (Throwable t) {
                Log.w(TAG, "getPackageArchiveInfo fallback 失败", t);
            } finally {
                if (dst != null) {
                    try {
                        dst.delete();
                    } catch (Throwable ignored) {
                    }
                }
            }
        }
        if (pi != null) {
            try {
                String pkg = sAppCtx == null ? null : sAppCtx.getPackageName();
                if (pkg != null && (pi.packageName == null || pkg.equals(pi.packageName))) {
                    android.content.pm.Signature[] fake = fakeSignatures();
                    if (fake != null) {
                        pi.signatures = fake;
                        if (android.os.Build.VERSION.SDK_INT >= 28 && pi.signingInfo != null) {
                            try {
                                android.content.pm.Signature[] arr =
                                        pi.signingInfo.getApkContentsSigners();
                                if (arr != null && arr.length > 0) {
                                    for (int i = 0; i < arr.length; i++) arr[i] = fake[0];
                                }
                            } catch (Throwable ignored) {
                            }
                            try {
                                android.content.pm.Signature[] hist =
                                        pi.signingInfo.getSigningCertificateHistory();
                                if (hist != null && hist.length > 0) {
                                    for (int i = 0; i < hist.length; i++) hist[i] = fake[0];
                                }
                            } catch (Throwable ignored) {
                            }
                        }
                    }
                }
            } catch (Throwable t) {
                Log.w(TAG, "getPackageArchiveInfo 签名替换失败", t);
            }
        }
        return pi;
    }

    private static synchronized android.content.pm.Signature[] fakeSignatures() {
        if (sFakeSig != null) {
            return sFakeSig;
        }
        try {
            if ((CERT_B64 == null || CERT_B64.isEmpty()) && sAppCtx != null) {
                CERT_B64 = readCertFromConfig(sAppCtx);
            }
            if (CERT_B64 == null || CERT_B64.isEmpty()) {
                return null;
            }
            byte[] der = android.util.Base64.decode(CERT_B64, android.util.Base64.DEFAULT);
            sFakeSig = new android.content.pm.Signature[]{
                    new android.content.pm.Signature(der)};
        } catch (Throwable t) {
            Log.w(TAG, "构造伪造证书失败", t);
        }
        return sFakeSig;
    }

    // ─────────────────── native 层 APK 路径重定向 ───────────────────

    /** native 库名（打进 lib/{abi}/libusign.so） */
    private static final String NATIVE_LIB = "usign";

    /** origin.apk 在 assets 里的位置（注入器投放，= 原签名 APK 全量副本） */
    private static final String ORIGIN_ASSET = "nc_sigfix/origin.apk";

    /** origin.apk 在私有目录的落点文件名 */
    private static final String ORIGIN_FILE = "sigfix-origin.apk";
    private static final String ORIGIN_MANIFEST_ASSET = "nc_sigfix/origin_manifest.bin";
    private static final String ORIGIN_MANIFEST_MARK = "sigfix-origin.m0";

    /** 只装一次的标记（native hook 是进程级的，重复装会互相覆盖） */
    private static volatile boolean sNativeDone;

    /**
     * native 层：把 base.apk 的所有文件读操作重定向到 origin.apk。
     *
     * ==== 为什么需要这一层 ====
     * Java 层三层 hook（CREATOR / PMS 代理 / signingInfo）只能拦
     * "通过 PackageManager 问签名"的路径。目标 App 若绕开 PMS：
     *   · Java:  new ZipFile(getPackageResourcePath()) → 读 META-INF/*.RSA
     *   · native: __open_2 + fstat + mmap 解析 APK Signing Block（v2/v3）
     * 就完全不受影响。不同目标 so 的导入表各不相同（有的用 __open_2、
     * 有的用 fopen、有的用 open），所以覆盖的函数集按「路径类 libc 函数」
     * 全集来挂，不针对某个具体 so 裁剪。
     *
     * ==== 失败只降级 ====
     * 任何一步失败都只记日志：App 照常启动，只是这条路径没绕过。
     * 绝不能让 native 层的问题把 App 搞崩。
     */
    /** 隔离进程用：把 origin.apk 放进 memfd，native hook 重定向到 /proc/self/fd/N。
     *  返回 true 仅当 native hook 真成功（调用方据此决定是否置 sDone）。 */
    private static boolean installNativeRedirectMemfd(Context ctx) {
        String apkPath = resolveApkPath(ctx);
        if (apkPath == null) {
            Log.w(TAG, "隔离进程拿不到 APK 路径，跳过");
            return false;
        }
        byte[] origin;
        try {
            origin = readAssetBytes(ctx, ORIGIN_ASSET);
        } catch (Throwable t) {
            Log.w(TAG, "隔离进程读取 origin 资产失败", t);
            return false;
        }
        if (origin == null || origin.length == 0) return false;
        try {
            String libDir = ctx.getApplicationInfo() == null ? null
                    : ctx.getApplicationInfo().nativeLibraryDir;
            if (libDir == null) {
                Log.w(TAG, "隔离进程 nativeLibraryDir 为空");
                return false;
            }
            System.load(new java.io.File(libDir, "libusign.so").getAbsolutePath());
        } catch (Throwable t) {
            Log.w(TAG, "隔离进程加载 libusign.so 失败", t);
            return false;
        }
        boolean ok = nativeHookApkPathMemfd(apkPath, origin, sHookLevel);
        Log.i(TAG, "隔离进程 native 重定向(memfd) " + (ok ? "成功" : "失败"));
        return ok;
    }

    private static byte[] readAssetBytes(Context ctx, String name) throws Throwable {
        java.io.InputStream in = ctx.getAssets().open(name);
        try {
            java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream();
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) > 0) bos.write(buf, 0, n);
            return bos.toByteArray();
        } finally {
            in.close();
        }
    }

    /** 返回 true 表示 native 层已就绪（已安装 / 本次成功 / 包未投放 libusign.so
     *  的 java-only 场景无需 native）；返回 false 表示本次失败，需要重试。 */
    private static boolean installNativeRedirect(Context ctx) {
        if (sNativeDone) {
            Log.i(TAG, "native hook 已安装，跳过");
            return true;
        }
        java.io.File rep = null;
        try {
            // ① 定位当前 APK 路径（优先 PackageManager，失败退回 /proc/self/maps）
            String apkPath = resolveApkPath(ctx);
            if (apkPath == null) {
                Log.w(TAG, "拿不到自身 APK 路径，跳过 native 重定向");
                return false;
            }

            // ② 释放 origin.apk 到私有目录（已存在且大小一致则复用；写入走
            //    同目录唯一临时文件 + 原子 rename，多进程并发不会读到半截文件）
            rep = new java.io.File(ctx.getCodeCacheDir(), ORIGIN_FILE);
            long expect = assetSize(ctx, ORIGIN_ASSET);
            long baseLen = new java.io.File(apkPath).length();
            boolean reusable = rep.isFile() && expect > 0
                    && (rep.length() == expect
                        || (baseLen >= expect && rep.length() == baseLen));
            if (reusable) {
                Log.i(TAG, "origin.apk 已存在，复用: " + rep.length() + " B");
            } else {
                java.io.File tmp = null;
                try {
                    tmp = extractAssetToTemp(ctx, ORIGIN_ASSET, rep.getParentFile());
                    java.util.zip.CRC32 crc = new java.util.zip.CRC32();
                    java.util.HashMap<String, byte[]> repl =
                            originManifestReplacements(ctx, crc);
                    if (repl != null) {
                        rebuildOriginWithManifest(ctx, tmp, apkPath, repl);
                    }
                    alignOriginMetadata(apkPath, tmp);
                    atomicReplace(tmp, rep);
                    tmp = null;
                    if (repl != null) {
                        writeMarkerAtomic(
                                new java.io.File(rep.getParentFile(), ORIGIN_MANIFEST_MARK),
                                crc.getValue());
                    }
                    Log.i(TAG, "origin.apk 已原子释放: " + rep.length() + " B");
                } finally {
                    if (tmp != null && tmp.exists()) tmp.delete();
                }
            }
            ensureOriginOriginalManifest(ctx, rep, apkPath);
            alignOriginMetadataAtomic(apkPath, rep);

            // ③ 加载 native 库并装 hook
            //
            // 用绝对路径 System.load 而不是 loadLibrary：
            //   · loadLibrary 依赖 java.library.path / ClassLoader 的 nativeLibraryDir，
            //     在部分 ROM + 多 ClassLoader 场景下会找不到；
            //   · 绝对路径最直接，且能明确知道加载的是我们打进包里的那一份。
            String libDir = ctx.getApplicationInfo().nativeLibraryDir;
            java.io.File so = new java.io.File(libDir, "lib" + NATIVE_LIB + ".so");
            if (!so.isFile()) {
                // 未投放 libusign.so（--java-only 或原包 ABI 不支持）：没有
                // native 层可装，属于预期形态，允许 Java 层单独完成。
                Log.w(TAG, "找不到 native 库: " + so.getAbsolutePath()
                        + "（该 ABI 未投放？），按 java-only 继续");
                return true;
            }
            System.load(so.getAbsolutePath());
            Log.i(TAG, "native 库已加载: " + so.getAbsolutePath());

            /* hook 分层：level 从 sigfix.json 的 hookLevel 读，缺省 6（全量）。
             * 1=核心 2=+at/readlink 4/5/6 逐个加新接口。2027-01-01 复测
             * JMComic 2.1.17 默认 6 正常；保留分档供异常时降档排障。 */
            boolean ok = nativeHookApkPath(apkPath, rep.getAbsolutePath(), sHookLevel);
            if (ok) {
                sNativeDone = true;
                Log.i(TAG, "native 重定向已生效: " + apkPath + " -> " + rep.getAbsolutePath());
                return true;
            }
            Log.e(TAG, "native 重定向返回失败（不继续装 Java，避免跨源不一致）");
            return false;
        } catch (Throwable t) {
            Log.e(TAG, "native 重定向安装失败（不继续装 Java，避免跨源不一致）", t);
            return false;
        }
    }

    /** 取自身 APK 路径。优先 PMS，退回 /proc/self/maps 扫描。 */
    private static String resolveApkPath(Context ctx) {
        // 优先：ApplicationInfo.sourceDir（最可靠，且是真实安装路径）
        try {
            String p = ctx.getApplicationInfo().sourceDir;
            if (p != null && p.endsWith(".apk") && new java.io.File(p).isFile()) {
                return p;
            }
        } catch (Throwable ignored) {
        }
        // 退回：/proc/self/maps 里找 base.apk
        java.io.BufferedReader r = null;
        try {
            final String pkg = ctx.getPackageName();
            r = new java.io.BufferedReader(new java.io.FileReader("/proc/self/maps"));
            String line;
            while ((line = r.readLine()) != null) {
                String[] arr = line.split("\\s+");
                if (arr.length == 0) {
                    continue;
                }
                String path = arr[arr.length - 1];
                if (path.startsWith("/data/app/") && path.endsWith("/base.apk")
                        && path.contains(pkg)) {
                    return path;
                }
            }
        } catch (Throwable ignored) {
        } finally {
            if (r != null) {
                try {
                    r.close();
                } catch (Throwable ignored) {
                }
            }
        }
        return null;
    }

    /**
     * 如果 APK 里带了原始 AndroidManifest.xml（jian_box 注入的
     * assets/nc_sigfix/origin_manifest.bin），把 origin.apk 里的 Manifest 换回原版，
     * 并保留原 APK Signing Block。这样 origin 的 v1 MANIFEST.MF 摘要全部自洽，
     * 探针 #3/#7 直接读 APK 时不再报 AndroidManifest.xml 被改动。
     *
     * 多进程安全（M6）：读资产构造替换表（纯内存），需要重建时总是写唯一临时
     * 文件 + 原子 rename 覆盖目标，marker 也原子写；不再用固定 .old 中转。
     */
    private static java.util.HashMap<String, byte[]> originManifestReplacements(
            Context ctx, java.util.zip.CRC32 crcOut) {
        java.io.InputStream in = null;
        try {
            try {
                in = ctx.getAssets().open(ORIGIN_MANIFEST_ASSET);
            } catch (Throwable missing) {
                return null; // 旧管线没有这个资产，保持原行为
            }
            java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) > 0) bos.write(buf, 0, n);
            byte[] manifest = bos.toByteArray();
            if (manifest.length == 0) return null;
            java.util.HashMap<String, byte[]> repl = new java.util.HashMap<>();
            repl.put("AndroidManifest.xml", manifest);
            if (crcOut != null) crcOut.update(manifest);
            // 被 DexArchivePatch 改写的原始 dex（jian_box 注入 origin_dex_<name>.bin）
            try {
                String[] assets = ctx.getAssets().list("nc_sigfix");
                if (assets != null) {
                    for (String an : assets) {
                        if (an == null) continue;
                        if (!an.startsWith("origin_dex_") || !an.endsWith(".bin")) continue;
                        String dexName = an.substring("origin_dex_".length(),
                                an.length() - ".bin".length());
                        if (dexName.isEmpty()) continue;
                        java.io.InputStream din = ctx.getAssets().open("nc_sigfix/" + an);
                        try {
                            java.io.ByteArrayOutputStream dbos = new java.io.ByteArrayOutputStream();
                            while ((n = din.read(buf)) > 0) dbos.write(buf, 0, n);
                            byte[] db = dbos.toByteArray();
                            repl.put(dexName, db);
                            if (crcOut != null) crcOut.update(db);
                        } finally {
                            try { din.close(); } catch (Throwable ignored) {}
                        }
                    }
                }
            } catch (Throwable ignored) {
            }
            return repl;
        } catch (Throwable t) {
            Log.w(TAG, "读取 origin Manifest 替换资产失败", t);
            return null;
        } finally {
            if (in != null) {
                try { in.close(); } catch (Throwable ignored) {}
            }
        }
    }

    /** 从 target 重建带原 Manifest/dex 的新 ZIP（保留 Signing Block、对齐），
     *  用唯一临时文件 + 原子 rename 覆盖 target。 */
    private static void rebuildOriginWithManifest(Context ctx, java.io.File target,
            String apkPath, java.util.HashMap<String, byte[]> repl) throws Throwable {
        byte[] sigBlock = extractApkSigningBlock(target);
        java.io.File tmp = java.io.File.createTempFile(".sigfix-m0-", ".apk",
                target.getParentFile());
        try {
            rebuildZipWithManifest(target, tmp, repl);
            if (sigBlock != null && sigBlock.length > 0) {
                injectApkSigningBlock(tmp, sigBlock);
            }
            alignOriginMetadata(apkPath, tmp);
            atomicReplace(tmp, target);
            tmp = null;
        } finally {
            if (tmp != null && tmp.exists()) tmp.delete();
        }
    }

    private static void writeMarkerAtomic(java.io.File mark, long crc) throws Throwable {
        SigFixAtomic.writeBytesAtomic(mark,
                Long.toString(crc).getBytes("UTF-8"), ".sigfix-mk-");
    }

    private static void ensureOriginOriginalManifest(Context ctx, java.io.File rep,
            String apkPath) {
        try {
            java.util.zip.CRC32 crc = new java.util.zip.CRC32();
            java.util.HashMap<String, byte[]> repl =
                    originManifestReplacements(ctx, crc);
            if (repl == null) return;
            long crcVal = crc.getValue();
            java.io.File mark = new java.io.File(rep.getParentFile(), ORIGIN_MANIFEST_MARK);
            if (mark.isFile() && Long.toString(crcVal).equals(readSmallText(mark))) {
                return;
            }
            rebuildOriginWithManifest(ctx, rep, apkPath, repl);
            writeMarkerAtomic(mark, crcVal);
            Log.i(TAG, "origin 已恢复原始 Manifest（保留 Signing Block）");
        } catch (Throwable t) {
            Log.w(TAG, "恢复 origin 原始 Manifest 失败（不影响功能）", t);
        }
    }

    private static String readSmallText(java.io.File f) {
        java.io.FileInputStream in = null;
        try {
            in = new java.io.FileInputStream(f);
            byte[] b = new byte[64];
            int n = in.read(b);
            return n <= 0 ? "" : new String(b, 0, n, "UTF-8");
        } catch (Throwable t) {
            return "";
        } finally {
            if (in != null) {
                try {
                    in.close();
                } catch (Throwable ignored) {
                }
            }
        }
    }

    private static long crc32(byte[] data) {
        java.util.zip.CRC32 c = new java.util.zip.CRC32();
        c.update(data);
        return c.getValue();
    }

    /** 从 APK 的 CD 前取回 APK Signing Block（不含前导 8 字节长度字段）。 */
    private static byte[] extractApkSigningBlock(java.io.File f) {
        java.io.RandomAccessFile raf = null;
        try {
            raf = new java.io.RandomAccessFile(f, "r");
            long len = raf.length();
            int tail = (int) Math.min(len, 65557L);
            byte[] buf = new byte[tail];
            raf.seek(len - tail);
            raf.readFully(buf);
            int eocd = -1;
            for (int i = tail - 22; i >= 0; i--) {
                if (buf[i] == 0x50 && buf[i + 1] == 0x4b
                        && buf[i + 2] == 0x05 && buf[i + 3] == 0x06) {
                    int commentLen = (buf[i + 20] & 0xff)
                            | ((buf[i + 21] & 0xff) << 8);
                    if (i + 22 + commentLen == tail) {
                        eocd = i;
                        break;
                    }
                }
            }
            if (eocd < 0) return null;
            long cdOffset = ((long) (buf[eocd + 16] & 0xff))
                    | ((long) (buf[eocd + 17] & 0xff) << 8)
                    | ((long) (buf[eocd + 18] & 0xff) << 16)
                    | ((long) (buf[eocd + 19] & 0xff) << 24);
            if (cdOffset < 32 || cdOffset > len - 22) return null;
            byte[] foot = new byte[24];
            raf.seek(cdOffset - 24);
            raf.readFully(foot);
            byte[] magic = "APK Sig Block 42".getBytes("US-ASCII");
            for (int i = 0; i < 16; i++) {
                if (foot[8 + i] != magic[i]) return null;
            }
            long size = 0;
            for (int i = 0; i < 8; i++) {
                size |= ((long) (foot[i] & 0xff)) << (8 * i);
            }
            long total = size + 8;
            if (total < 32 || total > cdOffset) return null;
            long start = cdOffset - total;
            if ((size & 7) != 0) {
                // 标准格式 size 不含前 8 字节；无效则放弃
            }
            byte[] block = new byte[(int) total];
            raf.seek(start);
            raf.readFully(block);
            return block;
        } catch (Throwable t) {
            return null;
        } finally {
            if (raf != null) {
                try {
                    raf.close();
                } catch (Throwable ignored) {
                }
            }
        }
    }

    /** 重新打包 ZIP，保留各条目压缩方式，并按 replacements 替换指定条目。 */
    private static void rebuildZipWithManifest(java.io.File src, java.io.File dst,
                                               java.util.HashMap<String, byte[]> repl) throws Throwable {
        java.util.zip.ZipFile zf = new java.util.zip.ZipFile(src);
        CountingOutputStream counter = null;
        java.util.zip.ZipOutputStream zos = null;
        try {
            counter = new CountingOutputStream(new java.io.FileOutputStream(dst));
            zos = new java.util.zip.ZipOutputStream(counter);
            java.util.Enumeration<? extends java.util.zip.ZipEntry> en = zf.entries();
            while (en.hasMoreElements()) {
                java.util.zip.ZipEntry e = en.nextElement();
                String name = e.getName();
                byte[] data;
                byte[] repData = repl.get(name);
                if (repData != null) {
                    data = repData;
                } else {
                    java.io.InputStream ein = zf.getInputStream(e);
                    try {
                        java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream();
                        byte[] b = new byte[8192];
                        int n;
                        while ((n = ein.read(b)) > 0) bos.write(b, 0, n);
                        data = bos.toByteArray();
                    } finally {
                        ein.close();
                    }
                }
                java.util.zip.ZipEntry ne = new java.util.zip.ZipEntry(name);
                if (e.getTime() > 0) ne.setTime(e.getTime());
                if (e.isDirectory()) {
                    ne.setMethod(java.util.zip.ZipEntry.STORED);
                    ne.setSize(0);
                    ne.setCompressedSize(0);
                    ne.setCrc(0);
                    zos.putNextEntry(ne);
                    zos.closeEntry();
                    continue;
                }
                boolean stored = e.getMethod() == java.util.zip.ZipEntry.STORED;
                if (stored) {
                    ne.setMethod(java.util.zip.ZipEntry.STORED);
                    ne.setSize(data.length);
                    ne.setCompressedSize(data.length);
                    ne.setCrc(crc32(data));
                    int align = name.endsWith(".so") ? 4096
                            : (name.equals("resources.arsc") ? 4 : 4);
                    long base = counter.count + 30 + name.getBytes("UTF-8").length;
                    int extraLen = (int) ((align - (base % align)) % align);
                    if (extraLen > 0) {
                        if (extraLen < 4) extraLen += align;
                        byte[] extra = new byte[extraLen];
                        extra[0] = 0; extra[1] = 0;
                        int sz = extraLen - 4;
                        extra[2] = (byte) (sz & 0xff);
                        extra[3] = (byte) ((sz >> 8) & 0xff);
                        ne.setExtra(extra);
                    }
                } else {
                    ne.setMethod(java.util.zip.ZipEntry.DEFLATED);
                }
                zos.putNextEntry(ne);
                zos.write(data);
                zos.closeEntry();
            }
            zos.finish();
            zos.close();
            zos = null;
        } finally {
            if (zos != null) {
                try { zos.close(); } catch (Throwable ignored) {}
            }
            try { zf.close(); } catch (Throwable ignored) {}
        }
    }

    /** 把 Signing Block 插到新 ZIP 的 Central Directory 之前，并修正 EOCD 的 CD 偏移。 */
    private static void injectApkSigningBlock(java.io.File zip, byte[] block) throws Throwable {
        java.io.RandomAccessFile raf = new java.io.RandomAccessFile(zip, "r");
        long len = raf.length();
        if (len < 22) { raf.close(); return; }
        byte[] eocd = new byte[22];
        raf.seek(len - 22);
        raf.readFully(eocd);
        raf.close();
        if (!(eocd[0] == 0x50 && eocd[1] == 0x4b && eocd[2] == 0x05 && eocd[3] == 0x06)) {
            return;
        }
        long cdOffset = ((long) (eocd[16] & 0xff))
                | ((long) (eocd[17] & 0xff) << 8)
                | ((long) (eocd[18] & 0xff) << 16)
                | ((long) (eocd[19] & 0xff) << 24);
        if (cdOffset < 0 || cdOffset > len - 22) return;
        long newCd = cdOffset + block.length;
        byte[] newOff = new byte[4];
        newOff[0] = (byte) (newCd & 0xff);
        newOff[1] = (byte) ((newCd >> 8) & 0xff);
        newOff[2] = (byte) ((newCd >> 16) & 0xff);
        newOff[3] = (byte) ((newCd >> 24) & 0xff);
        java.io.File tmp = java.io.File.createTempFile(".sigfix-sb-", ".tmp",
                zip.getParentFile());
        try {
            java.io.FileInputStream in = new java.io.FileInputStream(zip);
            java.io.FileOutputStream out = new java.io.FileOutputStream(tmp);
            try {
                copyN(in, out, cdOffset);
                out.write(block);
                long rest = (len - 22) - cdOffset;
                copyN(in, out, rest);
                out.write(eocd, 0, 16);
                out.write(newOff);
                out.write(eocd, 20, 2);
                out.flush();
                try { out.getFD().sync(); } catch (Throwable ignored) {}
            } finally {
                try { out.close(); } catch (Throwable ignored) {}
                try { in.close(); } catch (Throwable ignored) {}
            }
            atomicReplace(tmp, zip);
            tmp = null;
        } finally {
            if (tmp != null && tmp.exists()) tmp.delete();
        }
    }

    private static void copyN(java.io.InputStream in, java.io.OutputStream out, long n)
            throws Throwable {
        byte[] buf = new byte[65536];
        long left = n;
        while (left > 0) {
            int ask = (int) Math.min(left, buf.length);
            int r = in.read(buf, 0, ask);
            if (r < 0) throw new java.io.EOFException();
            out.write(buf, 0, r);
            left -= r;
        }
    }

    private static final class CountingOutputStream extends java.io.FilterOutputStream {
        long count = 0;

        CountingOutputStream(java.io.OutputStream out) {
            super(out);
        }

        @Override
        public void write(int b) throws java.io.IOException {
            out.write(b);
            count++;
        }

        @Override
        public void write(byte[] b, int off, int len) throws java.io.IOException {
            out.write(b, off, len);
            count += len;
        }
    }

    /**
     * 把 origin.apk 补齐到真实 base.apk 的大小并同步 mtime，用于多进程状态探测
     * (#17)：主进程 stat(base.apk) 走 native 重定向会看到 origin 的长度/mtime，
     * 隔离进程读真实 base；两边 File.length/lastModified 必须一致。
     * 追加内容放在 ZIP EOCD comment 里，保持 origin 仍是合法 ZIP。
     */
    private static void alignOriginMetadata(String apkPath, java.io.File rep) {
        try {
            java.io.File src = new java.io.File(apkPath);
            long targetLen = src.length();
            long targetMtime = src.lastModified();
            long curLen = rep.length();
            if (targetLen > curLen && targetLen - curLen <= 60000) {
                long delta = targetLen - curLen;
                java.io.RandomAccessFile raf = new java.io.RandomAccessFile(rep, "rw");
                try {
                    int tail = (int) Math.min(curLen, 65557L);
                    byte[] buf = new byte[tail];
                    raf.seek(curLen - tail);
                    raf.readFully(buf);
                    int eocd = -1;
                    for (int i = tail - 22; i >= 0; i--) {
                        if (buf[i] == 0x50 && buf[i + 1] == 0x4b
                                && buf[i + 2] == 0x05 && buf[i + 3] == 0x06) {
                            eocd = i;
                            break;
                        }
                    }
                    if (eocd >= 0) {
                        int commentLen = (buf[eocd + 20] & 0xff)
                                | ((buf[eocd + 21] & 0xff) << 8);
                        if (eocd + 22 + commentLen == tail) {
                            int newComment = commentLen + (int) delta;
                            if (newComment <= 65535) {
                                raf.seek(curLen - tail + eocd + 20);
                                raf.write(newComment & 0xff);
                                raf.write((newComment >>> 8) & 0xff);
                                raf.seek(curLen);
                                byte[] zeros = new byte[(int) Math.min(delta, 8192L)];
                                long left = delta;
                                while (left > 0) {
                                    int n = (int) Math.min(left, zeros.length);
                                    raf.write(zeros, 0, n);
                                    left -= n;
                                }
                                Log.i(TAG, "origin 已补齐到 base 大小: " + targetLen
                                        + " (+" + delta + "B comment)");
                            }
                        }
                    }
                } finally {
                    raf.close();
                }
            }
            if (targetMtime > 0) {
                rep.setLastModified(targetMtime);
            }
        } catch (Throwable t) {
            Log.w(TAG, "对齐 origin 元数据失败（不影响功能）", t);
        }
    }

    /** 原子对齐：需要补 EOCD comment 时复制到唯一临时文件改完再 rename；
     *  不需要补时只更新 mtime（不改内容）。 */
    private static void alignOriginMetadataAtomic(String apkPath, java.io.File rep) {
        try {
            java.io.File src = new java.io.File(apkPath);
            long targetLen = src.length();
            long targetMtime = src.lastModified();
            long curLen = rep.length();
            boolean needPad = targetLen > curLen && targetLen - curLen <= 60000;
            if (!needPad) {
                if (targetMtime > 0) rep.setLastModified(targetMtime);
                return;
            }
            java.io.File tmp = SigFixAtomic.copyToTemp(rep, rep.getParentFile());
            try {
                alignOriginMetadata(apkPath, tmp);
                atomicReplace(tmp, rep);
                tmp = null;
            } finally {
                if (tmp != null && tmp.exists()) tmp.delete();
            }
        } catch (Throwable t) {
            Log.w(TAG, "对齐 origin 元数据（原子）失败（不影响功能）", t);
        }
    }

    /** 同目录临时文件 + 原子 rename 覆盖目标（实现与宿主测试在 SigFixAtomic）。 */
    private static void atomicReplace(java.io.File tmp, java.io.File dst)
            throws java.io.IOException {
        SigFixAtomic.atomicReplace(tmp, dst);
    }

    /** 把资产完整写入目标同目录的唯一临时文件（不覆盖最终文件）。 */
    private static java.io.File extractAssetToTemp(Context ctx, String name,
            java.io.File dir) throws Throwable {
        java.io.InputStream in = ctx.getAssets().open(name);
        try {
            return SigFixAtomic.extractToTemp(in, dir);
        } finally {
            try { in.close(); } catch (Throwable ignored) {}
        }
    }

    /** native 实现：安装 IO 重定向 hook。成功返回 true。 */
    private static native boolean nativeHookApkPath(String apkPath, String repPath, int level);
    private static native boolean nativeHookApkPathMemfd(String apkPath, byte[] origin, int level);

    private static long assetSize(Context ctx, String name) throws Throwable {        android.content.res.AssetFileDescriptor fd = ctx.getAssets().openFd(name);
        try {
            return fd.getLength();
        } finally {
            fd.close();
        }
    }

    private static void extractAsset(Context ctx, String name, java.io.File out) throws Throwable {
        java.io.File tmp = extractAssetToTemp(ctx, name, out.getParentFile());
        try {
            // ⚠️ 必须改成只读，否则加载会被系统拒绝。
            //
            // 实测（Android 17 / HyperOS）：
            //   SecurityException: Writable dex file '.../sigfix-payload.dex' is not allowed.
            //   at dalvik.system.DexFile.openDexFileNative
            //
            // Android 14+ 禁止加载"可写"的 dex 文件，用来堵"把代码写到磁盘再加载"
            // 这类注入手法。setReadOnly() 之后就能正常加载了 —— 文件依然在我们
            // 自己的私有目录里，只是去掉写权限位。
            tmp.setReadOnly();
            if (tmp.canWrite()) {
                Log.w(TAG, "setReadOnly() 未生效，尝试 chmod");
                try {
                    java.lang.Runtime.getRuntime().exec(
                            new String[]{"chmod", "400", tmp.getAbsolutePath()}).waitFor();
                } catch (Throwable ignored) {
                }
            }
            atomicReplace(tmp, out);
            tmp = null;
            Log.i(TAG, "payload dex 已原子投放并设为只读: canWrite=" + out.canWrite());
        } finally {
            if (tmp != null && tmp.exists()) tmp.delete();
        }
    }
}
