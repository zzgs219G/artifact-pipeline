package com.nc.uncheck;

import android.app.Application;
import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.Signature;
import android.os.Build;
import android.os.IBinder;
import android.os.IInterface;
import android.os.Parcel;
import android.os.RemoteException;
import android.util.Base64;
import android.util.Log;

import java.lang.reflect.Field;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;

/**
 * SigFixImpl —— 真正干活的类。**不被打进 App 的 dex**，而是单独编成
 * `payload.dex` 放进 assets，运行时由 {@link SigFix}（引导器）
 * 用 `DexFile(String)` 让 **BootClassLoader** 加载。
 *
 * 为什么要独立 dex：见 SigFix 的注释。核心是「由谁加载决定了能不能
 * 访问隐藏 API」——BootClassLoader 域被视为系统代码，不受 hidden API 拦截。
 *
 * ==== 它做的事 ====
 * 把 `ActivityThread` / `ApplicationPackageManager` 里持有
 * `IPackageManager` 的字段换成动态代理，在返回值上改签名与 ApplicationInfo。
 * App 自己的校验代码一个字都不动，所以它怎么写校验、怎么混淆都不影响。
 *
 * ==== 兼容性约束（每一条都对应一类"换手机就打不开"）====
 * 1. 永不抛异常出本类：每个步骤独立 try/catch，失败只记日志。
 * 2. 字段按**类型**查找，不按名字（`sPackageManager` / `mPackageManager` 改过名）。
 * 3. 在 `IPackageManager` **接口层**代理，不在 Parcel 字节层，
 *    避免 AIDL 编解码随版本变化而失效。
 * 4. `SigningDetails` 里所有 `Signature[]` 字段都换（signatures +
 *    pastSigningCertificates 是两个不同字段，只换前者时
 *    `getSigningCertificateHistory()` 会读到旧值）。
 * 5. 只改目标包自己的 `PackageInfo`，别的包（如 emoji 字体 Provider）保持原样。
 * 6. 幂等：已是被 Proxy 包过的对象就跳过，不叠加。
 */
public final class SigFixImpl {

    private static final String TAG = "SigFixImpl";

    /** payload.dex 的绝对路径，由引导器在调用 install 前通过 setPayloadPath 传入。 */
    private static String sPayloadPath;

    /** 供引导器设置 payload.dex 路径（handlerLoader 需要它）。 */
    public static void setPayloadPath(String path) {
        sPayloadPath = path;
    }

    private static Signature[] sFake;
    /** 原 Application 类名（空串表示 android.app.Application） */
    private static String sOriginalAppForHandler = "";
    private static String sTargetPkg;
    private static boolean sFakeReady;
    /** 只打一次"已生效"日志，避免每次 PackageInfo 都刷屏。 */
    private static boolean sLoggedOnce;

    private SigFixImpl() {
    }

    /**
     * @param ctx     目标 App 的 Context
     * @param certB64 原版证书 DER 的 Base64
     */
    public static boolean install(Context ctx, String certB64, String originalApp) {
        Log.i(TAG, "install() 进入（BootClassLoader 域）");

        if (!sFakeReady) {
            try {
                byte[] der = Base64.decode(certB64, Base64.DEFAULT);
                sFake = new Signature[]{new Signature(der)};
                sFakeReady = true;
                Log.i(TAG, "伪造证书就绪，DER " + der.length + " 字节");
            } catch (Throwable t) {
                Log.e(TAG, "构造 Signature 失败", t);
                return false;
            }
        }

        if (sTargetPkg == null) {
            try {
                sTargetPkg = ctx.getPackageName();
            } catch (Throwable t) {
                Log.e(TAG, "取包名失败", t);
                return false;
            }
            Log.i(TAG, "目标包名: " + sTargetPkg);
        }

        // 关键验证点：现在能否访问隐藏 API（能则说明 BootClassLoader 绕法生效）
        try {
            Class<?> clsAt = Class.forName("android.app.ActivityThread");
            Method m = clsAt.getDeclaredMethod("currentActivityThread", new Class[0]);
            m.setAccessible(true);
            Object at = m.invoke(null);
            Log.i(TAG, "隐藏 API 可访问 ✓ currentActivityThread=" + (at != null));
        } catch (Throwable t) {
            Log.e(TAG, "隐藏 API 仍不可访问 ✗ BootClassLoader 绕法在本机无效", t);
            return false;
        }

        // 注意：必须在 hook 之前赋值，IpmHandler 构造时会读取它。
        if (originalApp == null) originalApp = "";
        sOriginalAppForHandler = originalApp;

        // 不替换 PackageInfo.CREATOR（探针 #8/#18/#23 会直接抓 CREATOR 代理）；
        // 改为在 IPackageManager 代理返回时直接改 PackageInfo/ApplicationInfo 对象。
        // 局限：绕过 PackageManager、直接反序列化 Parcel 的路径不在覆盖范围内。
        boolean okAt = hookActivityThread();
        boolean okPm = hookExistingPackageManager(ctx);
        boolean ok = okAt && okPm;
        if (!ok) {
            // 半生效不得当成完成：返回 false，让 SigFix 不置 sDone，在下一个
            // 注入点重试（避免 PM 报真实新签名、文件却读 origin 的跨源矛盾）。
            Log.e(TAG, "Java PM hook 未完整生效（ActivityThread=" + okAt
                    + ", 已有PM=" + okPm + "），等待重试");
        }
        return ok;
    }


    // ───────────────── Application 代理兼容（2027-01-01 F-P1-1/P1-2）─────────────────
    //
    // 这些方法在 BootClassLoader（platform domain）执行，才能访问
    // LoadedApk.getAppFactory() 等 hidden API（App 域 targetSdk>O 会被拒绝）。

    /**
     * 在平台域经原包 AppComponentFactory 创建原 Application（保留自定义工厂的
     * 构造/依赖注入）。不可用返回 null；失败抛异常给调用方决定兜底。
     */
    public static Application instantiateOriginalApplication(Context ctx, ClassLoader cl,
                                                             String className) throws Throwable {
        Class<?> clsAt = Class.forName("android.app.ActivityThread");
        Object at = currentActivityThread(clsAt);
        Object loadedApk = null;
        if (at != null) {
            Field boundF = findFieldByName(at.getClass(), "mBoundApplication");
            if (boundF != null) {
                boundF.setAccessible(true);
                Object bound = boundF.get(at);
                if (bound != null) {
                    Field infoF = findFieldByName(bound.getClass(), "info");
                    if (infoF != null) {
                        infoF.setAccessible(true);
                        loadedApk = infoF.get(bound);
                    }
                }
            }
        }
        if (loadedApk == null) {
            Field pkgInfoF = findFieldByName(ctx.getClass(), "mPackageInfo");
            if (pkgInfoF != null) {
                pkgInfoF.setAccessible(true);
                loadedApk = pkgInfoF.get(ctx);
            }
        }
        if (loadedApk == null) throw new IllegalStateException("LoadedApk unavailable");
        Method getFactory = findMethod(loadedApk.getClass(), "getAppFactory");
        if (getFactory == null) return null;
        getFactory.setAccessible(true);
        Object factory = getFactory.invoke(loadedApk);
        if (factory == null) return null;
        Method inst = findMethod(factory.getClass(), "instantiateApplication",
                ClassLoader.class, String.class);
        if (inst == null) return null;
        inst.setAccessible(true);
        Object app;
        try {
            app = inst.invoke(factory, cl, className);
        } catch (InvocationTargetException ite) {
            throw (ite.getCause() != null ? ite.getCause() : ite);
        }
        if (app == null) return null;
        if (!(app instanceof Application)) {
            throw new ClassCastException("AppComponentFactory returned " + app.getClass().getName());
        }
        Log.i(TAG, "平台域经原 AppComponentFactory 创建原 Application: " + className
                + "（factory=" + factory.getClass().getName() + "）");
        return (Application) app;
    }

    /**
     * 把系统眼里的 Application 身份从壳换回原实例（平台域执行，hidden API 不被拦）。
     * 替换 mInitialApplication / LoadedApk.mApplication / mAllApplications /
     * ContextImpl.mOuterContext，全部回读校验并记录日志。
     */
    public static boolean swapApplicationIdentity(Context base, Application original,
                                                   Application shell) {
        if (original == null) return false;
        boolean ok = true;
        try {
            Class<?> clsAt = Class.forName("android.app.ActivityThread");
            Object at = currentActivityThread(clsAt);
            if (at == null) {
                Log.w(TAG, "swapIdentity: ActivityThread=null");
                ok = false;
            } else {
                ok &= setFieldChecked(at, "mInitialApplication", original, "mInitialApplication");
                Field boundF = findFieldByName(at.getClass(), "mBoundApplication");
                if (boundF != null) {
                    boundF.setAccessible(true);
                    Object bound = boundF.get(at);
                    if (bound != null) {
                        Field infoF = findFieldByName(bound.getClass(), "info");
                        if (infoF != null) {
                            infoF.setAccessible(true);
                            Object info = infoF.get(bound);
                            if (info != null) {
                                ok &= setFieldChecked(info, "mApplication", original,
                                        "LoadedApk.mApplication");
                            }
                        }
                    }
                }
                Field listF = findFieldByName(at.getClass(), "mAllApplications");
                if (listF != null) {
                    listF.setAccessible(true);
                    Object lo = listF.get(at);
                    if (lo instanceof java.util.List) {
                        @SuppressWarnings("unchecked")
                        java.util.List<Object> list = (java.util.List<Object>) lo;
                        boolean replaced = false, hasOrig = false;
                        for (int i = 0; i < list.size(); i++) {
                            Object v = list.get(i);
                            if (v == shell) {
                                list.set(i, original);
                                replaced = true;
                            }
                            if (list.get(i) == original) hasOrig = true;
                        }
                        if (!hasOrig) list.add(original);
                        Log.i(TAG, "swapIdentity: mAllApplications 替换完成（含原实例="
                                + list.contains(original) + "，仍含壳="
                                + (shell != null && list.contains(shell))
                                + "，替换=" + replaced + "）");
                    } else {
                        Log.w(TAG, "swapIdentity: mAllApplications 不是 List");
                        ok = false;
                    }
                } else {
                    Log.w(TAG, "swapIdentity: 找不到 mAllApplications");
                    ok = false;
                }
            }
        } catch (Throwable t) {
            Log.e(TAG, "swapIdentity ActivityThread 字段失败", t);
            ok = false;
        }
        try {
            if (base != null) {
                ok &= setFieldChecked(base, "mOuterContext", original,
                        "ContextImpl.mOuterContext");
            } else {
                Log.w(TAG, "swapIdentity: base context null");
                ok = false;
            }
        } catch (Throwable t) {
            Log.e(TAG, "swapIdentity outerContext 失败", t);
            ok = false;
        }
        return ok;
    }

    private static boolean setFieldChecked(Object obj, String name, Object value, String label) {
        try {
            Field f = findFieldByName(obj.getClass(), name);
            if (f == null) {
                Log.w(TAG, "swapIdentity: 找不到字段 " + label);
                return false;
            }
            f.setAccessible(true);
            f.set(obj, value);
            boolean same = (f.get(obj) == value);
            if (same) {
                Log.i(TAG, "swapIdentity: " + label + " 替换成功（回读一致）");
            } else {
                Log.w(TAG, "swapIdentity: " + label + " 回读不一致");
            }
            return same;
        } catch (Throwable t) {
            Log.w(TAG, "swapIdentity: " + label + " 替换失败", t);
            return false;
        }
    }

    private static Field findFieldByName(Class<?> cls, String name) {
        for (Class<?> c = cls; c != null && c != Object.class; c = c.getSuperclass()) {
            try {
                Field f = c.getDeclaredField(name);
                if (f != null) return f;
            } catch (Throwable ignored) {
            }
        }
        return null;
    }

    private static Method findMethod(Class<?> owner, String name, Class<?>... params) {
        for (Class<?> c = owner; c != null && c != Object.class; c = c.getSuperclass()) {
            try {
                Method m = c.getDeclaredMethod(name, params);
                if (m != null) return m;
            } catch (Throwable ignored) {
            }
        }
        return null;
    }

    // ───────────────────────── 主 hook ─────────────────────────

    private static boolean hookActivityThread() {
        try {
            Class<?> clsAt = Class.forName("android.app.ActivityThread");
            Class<?> clsIpm = Class.forName("android.content.pm.IPackageManager");

            // ⚠️ ActivityThread 里那个字段是 **STATIC VOLATILE**（dexdump 实测：
            //    name='sPackageManager' type='Landroid/content/pm/IPackageManager;'
            //    access=0x0048 (STATIC VOLATILE)）。
            //    原来按「实例字段」用 field.get(activityThread) 去改，
            //    对 static 字段取到的是 null / 改的是错误位置 —— 这是
            //    「hook 报告成功但 App 完全没走代理」的真正原因。
            //    正确做法：static 字段一律 field.get(null) / field.set(null, ...)。
            Field field = findFieldByType(clsAt, clsIpm);
            if (field == null) {
                Log.w(TAG, "ActivityThread 里找不到 IPackageManager 类型字段");
                return false;
            }
            field.setAccessible(true);

            boolean isStatic = java.lang.reflect.Modifier.isStatic(field.getModifiers());
            Object holder = isStatic ? null : currentActivityThread(clsAt);
            if (!isStatic && holder == null) {
                Log.w(TAG, "ActivityThread 实例为 null，跳过");
                return false;
            }

            Object real = field.get(holder);
            if (real == null) {
                Log.w(TAG, "字段当前为 null（static=" + isStatic + "），跳过");
                return false;
            }

            // 参考 SRPatch：不替换 IPackageManager 本身（避免 #22 detect Proxy），
            // 只把它内部的 mRemote IBinder 换成 BinderRelay。
            boolean ok = wrapIpmBinder(clsIpm, real);
            Log.i(TAG, "ActivityThread." + field.getName()
                    + "（" + (isStatic ? "STATIC" : "实例") + "）底层 IBinder 包装"
                    + (ok ? "成功" : "失败（保留原对象）"));
            return ok;
        } catch (Throwable t) {
            Log.e(TAG, "hook ActivityThread 失败", t);
            return false;
        }
    }

    private static Object currentActivityThread(Class<?> clsAt) {
        try {
            Method m = clsAt.getDeclaredMethod("currentActivityThread", new Class[0]);
            m.setAccessible(true);
            return m.invoke(null);
        } catch (Throwable t) {
            return null;
        }
    }

    /**
     * 补一刀：改已创建出来的 ApplicationPackageManager 实例里的引用。
     *
     * 为什么必须补：`ApplicationPackageManager` 在构造时就把 `IPackageManager`
     * 存进了自己的字段。install() 执行时框架很可能已经创建过 PM 实例，
     * 那些实例仍指向旧对象 —— 只改 ActivityThread 覆盖不到它们。
     */
    private static boolean hookExistingPackageManager(Context ctx) {
        try {
            Object pm = ctx.getPackageManager();
            if (pm == null) {
                return false;
            }
            Class<?> clsIpm = Class.forName("android.content.pm.IPackageManager");
            Field field = findFieldByType(pm.getClass(), clsIpm);
            if (field == null) {
                Log.w(TAG, pm.getClass().getName() + " 里找不到 IPackageManager 类型字段");
                return false;
            }
            field.setAccessible(true);
            boolean isStatic = java.lang.reflect.Modifier.isStatic(field.getModifiers());
            Object holder = isStatic ? null : pm;
            Object real = field.get(holder);
            if (real == null) {
                Log.w(TAG, pm.getClass().getName() + "." + field.getName()
                        + " 为 null（static=" + isStatic + "），跳过");
                return false;
            }
            boolean ok = wrapIpmBinder(clsIpm, real);
            Log.i(TAG, pm.getClass().getSimpleName() + "." + field.getName()
                    + " 底层 IBinder 包装" + (ok ? "成功" : "失败（保留原对象）"));
            return ok;
        } catch (Throwable t) {
            Log.e(TAG, "hook 已存在的 PackageManager 失败", t);
            return false;
        }
    }

    /**
     * 把真实 IPackageManager 对象内部的 IBinder 字段（通常是 mRemote）换成
     * BinderRelay。外层 IPackageManager 仍是系统原生 Stub$Proxy，类/加载器
     * 不变（探针 #22 只看外层对象，参考 SRPatch 的 FakeIBinder 做法）。
     */
    private static boolean wrapIpmBinder(Class<?> iface, Object ipm) {
        try {
            if (ipm == null) return false;
            Field bf = findFieldByType(ipm.getClass(), IBinder.class);
            if (bf == null) {
                Log.w(TAG, "IPackageManager 实现里找不到 IBinder 字段: "
                        + ipm.getClass().getName());
                return false;
            }
            bf.setAccessible(true);
            Object cur = bf.get(ipm);
            if (!(cur instanceof IBinder)) {
                Log.w(TAG, "mRemote 不是 IBinder（" + (cur == null ? "null" : cur.getClass().getName()) + "）");
                return false;
            }
            if (cur.getClass().getName().endsWith("$BinderRelay")) {
                Log.i(TAG, "底层 IBinder 已是 BinderRelay（幂等）");
                return true;
            }
            ClassLoader cl = handlerLoader(iface);
            if (cl == null) {
                Log.e(TAG, "handlerLoader 为 null");
                return false;
            }
            // 事务号全部从系统生成的 Stub 常量读取；读不到（旧系统没这个
            // 接口）就用 -1 表示不拦截，避免猜错事务号误改其它 reply。
            int codePkg = staticInt("android.content.pm.IPackageManager$Stub",
                    "TRANSACTION_getPackageInfo", 3);
            int codeApp = staticInt("android.content.pm.IPackageManager$Stub",
                    "TRANSACTION_getApplicationInfo", -1);
            int codeHasCert = staticInt("android.content.pm.IPackageManager$Stub",
                    "TRANSACTION_hasSigningCertificate", -1);
            int codeHasUidCert = staticInt("android.content.pm.IPackageManager$Stub",
                    "TRANSACTION_hasUidSigningCertificate", -1);
            int codeListPkgs = staticInt("android.content.pm.IPackageManager$Stub",
                    "TRANSACTION_getInstalledPackages", -1);
            int codeListApps = staticInt("android.content.pm.IPackageManager$Stub",
                    "TRANSACTION_getInstalledApplications", -1);
            int targetUid = -1;
            try {
                targetUid = android.os.Process.myUid();
            } catch (Throwable ignored) {
            }
            int[] codes = new int[] { codePkg, codeApp, codeHasCert,
                    codeHasUidCert, codeListPkgs, codeListApps };
            Class<?> clsRelay = Class.forName(
                    "com.nc.uncheck.SigFixImpl$BinderRelay", true, cl);
            java.lang.reflect.Constructor<?> ctor = clsRelay.getDeclaredConstructor(
                    IBinder.class, Signature[].class, String.class, String.class,
                    int.class, int[].class);
            ctor.setAccessible(true);
            Object relay = ctor.newInstance(cur, sFake, sTargetPkg,
                    sOriginalAppForHandler, targetUid, codes);
            bf.set(ipm, relay);
            Object after = bf.get(ipm);
            boolean ok = after == relay;
            Log.i(TAG, "✓ " + ipm.getClass().getName() + "." + bf.getName()
                    + " -> BinderRelay" + (ok ? "（回读一致）" : "（回读不一致）"));
            return ok;
        } catch (Throwable t) {
            Log.e(TAG, "wrapIpmBinder 失败", t);
            return false;
        }
    }

    private static int staticInt(String clsName, String fieldName, int defVal) {
        try {
            Class<?> c = Class.forName(clsName);
            Field f = c.getDeclaredField(fieldName);
            f.setAccessible(true);
            return f.getInt(null);
        } catch (Throwable ignored) {
            return defVal;
        }
    }

    private static ClassLoader sHandlerLoader;

    /**
     * 给 Proxy 用的 ClassLoader。
     *
     * ==== 为什么这么绕 ====
     * 实测（Android 17）：
     *   · IPackageManager / IPackageManager$Stub$Proxy 的 ClassLoader 都是
     *     BootClassLoader（null）
     *   · Proxy.newProxyInstance 会用【接口的 ClassLoader】去解析 handler 类
     *   · 我们的 handler（SigFixImpl$IpmHandler）在 payload.dex 里，boot 看不到
     *   → NoClassDefFoundError: Class not found using the boot class loader
     *
     * ==== 解法 ====
     * 造一个 PathClassLoader(path=payload.dex, parent=BootClassLoader)：
     *   parent 是 boot → 能解析系统接口
     *   自身路径含 payload.dex → 能解析 handler
     * 但 Proxy 仍会用 iface.getClassLoader()。
     * 所以这里直接**把 handler 类也用这个 loader 重新加载一份**，
     * 保证 IpmHandler 的 Class 对象来自 sHandlerLoader。
     */
    private static synchronized ClassLoader handlerLoader(Class<?> iface) throws Throwable {
        if (sHandlerLoader != null) {
            return sHandlerLoader;
        }
        String dexPath = sPayloadPath;
        if (dexPath == null) {
            Log.e(TAG, "sPayloadPath 未设置");
            return null;
        }
        Class<?> clsPCL = Class.forName("dalvik.system.PathClassLoader");
        java.lang.reflect.Constructor<?> ctor =
                clsPCL.getDeclaredConstructor(String.class, ClassLoader.class);
        sHandlerLoader = (ClassLoader) ctor.newInstance(dexPath, null);
        Log.i(TAG, "handlerLoader 已创建: " + dexPath
                + " (parent=" + (sHandlerLoader.getParent() == null ? "BOOT" : "other") + ")");
        return sHandlerLoader;
    }

    private static final class IpmHandler implements InvocationHandler {
        private final Object mReal;
        /** 伪造签名。**必须是实例字段**：
         *  handler 类被 handlerLoader 重新加载后，是另一个 Class 副本，
         *  它看到的 SigFixImpl 静态字段全是 null（实测：sFake=false
         *  sTargetPkg=null）。所以数据必须经构造器传进来。 */
        private final Signature[] mFake;
        private final String mTargetPkg;
        private final String mOriginalApp;

        IpmHandler(Object real, Signature[] fake, String targetPkg, String originalApp) {
            mReal = real;
            mFake = fake;
            mTargetPkg = targetPkg;
            mOriginalApp = originalApp;
        }

        @Override
        public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
            Object ret;
            try {
                ret = method.invoke(mReal, args);
            } catch (InvocationTargetException e) {
                Throwable cause = e.getCause();
                throw (cause != null) ? cause : e;
            }
            try {
                patchPackageInfos(ret, mFake, mTargetPkg, mOriginalApp);
                patchApplicationInfos(ret, mTargetPkg, mOriginalApp);
            } catch (Throwable t) {
                Log.e(TAG, "[patchResult] 抛异常", t);
            }
            return ret;
        }
    }

    /**
     * 包住 IPackageManager 的底层 IBinder：拦截以下事务的 reply Parcel，
     * 把本包签名/Application 名改成原值后再写回调用方 Parcel，其它事务透传：
     *   · getPackageInfo / getApplicationInfo
     *   · hasSigningCertificate / hasUidSigningCertificate（按原证书重算 bool）
     *   · getInstalledPackages / getInstalledApplications（ParceledListSlice）
     *
     * 为什么必须在 Binder 层而不是换 IPackageManager 代理：探针 #22 会检测
     * 外层对象是否为 Proxy（见 SigFixImpl 类注释）。
     */
    private static final class BinderRelay implements IBinder {
        private final IBinder mReal;
        private final Signature[] mFake;
        private final String mPkg;
        private final String mOriginalApp;
        private final int mTargetUid;
        private final int mCodePkg;
        private final int mCodeApp;
        private final int mCodeHasCert;
        private final int mCodeHasUidCert;
        private final int mCodeListPkgs;
        private final int mCodeListApps;

        BinderRelay(IBinder real, Signature[] fake, String pkg, String originalApp,
                    int targetUid, int[] codes) {
            mReal = real;
            mFake = fake;
            mPkg = pkg;
            mOriginalApp = originalApp;
            mTargetUid = targetUid;
            mCodePkg = codes != null && codes.length > 0 ? codes[0] : 3;
            mCodeApp = codes != null && codes.length > 1 ? codes[1] : -1;
            mCodeHasCert = codes != null && codes.length > 2 ? codes[2] : -1;
            mCodeHasUidCert = codes != null && codes.length > 3 ? codes[3] : -1;
            mCodeListPkgs = codes != null && codes.length > 4 ? codes[4] : -1;
            mCodeListApps = codes != null && codes.length > 5 ? codes[5] : -1;
        }

        @Override
        public boolean transact(int code, Parcel data, Parcel reply, int flags)
                throws RemoteException {
            boolean handlePkg = (code == mCodePkg || (mCodePkg <= 0 && code == 3));
            boolean handleApp = (mCodeApp >= 0 && code == mCodeApp);
            boolean handleHasCert = (mCodeHasCert >= 0 && code == mCodeHasCert);
            boolean handleHasUidCert = (mCodeHasUidCert >= 0 && code == mCodeHasUidCert);
            boolean handleListPkgs = (mCodeListPkgs >= 0 && code == mCodeListPkgs);
            boolean handleListApps = (mCodeListApps >= 0 && code == mCodeListApps);
            boolean any = handlePkg || handleApp || handleHasCert
                    || handleHasUidCert || handleListPkgs || handleListApps;
            if (!any || reply == null || mFake == null || mPkg == null) {
                return mReal.transact(code, data, reply, flags);
            }

            // hasSigningCertificate* 的入参里带着调用方要核对的证书字节，
            // 需要先解析出来，再按原证书重算布尔结果（而不是照抄 PMS 的真实值）。
            boolean overrideCert = false;
            boolean certResult = false;
            if ((handleHasCert || handleHasUidCert) && data != null) {
                int savedPos = data.dataPosition();
                try {
                    data.setDataPosition(0);
                    data.enforceInterface("android.content.pm.IPackageManager");
                    if (handleHasCert) {
                        String reqPkg = data.readString();
                        byte[] reqCert = data.createByteArray();
                        int certType = data.readInt();
                        if (reqPkg != null && reqPkg.equals(mPkg)) {
                            overrideCert = true;
                            certResult = matchesFakeCert(reqCert, certType);
                        }
                    } else {
                        int reqUid = data.readInt();
                        byte[] reqCert = data.createByteArray();
                        int certType = data.readInt();
                        if (mTargetUid >= 0 && reqUid == mTargetUid) {
                            overrideCert = true;
                            certResult = matchesFakeCert(reqCert, certType);
                        }
                    }
                } catch (Throwable t) {
                    Log.w(TAG, "BinderRelay 解析 hasSigningCertificate 入参失败，透传", t);
                    overrideCert = false;
                } finally {
                    try {
                        data.setDataPosition(savedPos);
                    } catch (Throwable ignored) {
                    }
                }
            }

            Parcel tmp = Parcel.obtain();
            Parcel out = Parcel.obtain();
            try {
                // 底层 Binder 调用异常必须原样抛出，不能吞成 true + 空 reply
                // （调用方 readException 会拿到残段/空段，抛 RuntimeException）。
                final boolean ok = mReal.transact(code, data, tmp, flags);
                if (!ok) {
                    copyParcel(tmp, reply);
                    return false;
                }
                try {
                    tmp.setDataPosition(0);
                    if (tmp.dataAvail() < 8) {
                        copyParcel(tmp, reply);
                        return true;
                    }
                    int ex = tmp.readInt();
                    if (ex != 0) {
                        copyParcel(tmp, reply);
                        return true;
                    }
                    if (handleHasCert || handleHasUidCert) {
                        if (!overrideCert) {
                            copyParcel(tmp, reply);
                            return true;
                        }
                        out.writeNoException();
                        out.writeInt(certResult ? 1 : 0);
                        copyParcel(out, reply);
                        return true;
                    }
                    int present = tmp.readInt();
                    if (present == 0) {
                        copyParcel(tmp, reply);
                        return true;
                    }
                    if (handlePkg) {
                        PackageInfo pi = PackageInfo.CREATOR.createFromParcel(tmp);
                        patchOne(pi, mFake, mPkg, mOriginalApp);
                        out.writeNoException();
                        out.writeInt(1);
                        pi.writeToParcel(out, 0);
                    } else if (handleApp) {
                        android.content.pm.ApplicationInfo ai =
                                android.content.pm.ApplicationInfo.CREATOR.createFromParcel(tmp);
                        if (ai != null && mPkg.equals(ai.packageName)) {
                            String want = (mOriginalApp == null || mOriginalApp.isEmpty())
                                    ? "android.app.Application" : mOriginalApp;
                            ai.className = want;
                            ai.name = want;
                        }
                        out.writeNoException();
                        out.writeInt(1);
                        ai.writeToParcel(out, 0);
                    } else {
                        // getInstalledPackages / getInstalledApplications 返回
                        // ParceledListSlice。这里按它的 wire format 用**公开**
                        // Parcel API 手工读（BinderRelay 由 handlerLoader 加载，
                        // 属于应用域，反射 @hide 的 ParceledListSlice 会被 hidden
                        // API 拦）。读全后改本包条目，再全部 inline 写回本地 reply。
                        java.util.ArrayList list = readSliceElements(tmp);
                        if (handleListPkgs) {
                            patchPackageInfos(list, mFake, mPkg, mOriginalApp);
                        } else {
                            patchApplicationInfos(list, mPkg, mOriginalApp);
                        }
                        out.writeNoException();
                        out.writeInt(1);
                        writeSliceElements(out, list);
                    }
                    copyParcel(out, reply);
                    return true;
                } catch (Throwable t) {
                    Log.w(TAG, "BinderRelay transact 改写失败，回退原始 reply", t);
                    try {
                        copyParcel(tmp, reply);
                    } catch (Throwable ignored) {
                    }
                    return true;
                }
            } finally {
                tmp.recycle();
                out.recycle();
            }
        }

        private boolean matchesFakeCert(byte[] cert, int type) {
            if (cert == null || mFake == null || mFake.length == 0) return false;
            try {
                byte[] der = mFake[0].toByteArray();
                if (type == 0) { // PackageManager.CERT_INPUT_RAW_X509
                    return java.util.Arrays.equals(der, cert);
                }
                if (type == 1) { // PackageManager.CERT_INPUT_SHA256
                    byte[] digest = java.security.MessageDigest.getInstance("SHA-256")
                            .digest(der);
                    return java.util.Arrays.equals(digest, cert);
                }
            } catch (Throwable ignored) {
            }
            return false;
        }

        private static android.os.Parcelable readElement(
                android.os.Parcelable.Creator creator, Parcel p) {
            if (creator instanceof android.os.Parcelable.ClassLoaderCreator) {
                return (android.os.Parcelable)
                        ((android.os.Parcelable.ClassLoaderCreator) creator)
                                .createFromParcel(p, null);
            }
            return (android.os.Parcelable) creator.createFromParcel(p);
        }

        /**
         * 读 ParceledListSlice（BaseParceledListSlice wire format）：
         *   int N; [Parcelable creator 名; (int 1 + element)* ; 若没读完：
         *   int 0 + IBinder retriever，逐批 transact(FIRST_CALL_TRANSACTION) 取剩余]
         * 只用公开 Parcel API，不反射 @hide 类。
         */
        private static java.util.ArrayList readSliceElements(Parcel p) throws Throwable {
            int n = p.readInt();
            java.util.ArrayList out = new java.util.ArrayList();
            if (n <= 0) return out;
            android.os.Parcelable.Creator creator = p.readParcelableCreator(null);
            if (creator == null) throw new IllegalStateException("slice creator null");
            int i = 0;
            while (i < n) {
                if (p.readInt() == 0) break;
                android.os.Parcelable e = readElement(creator, p);
                if (e == null) throw new IllegalStateException("slice element null");
                out.add(e);
                i++;
            }
            if (i >= n) return out;
            android.os.IBinder retriever = p.readStrongBinder();
            if (retriever == null) throw new IllegalStateException("slice retriever null");
            while (i < n) {
                Parcel data = Parcel.obtain();
                Parcel reply = Parcel.obtain();
                try {
                    data.writeInt(i);
                    boolean ok = retriever.transact(
                            IBinder.FIRST_CALL_TRANSACTION, data, reply, 0);
                    if (!ok) throw new IllegalStateException("slice retriever transact false");
                    reply.setDataPosition(0);
                    reply.readException();
                    while (i < n && reply.readInt() != 0) {
                        android.os.Parcelable e = readElement(creator, reply);
                        if (e == null) throw new IllegalStateException("slice extra null");
                        out.add(e);
                        i++;
                    }
                } finally {
                    data.recycle();
                    reply.recycle();
                }
            }
            if (out.size() != n) {
                throw new IllegalStateException("slice incomplete: " + out.size() + "/" + n);
            }
            return out;
        }

        /** 全部 inline 写回：本地 reply 不经过 Binder 事务大小限制，无需 retriever。 */
        private static void writeSliceElements(Parcel out, java.util.ArrayList list) {
            out.writeInt(list.size());
            if (list.isEmpty()) return;
            android.os.Parcelable first = (android.os.Parcelable) list.get(0);
            out.writeParcelableCreator(first);
            for (int i = 0; i < list.size(); i++) {
                out.writeInt(1);
                ((android.os.Parcelable) list.get(i)).writeToParcel(out, 0);
            }
        }

        private static void copyParcel(Parcel src, Parcel dst) {
            if (src == null || dst == null) return;
            dst.setDataPosition(0);
            dst.appendFrom(src, 0, src.dataSize());
            dst.setDataPosition(0);
        }

        @Override public String getInterfaceDescriptor() throws RemoteException { return mReal.getInterfaceDescriptor(); }
        @Override public boolean pingBinder() { return mReal.pingBinder(); }
        @Override public boolean isBinderAlive() { return mReal.isBinderAlive(); }
        @Override public IInterface queryLocalInterface(String descriptor) { return mReal.queryLocalInterface(descriptor); }
        @Override public void dump(java.io.FileDescriptor fd, String[] args) throws RemoteException { mReal.dump(fd, args); }
        @Override public void dumpAsync(java.io.FileDescriptor fd, String[] args) throws RemoteException { mReal.dumpAsync(fd, args); }
        @Override public void linkToDeath(DeathRecipient recipient, int flags) throws RemoteException { mReal.linkToDeath(recipient, flags); }
        @Override public boolean unlinkToDeath(DeathRecipient recipient, int flags) { return mReal.unlinkToDeath(recipient, flags); }
    }

    // ───────────────────────── 返回值改写 ─────────────────────────

    /**
     * 入口：拿到一个 binder 返回值，若是 PackageInfo（或数组）就改。
     *
     * ⚠️ 所有数据经参数传入，**不读任何静态字段**。
     *   原因：IpmHandler 会被 handlerLoader 重新加载成另一个 Class 副本，
     *   静态字段在副本间不共享
     *   （实测日志：sFake=false sTargetPkg=null，导致改写全被 null 检查挡掉）。
     */
    /** 把 PMS 返回的 ApplicationInfo 名字改回声明值（空串 = android.app.Application）。 */
    private static void patchApplicationInfos(Object ret, String targetPkg, String originalApp) {
        if (ret == null || targetPkg == null) return;
        String want = (originalApp == null || originalApp.isEmpty())
                ? "android.app.Application" : originalApp;
        if (ret instanceof android.content.pm.ApplicationInfo) {
            patchAppInfo((android.content.pm.ApplicationInfo) ret, targetPkg, want);
            return;
        }
        if (ret instanceof android.content.pm.ApplicationInfo[]) {
            android.content.pm.ApplicationInfo[] arr = (android.content.pm.ApplicationInfo[]) ret;
            for (int i = 0; i < arr.length; i++) patchAppInfo(arr[i], targetPkg, want);
            return;
        }
        java.util.List list = asList(ret);
        if (list != null) {
            for (int i = 0; i < list.size(); i++) {
                Object o = list.get(i);
                if (o instanceof android.content.pm.ApplicationInfo) {
                    patchAppInfo((android.content.pm.ApplicationInfo) o, targetPkg, want);
                }
            }
        }
    }

    private static void patchAppInfo(android.content.pm.ApplicationInfo ai, String pkg, String want) {
        if (ai == null) return;
        try {
            if (ai.packageName != null && ai.packageName.equals(pkg)) {
                ai.className = want;
                ai.name = want;
            }
        } catch (Throwable ignored) {
        }
    }


    private static void patchPackageInfos(Object ret, Signature[] fake,
                                          String targetPkg, String originalApp) {
        if (ret == null || fake == null || targetPkg == null) {
            return;
        }
        if (ret instanceof PackageInfo) {
            patchOne((PackageInfo) ret, fake, targetPkg, originalApp);
            return;
        }
        if (ret instanceof PackageInfo[]) {
            PackageInfo[] arr = (PackageInfo[]) ret;
            for (int i = 0; i < arr.length; i++) {
                patchOne(arr[i], fake, targetPkg, originalApp);
            }
            return;
        }
        java.util.List list = asList(ret);
        if (list == null) return;
        for (int i = 0; i < list.size(); i++) {
            Object o = list.get(i);
            if (o instanceof PackageInfo) {
                patchOne((PackageInfo) o, fake, targetPkg, originalApp);
            }
        }
    }

    /**
     * 只对 List / ParceledListSlice 取列表；不再对任意返回值反射 getList()，
     * 避免热路径上每次 PMS 调用都抛 NoSuchMethodException 或误触同名方法。
     */
    private static java.util.List asList(Object ret) {
        if (ret == null) return null;
        if (ret instanceof java.util.List) {
            return (java.util.List) ret;
        }
        String cn = ret.getClass().getName();
        if ("android.content.pm.ParceledListSlice".equals(cn)
                || cn.endsWith("$ParceledListSlice")) {
            try {
                java.lang.reflect.Method gl = ret.getClass().getMethod("getList");
                gl.setAccessible(true);
                Object list = gl.invoke(ret);
                if (list instanceof java.util.List) {
                    return (java.util.List) list;
                }
            } catch (Throwable ignored) {
            }
        }
        return null;
    }

    /** 改一个 PackageInfo：signatures + signingInfo + applicationInfo.className 都改。 */
    private static void patchOne(PackageInfo pi, Signature[] fake,
                                 String targetPkg, String originalApp) {
        if (pi == null) {
            return;
        }
        String pn = pi.packageName;
        if (pn == null || !pn.equals(targetPkg)) {
            return;
        }
        try {
            pi.signatures = fake;
        } catch (Throwable ignored) {
        }
        try {
            patchSigningInfoOf(pi, fake);
        } catch (Throwable ignored) {
        }
        // BinderRelay 改的是 PackageInfo；其中 applicationInfo.className 仍是
        // Manifest 里被改成的 com.nc.uncheck.SigFixApp，需一并恢复为原类名，
        // 否则 App 读 pm.getPackageInfo(own).applicationInfo.className 会穿帮。
        try {
            String want = (originalApp == null || originalApp.isEmpty())
                    ? "android.app.Application" : originalApp;
            patchAppInfo(pi.applicationInfo, targetPkg, want);
        } catch (Throwable ignored) {
        }
    }

    /**
     * 让 pi.signingInfo 返回假签名。
     *
     * ==== 做法来源 ====
     * MT / ApkSignatureKiller 的实证实现：不构造对象、不碰 hidden 字段，而是
     *     Signature[] arr = signingInfo.getApkContentsSigners();
     *     arr[0] = 假签名;
     *
     * ==== 为什么必须这么写（另外两条路都试过、都失败）====
     *  ① 改 mSigningDetails 字段：hidden 字段，Android 17 上
     *     getDeclaredFields() 只返回 CREATOR 和几个 VERSION_* 常量，看不到它。
     *  ② 构造新 SigningInfo：SigningDetails(Signature[], int) 构造器虽然
     *     存在于 dexdump，但 getDeclaredConstructor 报 NoSuchMethodException。
     *
     * ==== 为什么改数组元素就够了 ====
     * AOSP 的 getApkContentsSigners() 直接 return mSigningDetails.signatures
     * —— 返回字段本身、不做拷贝。所以改元素等于改内部状态。
     *
     * history 那份也要改：hasMultipleSigners() 为 false 且存在历史证书时，
     * getSigningCertificateHistory() 返回另一个数组（pastSigningCertificates），
     * 只改 contents 会让走 history 分支的 App 读到旧值。
     */
    private static void patchSigningInfoOf(PackageInfo pi, Signature[] fake) {
        if (Build.VERSION.SDK_INT < 28) {
            return;
        }
        Object info;
        try {
            info = pi.signingInfo;
        } catch (Throwable t) {
            return;
        }
        if (info == null) {
            // GET_SIGNATURES 查询下本来就是 null，App 读的是 pi.signatures。
            return;
        }

        boolean any = false;

        try {
            Method m = info.getClass().getMethod("getApkContentsSigners");
            Signature[] arr = (Signature[]) m.invoke(info);
            if (arr != null && arr.length > 0) {
                // 多签名者时 arr[1..] 也必须换成原证书，不能只改 arr[0]。
                for (int i = 0; i < arr.length; i++) arr[i] = fake[0];
                any = true;
                if (!sLoggedOnce) {
                    sLoggedOnce = true;
                    Log.i(TAG, "签名伪造已生效，证书指纹="
                            + sha256Of(((Signature[]) m.invoke(info))[0]));
                }
            }
        } catch (Throwable t) {
            Log.e(TAG, "改 contents 失败", t);
        }

        try {
            Method m = info.getClass().getMethod("getSigningCertificateHistory");
            Signature[] arr = (Signature[]) m.invoke(info);
            if (arr != null && arr.length > 0) {
                for (int i = 0; i < arr.length; i++) arr[i] = fake[0];
                any = true;
            }
        } catch (Throwable t) {
            // 部分版本/查询方式下没有该方法或不可用，忽略
        }

        if (!any) {
            Log.w(TAG, "contents 与 history 都没改成，signingInfo 未被伪造");
        }
    }

    /** 算 Signature 的 SHA-256 前 8 字节 hex，用于和 App 的期望值对照。 */
    private static String sha256Of(Signature sig) {
        try {
            byte[] d = java.security.MessageDigest.getInstance("SHA-256")
                    .digest(sig.toByteArray());
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < Math.min(8, d.length); i++) {
                sb.append(String.format("%02x", d[i]));
            }
            return sb.toString();
        } catch (Throwable t) {
            return "err";
        }
    }

    /** 按字段**类型**查找，不按名字。见类注释第 2 条。 */
    private static Field findFieldByType(Class<?> owner, Class<?> type) {
        Class<?> c = owner;
        while (c != null && c != Object.class) {
            Field[] fields;
            try {
                fields = c.getDeclaredFields();
            } catch (Throwable t) {
                c = c.getSuperclass();
                continue;
            }
            for (int i = 0; i < fields.length; i++) {
                if (fields[i].getType() == type) {
                    return fields[i];
                }
            }
            c = c.getSuperclass();
        }
        return null;
    }
}
