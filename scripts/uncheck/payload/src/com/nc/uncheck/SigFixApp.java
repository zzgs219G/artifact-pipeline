package com.nc.uncheck;

import android.app.Application;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.util.Log;

import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.List;

/**
 * SigFixApp —— 通过 AndroidManifest 的 android:name 挂到 Application 位的引导器。
 *
 * ==== 为什么需要它 ====
 * 把 hook 装在 Activity.onCreate 里，时序太晚：目标 App 若在
 * Application.onCreate / attachBaseContext / ContentProvider.onCreate
 * 里就校验签名，就会漏掉。
 *
 * Application 是系统在进程启动后**最早**实例化的应用类，从这里挂载
 * 可以覆盖上述所有时机。这也是 MT / ApkSignatureKiller 选这条路的根本原因。
 *
 * ==== 与 MT 的关键区别：不改父类，做代理 ===
 *
 * MT 的做法是把目标 App 原有 Application 的**父类**改掉
 * （`xiApplication extends Application` → `extends KillerApplication`），
 * Manifest 不动。缺点是：如果原类继承的是 TinkerApplication /
 * MultiDexApplication 这类有特殊逻辑的父类，换掉父类等于把那些逻辑删了，
 * App 会起不来。
 *
 * 本类的做法：
 *   1. Manifest 的 android:name 指向本类（AXML 改写，一次性）
 *   2. 本类继承最普通的 Application，只做"拦截器"
 *   3. 反射创建**原来的** Application 实例（优先经原 AppComponentFactory，
 *      保留自定义工厂的构造/依赖注入），把 Context 交给它，
 *      并替换成系统眼中的 mInitialApplication/LoadedApk.mApplication
 *   4. 之后所有生命周期回调都转发给原实例
 *
 * ==== 2027-01-01 兼容性修复（F-P1-1 / F-P1-2）====
 * · Provider 窗口身份：ActivityThread.installProvider 在 Provider.onCreate
 *   时拿到的 Context 是局部变量 app（即本壳）。AOSP 的 installProvider
 *   有三个分支：若 context.getPackageName() 等于目标包名会直接 c=context；
 *   本类重写 getPackageName() 返回 "" 强制走第三分支
 *   context.createPackageContext(包名, ...)，并在 createPackageContext 里
 *   先 swapIdentity()（同时改 mInitialApplication / LoadedApk.mApplication /
 *   mBoundApplication.info.mApplication / mAllApplications /
 *   ContextImpl.mOuterContext），再返回原 Application。这样 Provider 在
 *   onCreate 里拿到的 getContext()/getApplicationContext()/
 *   currentApplication() 都是原 Application 实例，不会 CCE。
 * · 原 Application 用原 AppComponentFactory.instantiateApplication(cl, 原类名)
 *   创建（无参构造仅作兜底），保留自定义工厂的 DI/构造参数；不再绕过工厂。
 * · 不再吞异常：原 Application 创建/attach/attachBaseContext/onCreate 抛出的
 *   异常按系统原生行为向上抛（RuntimeException/Error），不留下半初始化实例。
 */
public class SigFixApp extends Application {

    private static final String TAG = "SigFixApp";

    /** 可变配置全部来自 assets/nc_sigfix/sigfix.json，**dex 里一个都不存**。 */
    private static final String CONFIG_ASSET = "nc_sigfix/sigfix.json";

    /** 从 sigfix.json 读到的原 Application 类名（可能为空）。 */
    private static String sOriginalApp = "";

    /** 从 sigfix.json 读到的原 AppComponentFactory 类名（可能为空）。 */
    private static String sOriginalAcf = "";

    /** 从 sigfix.json 读到的原证书 Base64。 */
    static String sCertB64 = "";

    /** 原 Application 实例。 */
    private Application mOriginal;

    /** 原 Application 自己的 base Context（用于之后转发）。 */
    private Context mBase;

    private boolean mSwapped;

    @Override
    protected void attachBaseContext(Context base) {
        // ⚠️ 必须先调 super：我们的基类是 Application，它的 attach 逻辑
        //    负责把 mBase 设好，否则后面 ActionBar/Resources 相关全部 null。
        super.attachBaseContext(base);
        mBase = base;

        // ① 装 hook —— 必须在原 Application 初始化**之前**。
        try {
            SigFix.install(base);
            Log.i(TAG, "hook 安装完成（早于原 Application 初始化）");
        } catch (Throwable t) {
            Log.e(TAG, "hook 安装失败（继续按原 Application 初始化）", t);
        }

        // ② 读配置（证书 + 原 Application 类名）
        loadConfig(base);

        // ③ 创建原 Application 并接管；失败按系统原生行为抛出，绝不留下半初始化壳
        try {
            createOriginalApplication(base);
        } catch (Throwable t) {
            Log.e(TAG, "创建原 Application 失败", t);
            throw rethrowAsRuntime(t);
        }
    }

    /**
     * 强制 ActivityThread.installProvider 走第三分支
     * context.createPackageContext(ai.packageName, ...)。
     *
     * installProvider 先判 context.getPackageName().equals(ai.packageName)，
     * 命中就直接把壳（this）交给 Provider；返回 "" 跳过前两分支后由我们的
     * createPackageContext 返回已替换好的原 Application。
     */
    @Override
    public String getPackageName() {
        return "";
    }

    /**
     * installProvider 的第三分支入口：先完成身份替换，再把原 Application
     * 作为本包 Context 返回，Provider 的 getContext()/getApplicationContext()
     * 与原包完全一致。
     */
    @Override
    public Context createPackageContext(String packageName, int flags)
            throws PackageManager.NameNotFoundException {
        String own = null;
        try {
            own = mBase != null ? mBase.getPackageName() : null;
        } catch (Throwable ignored) {
        }
        if (mOriginal != null && packageName != null && own != null
                && own.equals(packageName)) {
            swapIdentity();
            Log.i(TAG, "Provider 请求包上下文 → 返回原 Application: " + packageName);
            return mOriginal;
        }
        return super.createPackageContext(packageName, flags);
    }

    private static void loadConfig(Context ctx) {
        java.io.InputStream in = null;
        try {
            in = ctx.getAssets().open(CONFIG_ASSET);
            java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while ((n = in.read(buf)) > 0) {
                bos.write(buf, 0, n);
            }
            String json = new String(bos.toByteArray(), "UTF-8");
            org.json.JSONObject o = new org.json.JSONObject(json);
            sCertB64 = o.optString("cert", "");
            sOriginalApp = o.optString("originalApp", "");
            sOriginalAcf = o.optString("originalAcf", "");
            Log.i(TAG, "配置已读取：cert " + (sCertB64.isEmpty() ? "缺失" : sCertB64.length() + " 字符")
                    + "，originalApp=" + (sOriginalApp.isEmpty() ? "(无)" : sOriginalApp)
                    + "，originalAcf=" + (sOriginalAcf.isEmpty() ? "(无)" : sOriginalAcf));
        } catch (Throwable t) {
            Log.e(TAG, "读取 " + CONFIG_ASSET + " 失败", t);
        } finally {
            if (in != null) {
                try {
                    in.close();
                } catch (Throwable ignored) {
                }
            }
        }
    }

    @Override
    public void onCreate() {
        super.onCreate();
        if (mOriginal == null) {
            Log.w(TAG, "没有原 Application，只跑我们的初始化");
            return;
        }
        // 无 Provider 的应用只在 Application.onCreate 才有回调；这里再换一次，
        // 保证 mInitialApplication/LoadedApk/ActivityThread 全部指向原实例。
        swapIdentity();
        Log.i(TAG, "转发 onCreate 给 " + sOriginalApp);
        // 原 Application 抛出的异常原样抛给系统（系统按原生行为包装为
        // "Unable to create application ..."），不再吞掉。
        mOriginal.onCreate();
    }

    /**
     * 反射创建原 Application 并 attach。
     *
     * 关键点：
     *   ① 优先走原包的 AppComponentFactory.instantiateApplication(cl, 原类名)，
     *      保留自定义工厂的依赖注入/构造参数；无参构造只作兜底。
     *   ② 必须用 Application.attach(Context)，不能调 Instrumentation.newApplication
     *      （后者会提前 attach，导致原类 super.attachBaseContext 抛
     *      "Base context already set"）。
     */
    private void createOriginalApplication(Context base) throws Throwable {
        boolean hasDeclared = sOriginalApp != null && !sOriginalApp.isEmpty();
        String targetName = hasDeclared ? sOriginalApp : "android.app.Application";
        if (targetName.equals(SigFixApp.class.getName())) {
            return;
        }
        ClassLoader cl = base.getClassLoader();
        if (cl == null) cl = Thread.currentThread().getContextClassLoader();
        Class<?> cls = Class.forName(targetName, false, cl);
        if (!Application.class.isAssignableFrom(cls)) {
            throw new IllegalStateException(targetName + " 不是 Application 子类");
        }
        Application app = instantiateOriginalApplication(base, cl, targetName, cls);
        mOriginal = app;

        // Manifest 被改成 SigFixApp；把内存里的 ApplicationInfo 类名改回原类名，
        // 与 BinderRelay 对 PM 查询结果的处理保持一致（#10 Application 类名校验）。
        try {
            ApplicationInfo ai = base.getApplicationInfo();
            if (ai != null) {
                ai.className = targetName;
                ai.name = targetName;
            }
        } catch (Throwable t) {
            Log.w(TAG, "回写 ApplicationInfo.className 失败", t);
        }

        attachOriginalApplication(app, base);
        Log.i(TAG, "已创建并 attach 原 Application: " + targetName
                + (hasDeclared ? "" : "（原包无自定义 Application）"));
    }

    /**
     * 优先使用 LoadedApk.getAppFactory().instantiateApplication(cl, targetName)，
     * 让自定义 AppComponentFactory 的构造/DI 逻辑生效；不可用时（API<28 / 反射失败）
     * 退回无参构造。
     */
    private Application instantiateOriginalApplication(Context base, ClassLoader cl,
                                                      String targetName, Class<?> cls)
            throws Throwable {
        Throwable factoryErr = null;

        // ① 平台域（BootClassLoader 载荷）经 LoadedApk.getAppFactory() 调用原工厂。
        //    App 域直接反射 LoadedApk.getAppFactory() 在 Android 17 会被
        //    hidden API 拒绝（max-target-o），所以必须由 SigFixImpl 代劳。
        try {
            Application app = SigFix.instantiateOriginalApplication(base, cl, targetName);
            if (app != null) {
                Log.i(TAG, "原 Application 经平台域 AppComponentFactory 创建: " + targetName);
                return app;
            }
        } catch (Throwable t) {
            factoryErr = unwrap(t);
            Log.w(TAG, "平台域 AppComponentFactory 创建原 Application 失败", factoryErr);
        }

        // ② 直接实例化 manifest 声明的原 AppComponentFactory 类（需配置了 originalAcf）。
        if (sOriginalAcf != null && !sOriginalAcf.isEmpty()) {
            try {
                Class<?> acfCls = Class.forName(sOriginalAcf, false, cl);
                Constructor<?> ctor = acfCls.getDeclaredConstructor();
                ctor.setAccessible(true);
                Object factory = ctor.newInstance();
                Method im = findMethod(factory.getClass(), "instantiateApplication",
                        ClassLoader.class, String.class);
                if (im != null) {
                    im.setAccessible(true);
                    Object obj = im.invoke(factory, cl, targetName);
                    if (obj instanceof Application) {
                        Log.i(TAG, "原 Application 经原 ACF 直接创建: " + targetName
                                + "（factory=" + sOriginalAcf + "）");
                        return (Application) obj;
                    }
                }
            } catch (Throwable t) {
                Log.w(TAG, "原 ACF 直接创建原 Application 失败: " + sOriginalAcf, unwrap(t));
            }
        }

        // ③ 兜底：无参构造（默认工厂行为）
        try {
            Constructor<?> ctor = cls.getDeclaredConstructor();
            ctor.setAccessible(true);
            return (Application) ctor.newInstance();
        } catch (Throwable t) {
            Throwable c = unwrap(t);
            if (factoryErr != null) {
                Log.e(TAG, "无参构造原 Application 也失败", c);
                throw factoryErr;
            }
            throw c;
        }
    }

    /** 兜底路径：把原实例的 mBase 清零，避免 super.attachBaseContext 重复设置抛错。 */
    private void clearBaseContext(Application app) {
        try {
            Field f = findFieldByName(app.getClass(), "mBase");
            if (f == null) {
                Log.w(TAG, "找不到 mBase 字段，跳过清零");
                return;
            }
            f.setAccessible(true);
            f.set(app, null);
        } catch (Throwable t) {
            Log.w(TAG, "清零 mBase 失败", t);
        }
    }

    /** 给原 Application 装 Context，attachBaseContext 只执行一次；异常原样上抛。 */
    private void attachOriginalApplication(Application app, Context base) throws Throwable {
        Method m = findMethod(Application.class, "attach", Context.class);
        if (m != null) {
            m.setAccessible(true);
            try {
                m.invoke(app, base);
                return;
            } catch (InvocationTargetException ite) {
                // Application.attach 可能已调用 attachBaseContext 后抛错；绝不重试，
                // 把原因原样上抛，避免半初始化实例继续跑。
                throw unwrap(ite);
            } catch (Throwable t) {
                Log.w(TAG, "Application.attach 调用失败，退回手动 attach", t);
            }
        }

        // 兜底路径（旧 ROM 无 Application.attach 或反射被拒）：手工完成 attach 语义
        clearBaseContext(app);
        Method ab = findMethod(app.getClass(), "attachBaseContext", Context.class);
        if (ab != null) {
            ab.setAccessible(true);
            try {
                ab.invoke(app, base);
            } catch (InvocationTargetException ite) {
                throw unwrap(ite);
            }
        }
        try {
            Field mBaseF = findFieldByName(app.getClass(), "mBase");
            if (mBaseF != null) {
                mBaseF.setAccessible(true);
                if (mBaseF.get(app) == null) mBaseF.set(app, base);
            }
            Object loadedApk = getLoadedApk(base);
            Field mLoadedApk = findFieldByTypeName(app.getClass(), "android.app.LoadedApk");
            if (mLoadedApk != null && loadedApk != null) {
                mLoadedApk.setAccessible(true);
                mLoadedApk.set(app, loadedApk);
            } else {
                Log.w(TAG, "兜底 attach 未能设置 mLoadedApk");
            }
        } catch (Throwable t) {
            Log.w(TAG, "兜底 attach 设置 mBase/mLoadedApk 失败", t);
            throw t;
        }
    }

    /**
     * 把系统眼里的 Application 身份从本壳换回原实例（幂等）。
     * 替换字段：
     *   ① ActivityThread.mInitialApplication（currentApplication()）
     *   ② LoadedApk.mApplication（mBoundApplication.info.mApplication / LoadedApk）
     *   ③ ActivityThread.mAllApplications（用原实例替换壳）
     *   ④ ContextImpl.mOuterContext（原 Application 的 base Context）
     */
    private void swapIdentity() {
        if (mOriginal == null) return;
        // 优先走 BootClassLoader 平台域（hidden API 不被拦截）；失败再走本地兜底。
        boolean ok = false;
        try {
            ok = SigFix.swapApplicationIdentity(mBase, mOriginal, this);
        } catch (Throwable t) {
            Log.w(TAG, "平台域 swapApplicationIdentity 异常，走本地兜底", t);
        }
        if (ok) {
            mSwapped = true;
            return;
        }
        Log.w(TAG, "平台域 swapApplicationIdentity 未完全成功，执行本地兜底替换");
        localSwapIdentity();
        mSwapped = true;
    }

    private void localSwapIdentity() {
        try {
            Object at = currentActivityThread();
            if (at != null) {
                setFieldLogged(at, "mInitialApplication", mOriginal, "mInitialApplication");
                Object bound = getField(at, "mBoundApplication");
                if (bound != null) {
                    Object info = getField(bound, "info");
                    if (info != null) {
                        setFieldLogged(info, "mApplication", mOriginal, "LoadedApk.mApplication");
                    }
                }
                Object listObj = getField(at, "mAllApplications");
                if (listObj instanceof List) {
                    @SuppressWarnings("unchecked")
                    List<Object> list = (List<Object>) listObj;
                    boolean replaced = false;
                    boolean hasOrig = false;
                    for (int i = 0; i < list.size(); i++) {
                        Object v = list.get(i);
                        if (v == this) {
                            list.set(i, mOriginal);
                            replaced = true;
                        }
                        if (list.get(i) == mOriginal) hasOrig = true;
                    }
                    if (!hasOrig) list.add(mOriginal);
                    Log.i(TAG, "mAllApplications 替换完成（含原实例="
                            + list.contains(mOriginal) + "，仍含壳=" + list.contains(this)
                            + "，替换=" + replaced + "）");
                } else {
                    Log.w(TAG, "localSwap: 找不到 mAllApplications 列表");
                }
            } else {
                Log.w(TAG, "localSwap: ActivityThread.currentActivityThread() 为空");
            }
        } catch (Throwable t) {
            Log.e(TAG, "localSwap 替换 ActivityThread 字段失败", t);
        }
        try {
            Context base = mBase != null ? mBase : mOriginal.getBaseContext();
            if (base != null) {
                setFieldLogged(base, "mOuterContext", mOriginal, "ContextImpl.mOuterContext");
            }
        } catch (Throwable t) {
            Log.w(TAG, "localSwap 替换 ContextImpl.mOuterContext 失败", t);
        }
    }

    private boolean setFieldLogged(Object obj, String name, Object value, String label) {
        try {
            Field f = findFieldByName(obj.getClass(), name);
            if (f == null) {
                Log.w(TAG, "swapIdentity: 找不到字段 " + label);
                return false;
            }
            f.setAccessible(true);
            f.set(obj, value);
            Object after = f.get(obj);
            boolean ok = (after == value);
            if (ok) {
                Log.i(TAG, "swapIdentity: " + label + " 替换成功（回读一致）");
            } else {
                Log.w(TAG, "swapIdentity: " + label + " 替换后回读不一致");
            }
            return ok;
        } catch (Throwable t) {
            Log.w(TAG, "swapIdentity: " + label + " 替换失败", t);
            return false;
        }
    }

    private static Object currentActivityThread() {
        try {
            Class<?> at = Class.forName("android.app.ActivityThread");
            Method m = findMethod(at, "currentActivityThread");
            if (m == null) return null;
            m.setAccessible(true);
            return m.invoke(null);
        } catch (Throwable t) {
            return null;
        }
    }

    private static Object getLoadedApk(Context base) {
        try {
            Object at = currentActivityThread();
            if (at != null) {
                Object bound = getField(at, "mBoundApplication");
                if (bound != null) {
                    Object info = getField(bound, "info");
                    if (info != null) return info;
                }
            }
        } catch (Throwable ignored) {
        }
        try {
            Object info = getFieldByTypeName(base, "android.app.LoadedApk");
            if (info != null) return info;
        } catch (Throwable ignored) {
        }
        return null;
    }

    private static Object getField(Object obj, String name) {
        try {
            Field f = findFieldByName(obj.getClass(), name);
            if (f == null) return null;
            f.setAccessible(true);
            return f.get(obj);
        } catch (Throwable t) {
            return null;
        }
    }

    private static Object getFieldByTypeName(Object obj, String typeName) {
        try {
            for (Class<?> c = obj.getClass(); c != null && c != Object.class; c = c.getSuperclass()) {
                for (Field f : c.getDeclaredFields()) {
                    if (f.getType().getName().equals(typeName)) {
                        f.setAccessible(true);
                        return f.get(obj);
                    }
                }
            }
        } catch (Throwable ignored) {
        }
        return null;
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

    private static Field findFieldByTypeName(Class<?> cls, String typeName) {
        for (Class<?> c = cls; c != null && c != Object.class; c = c.getSuperclass()) {
            try {
                for (Field f : c.getDeclaredFields()) {
                    if (f.getType().getName().equals(typeName)) return f;
                }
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

    private static Throwable unwrap(Throwable t) {
        if (t instanceof InvocationTargetException && t.getCause() != null) {
            return t.getCause();
        }
        return t;
    }

    private static RuntimeException rethrowAsRuntime(Throwable t) {
        Throwable c = unwrap(t);
        if (c instanceof Error) throw (Error) c;
        if (c instanceof RuntimeException) return (RuntimeException) c;
        return new RuntimeException(c);
    }
}
