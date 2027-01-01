#!/usr/bin/env python3
"""test-sigfixapp-compat.py — SigFixApp 代理兼容性回归（F-P1-1 / F-P1-2）

用最小 Android 运行时夹具模拟 AOSP 启动顺序：
  LoadedApk.makeApplicationInner → ACF.instantiateApplication(SigFixApp) → attach
  → mAllApplications.add / LoadedApk.mApplication=壳 → mInitialApplication=壳
  → ActivityThread.installProvider 三分支 → Provider 拿 Context
  → callApplicationOnCreate(壳) → SigFixApp.onCreate → 原 Application.onCreate

断言：
  ① Provider 得到的 getContext()/getApplicationContext()/currentApplication()
     /LoadedApk.mApplication 全部是原 Application 实例（不是壳），且强转原类成功；
  ② 自定义 AppComponentFactory 的带参构造被保留（不会退回无参构造）；
  ③ mAllApplications 中壳被原实例替换；ContextImpl.mOuterContext 已切回原实例；
  ④ 原 Application.onCreate / attachBaseContext 抛异常必须向上抛（不吞、不留半初始化）；
  ⑤ 无自定义 Application 时仍创建标准 android.app.Application 并正确替换。
源码实时复制真实 SigFixApp.java 编译，另测 SigFixImpl 平台域工具接线；
--self-mutation 删除关键修复点必须变红。

用法: python3 scripts/uncheck/tests/test-sigfixapp-compat.py [--self-mutation]
"""
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
PAYLOAD_SRC = os.path.join(ROOT, "scripts", "uncheck", "payload", "src", "com", "nc", "uncheck")
SIGFIXAPP_JAVA = os.path.join(PAYLOAD_SRC, "SigFixApp.java")
SIGFIX_JAVA = os.path.join(PAYLOAD_SRC, "SigFix.java")
SIGFIXIMPL_JAVA = os.path.join(PAYLOAD_SRC, "SigFixImpl.java")

FAKE_FILES = {
"android/content/Context.java": r'''package android.content;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.content.res.AssetManager;
public abstract class Context {
    public abstract AssetManager getAssets();
    public abstract ApplicationInfo getApplicationInfo();
    public abstract String getPackageName();
    public abstract ClassLoader getClassLoader();
    public abstract Context getApplicationContext();
    public abstract Context getBaseContext();
    public abstract Context createPackageContext(String packageName, int flags)
            throws PackageManager.NameNotFoundException;
}
''',
"android/content/ContextWrapper.java": r'''package android.content;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.content.res.AssetManager;
public class ContextWrapper extends Context {
    protected Context mBase;
    protected void attachBaseContext(Context base) {
        if (mBase != null) throw new IllegalStateException("Base context already set");
        mBase = base;
    }
    public AssetManager getAssets() { return mBase.getAssets(); }
    public ApplicationInfo getApplicationInfo() { return mBase.getApplicationInfo(); }
    public String getPackageName() { return mBase.getPackageName(); }
    public ClassLoader getClassLoader() { return mBase.getClassLoader(); }
    public Context getApplicationContext() { return mBase.getApplicationContext(); }
    public Context getBaseContext() { return mBase; }
    public Context createPackageContext(String packageName, int flags)
            throws PackageManager.NameNotFoundException {
        return mBase.createPackageContext(packageName, flags);
    }
}
''',
"android/content/pm/ApplicationInfo.java": r'''package android.content.pm;
public class ApplicationInfo {
    public String className;
    public String name;
    public String packageName;
}
''',
"android/content/pm/PackageManager.java": r'''package android.content.pm;
public class PackageManager {
    public static class NameNotFoundException extends Exception {
        public NameNotFoundException(String m) { super(m); }
    }
}
''',
"android/content/res/AssetManager.java": r'''package android.content.res;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
public class AssetManager {
    private final String config;
    public AssetManager(String config) { this.config = config; }
    public InputStream open(String name) throws IOException {
        if (!name.endsWith("sigfix.json")) throw new IOException("no asset " + name);
        return new ByteArrayInputStream(config.getBytes("UTF-8"));
    }
}
''',
"android/util/Log.java": r'''package android.util;
public class Log {
    public static int i(String tag, String msg) { return 0; }
    public static int w(String tag, String msg) { return 0; }
    public static int w(String tag, String msg, Throwable t) { return 0; }
    public static int e(String tag, String msg) { System.out.println("E/" + tag + ": " + msg); return 0; }
    public static int e(String tag, String msg, Throwable t) {
        System.out.println("E/" + tag + ": " + msg + " (" + t + ")");
        return 0;
    }
}
''',
"android/app/Application.java": r'''package android.app;
import android.content.Context;
import android.content.ContextWrapper;
public class Application extends ContextWrapper {
    public LoadedApk mLoadedApk;
    protected void attachBaseContext(Context base) { super.attachBaseContext(base); }
    public void attach(Context context) {
        attachBaseContext(context);
        if (context instanceof ContextImpl) mLoadedApk = ((ContextImpl) context).mPackageInfo;
    }
    public void onCreate() { }
}
''',
"android/app/ContextImpl.java": r'''package android.app;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.content.res.AssetManager;
public class ContextImpl extends Context {
    public LoadedApk mPackageInfo;
    public Context mOuterContext;
    public String packageName;
    public ClassLoader cl;
    public AssetManager assets;
    public ApplicationInfo ai;
    public ContextImpl(String pkg, LoadedApk lap, ClassLoader cl,
                       String configJson, ApplicationInfo ai) {
        this.packageName = pkg;
        this.mPackageInfo = lap;
        this.cl = cl;
        this.assets = new AssetManager(configJson);
        this.ai = ai;
    }
    public AssetManager getAssets() { return assets; }
    public ApplicationInfo getApplicationInfo() { return ai; }
    public String getPackageName() { return packageName; }
    public ClassLoader getClassLoader() { return cl; }
    public Context getApplicationContext() {
        return mPackageInfo != null ? mPackageInfo.mApplication : null;
    }
    public Context getBaseContext() { return this; }
    public void setOuterContext(Context c) { mOuterContext = c; }
    public Context createPackageContext(String pkg, int flags)
            throws PackageManager.NameNotFoundException {
        if (!packageName.equals(pkg)) throw new PackageManager.NameNotFoundException(pkg);
        ContextImpl c = new ContextImpl(pkg, mPackageInfo, cl, "", ai);
        c.mOuterContext = this;
        return c;
    }
}
''',
"android/app/ActivityThread.java": r'''package android.app;
import java.util.ArrayList;
public class ActivityThread {
    public static ActivityThread sCurrent;
    public Application mInitialApplication;
    public AppBindData mBoundApplication;
    public ArrayList<Application> mAllApplications = new ArrayList<Application>();
    public static ActivityThread currentActivityThread() { return sCurrent; }
    public static Application currentApplication() {
        return sCurrent == null ? null : sCurrent.mInitialApplication;
    }
    public static class AppBindData {
        public LoadedApk info;
    }
}
''',
"android/app/LoadedApk.java": r'''package android.app;
import android.content.pm.ApplicationInfo;
public class LoadedApk {
    public Application mApplication;
    public ApplicationInfo mApplicationInfo;
    public AppComponentFactory mAppComponentFactory;
    public Application getApplication() { return mApplication; }
    public AppComponentFactory getAppFactory() { return mAppComponentFactory; }
    public String getPackageName() { return mApplicationInfo.packageName; }
}
''',
"android/app/AppComponentFactory.java": r'''package android.app;
public class AppComponentFactory {
    public Application instantiateApplication(ClassLoader cl, String className)
            throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        return (Application) cl.loadClass(className).newInstance();
    }
}
''',
"org/json/JSONObject.java": r'''package org.json;
public class JSONObject {
    private final String raw;
    public JSONObject(String s) { this.raw = s; }
    public String optString(String key, String def) {
        String needle = "\"" + key + "\"";
        int k = raw.indexOf(needle);
        if (k < 0) return def;
        int c = raw.indexOf(':', k + needle.length());
        if (c < 0) return def;
        int q1 = raw.indexOf('"', c + 1);
        if (q1 < 0) return def;
        int q2 = q1 + 1;
        StringBuilder sb = new StringBuilder();
        while (q2 < raw.length()) {
            char ch = raw.charAt(q2);
            if (ch == '\\' && q2 + 1 < raw.length()) {
                char n = raw.charAt(q2 + 1);
                if (n == 'n') sb.append('\n');
                else if (n == '"' || n == '\\' || n == '/') sb.append(n);
                else sb.append(n);
                q2 += 2;
                continue;
            }
            if (ch == '"') break;
            sb.append(ch);
            q2++;
        }
        return sb.toString();
    }
}
''',
"com/nc/uncheck/SigFix.java": r'''package com.nc.uncheck;
import android.app.ActivityThread;
import android.app.AppComponentFactory;
import android.app.Application;
import android.app.ContextImpl;
import android.app.LoadedApk;
import android.content.Context;
public final class SigFix {
    public static int installCalls;
    public static void install(Context base) { installCalls++; }
    public static Application instantiateOriginalApplication(Context base, ClassLoader cl,
                                                             String className) throws Throwable {
        ActivityThread at = ActivityThread.currentActivityThread();
        if (at == null || at.mBoundApplication == null) return null;
        LoadedApk lap = at.mBoundApplication.info;
        if (lap == null || lap.mAppComponentFactory == null) return null;
        return lap.mAppComponentFactory.instantiateApplication(cl, className);
    }
    public static boolean swapApplicationIdentity(Context base, Application original,
                                                    Application shell) {
        ActivityThread at = ActivityThread.currentActivityThread();
        if (at == null || original == null) return false;
        at.mInitialApplication = original;
        if (at.mBoundApplication != null && at.mBoundApplication.info != null) {
            at.mBoundApplication.info.mApplication = original;
        }
        boolean hasOrig = false;
        for (int i = 0; i < at.mAllApplications.size(); i++) {
            if (at.mAllApplications.get(i) == shell) at.mAllApplications.set(i, original);
            if (at.mAllApplications.get(i) == original) hasOrig = true;
        }
        if (!hasOrig) at.mAllApplications.add(original);
        if (base instanceof ContextImpl) ((ContextImpl) base).mOuterContext = original;
        return true;
    }
}
''',
"com/nc/comptest/TestApp.java": r'''package com.nc.comptest;
import android.app.Application;
import android.content.Context;
public class TestApp extends Application {
    public static TestApp sApp;
    public static boolean throwOnCreate;
    public static boolean throwOnAttach;
    public static int onCreateCalls;
    public final String tag;
    public TestApp(String tag) {
        if (tag == null) throw new IllegalArgumentException("tag null");
        this.tag = tag;
        sApp = this;
    }
    protected void attachBaseContext(Context base) {
        super.attachBaseContext(base);
        if (throwOnAttach) throw new IllegalStateException("boom-attach");
    }
    public void onCreate() {
        super.onCreate();
        onCreateCalls++;
        if (throwOnCreate) throw new IllegalStateException("boom-create");
    }
}
''',
"com/nc/comptest/TestACF.java": r'''package com.nc.comptest;
import android.app.AppComponentFactory;
import android.app.Application;
public class TestACF extends AppComponentFactory {
    public Application instantiateApplication(ClassLoader cl, String className)
            throws InstantiationException, IllegalAccessException, ClassNotFoundException {
        if ("com.nc.comptest.TestApp".equals(className)) return new TestApp("acf");
        return super.instantiateApplication(cl, className);
    }
}
''',
"com/nc/uncheck/SigFixAppHarness.java": r'''package com.nc.uncheck;
import android.app.ActivityThread;
import android.app.AppComponentFactory;
import android.app.Application;
import android.app.ContextImpl;
import android.app.LoadedApk;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import com.nc.comptest.TestACF;
import com.nc.comptest.TestApp;
public class SigFixAppHarness {
    static int fail = 0;
    static void ck(boolean cond, String msg) {
        if (!cond) { System.out.println("FAIL " + msg); fail++; }
        else System.out.println("OK " + msg);
    }
    static class Sim {
        ActivityThread at; LoadedApk lap; ContextImpl appCtx;
        Application shell; Context providerCtx;
        Application providerCurrentApp; Application providerLoadedApp;
        boolean providerAllHasOrig; boolean providerAllHasShell;
        Context providerOuter;
    }
    static Sim boot(String pkg, String cfg, AppComponentFactory acf) throws Throwable {
        ActivityThread at = new ActivityThread();
        ActivityThread.sCurrent = at;
        LoadedApk lap = new LoadedApk();
        ApplicationInfo ai = new ApplicationInfo();
        ai.packageName = pkg; ai.className = "com.nc.uncheck.SigFixApp"; ai.name = "com.nc.uncheck.SigFixApp";
        lap.mApplicationInfo = ai;
        lap.mAppComponentFactory = acf != null ? acf : new AppComponentFactory();
        at.mBoundApplication = new ActivityThread.AppBindData();
        at.mBoundApplication.info = lap;
        ContextImpl appCtx = new ContextImpl(pkg, lap, SigFixApp.class.getClassLoader(), cfg, ai);
        Application app = lap.mAppComponentFactory.instantiateApplication(
                SigFixApp.class.getClassLoader(), "com.nc.uncheck.SigFixApp");
        app.attach(appCtx);
        appCtx.setOuterContext(app);
        at.mAllApplications.add(app);
        lap.mApplication = app;
        at.mInitialApplication = app;
        // 模拟 ActivityThread.installProvider 三分支（AOSP Android 14）
        Context c;
        if (app.getPackageName() != null && app.getPackageName().equals(pkg)) {
            c = app;
        } else if (at.mInitialApplication != null
                && at.mInitialApplication.getPackageName() != null
                && at.mInitialApplication.getPackageName().equals(pkg)) {
            c = at.mInitialApplication;
        } else {
            c = app.createPackageContext(pkg, 0);
        }
        // Provider 窗口时刻（System 尚未调用 Application.onCreate）的身份快照
        Application pCur = ActivityThread.currentApplication();
        Application pLoaded = lap.mApplication;
        boolean pOrig = false, pShell = false;
        for (Application a : at.mAllApplications) {
            if (a == pCur && pCur != null) pOrig = true;
            if (a instanceof SigFixApp) pShell = true;
        }
        Context pOuter = appCtx.mOuterContext;
        // 模拟 Instrumentation.callApplicationOnCreate(app)
        app.onCreate();
        Sim s = new Sim();
        s.at = at; s.lap = lap; s.appCtx = appCtx; s.shell = app; s.providerCtx = c;
        s.providerCurrentApp = pCur; s.providerLoadedApp = pLoaded;
        s.providerAllHasOrig = pOrig; s.providerAllHasShell = pShell;
        s.providerOuter = pOuter;
        return s;
    }
    static void reset() {
        TestApp.sApp = null; TestApp.onCreateCalls = 0;
        TestApp.throwOnCreate = false; TestApp.throwOnAttach = false;
        ActivityThread.sCurrent = null;
    }
    public static void main(String[] args) throws Throwable {
        String pkg = "com.nc.comptest";
        String cfg = "{\"cert\":\"\",\"originalApp\":\"com.nc.comptest.TestApp\",\"originalAcf\":\"\"}";
        // 1) 自定义 ACF + 仅带参构造的 Application + Provider 强转
        reset();
        Sim s = boot(pkg, cfg, new TestACF());
        ck(TestApp.sApp != null, "TestApp constructed via ACF");
        ck(TestApp.sApp != null && "acf".equals(TestApp.sApp.tag), "ACF String ctor preserved");
        ck(s.providerCtx == TestApp.sApp, "provider context is original TestApp");
        ck(s.providerCtx.getApplicationContext() == TestApp.sApp, "provider getApplicationContext is TestApp");
        ck(s.providerCurrentApp == TestApp.sApp, "provider window currentApplication is TestApp");
        ck(s.providerLoadedApp == TestApp.sApp, "provider window LoadedApk.mApplication is TestApp");
        ck(s.providerOuter == TestApp.sApp, "provider window ContextImpl.mOuterContext is TestApp");
        ck(s.providerAllHasOrig && !s.providerAllHasShell,
                "provider window mAllApplications already replaced");
        ck(ActivityThread.currentApplication() == TestApp.sApp, "onCreate后 currentApplication is TestApp");
        ck(s.lap.mApplication == TestApp.sApp, "onCreate后 LoadedApk.mApplication is TestApp");
        ck(s.appCtx.mOuterContext == TestApp.sApp, "onCreate后 ContextImpl.mOuterContext is TestApp");
        boolean hasOrig = false, hasShell = false;
        for (Application a : s.at.mAllApplications) {
            if (a == TestApp.sApp) hasOrig = true;
            if (a instanceof SigFixApp) hasShell = true;
        }
        ck(hasOrig && !hasShell, "mAllApplications replaced shell with original");
        ck(TestApp.onCreateCalls == 1, "original onCreate called exactly once");
        ck(s.shell.getPackageName().isEmpty(), "shell getPackageName forced empty for installProvider");
        try { TestApp t = (TestApp) s.providerCtx; ck(t == TestApp.sApp, "provider cast to TestApp works"); }
        catch (Throwable t) { ck(false, "provider cast threw " + t); }

        // 2) 无自定义 Application（默认 android.app.Application）
        reset();
        Sim s2 = boot(pkg, "{\"cert\":\"\",\"originalApp\":\"\"}", null);
        ck(s2.providerCtx != null && s2.providerCtx.getClass().getName().equals("android.app.Application"),
                "default app provider ctx is android.app.Application");
        ck(s2.providerCtx != s2.shell, "default app provider ctx not shell");
        ck(s2.lap.mApplication == s2.providerCtx, "default app LoadedApk.mApplication replaced");
        ck(s2.appCtx.mOuterContext == s2.providerCtx, "default app outerContext replaced");

        // 3) onCreate 异常必须上抛（不吞）
        reset();
        TestApp.throwOnCreate = true;
        boolean threw = false;
        try { boot(pkg, cfg, new TestACF()); }
        catch (Throwable t) {
            threw = true;
            ck(String.valueOf(t).contains("boom-create") || (t.getCause() != null
                    && String.valueOf(t.getCause()).contains("boom-create")),
                    "onCreate exception propagated with cause (" + t + ")");
        }
        ck(threw, "onCreate exception not swallowed");

        // 4) attachBaseContext 异常必须上抛
        reset();
        TestApp.throwOnAttach = true;
        boolean threw2 = false;
        try { boot(pkg, cfg, new TestACF()); }
        catch (Throwable t) {
            threw2 = true;
            Throwable c = t; if (c instanceof RuntimeException && c.getCause() != null) c = c.getCause();
            ck(String.valueOf(c).contains("boom-attach"), "attach exception propagated (" + t + ")");
        }
        ck(threw2, "attachBaseContext exception not swallowed");

        if (fail > 0) { System.out.println("FAILED " + fail); System.exit(1); }
        System.out.println("ALL OK");
    }
}
''',
}


def run_harness(sigfixapp_override=None):
    with tempfile.TemporaryDirectory(prefix="sigfixapp-host-") as w:
        srcroot = os.path.join(w, "src")
        clsdir = os.path.join(w, "classes")
        os.makedirs(clsdir)
        for rel, content in FAKE_FILES.items():
            p = os.path.join(srcroot, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            open(p, "w", encoding="utf-8").write(content)
        real = sigfixapp_override or SIGFIXAPP_JAVA
        shutil.copyfile(real, os.path.join(srcroot, "com/nc/uncheck/SigFixApp.java"))
        javas = []
        for root, _d, files in os.walk(srcroot):
            for fn in files:
                if fn.endswith(".java"):
                    javas.append(os.path.join(root, fn))
        r = subprocess.run(["javac", "-encoding", "UTF-8", "-d", clsdir] + sorted(javas),
                           capture_output=True, text=True)
        if r.returncode != 0:
            return False, "javac failed:\n" + r.stderr
        p = subprocess.run(["java", "-cp", clsdir, "com.nc.uncheck.SigFixAppHarness"],
                           capture_output=True, text=True, timeout=60)
        return p.returncode == 0, p.stdout + p.stderr


def source_checks():
    app = open(SIGFIXAPP_JAVA, encoding="utf-8").read()
    impl = open(SIGFIXIMPL_JAVA, encoding="utf-8").read()
    fix = open(SIGFIX_JAVA, encoding="utf-8").read()
    checks = [
        ("SigFixApp 重写 getPackageName 返回空串", 'public String getPackageName()' in app and 'return "";' in app),
        ("SigFixApp 重写 createPackageContext 并 swapIdentity", "public Context createPackageContext(" in app and "swapIdentity();" in app),
        ("SigFixApp 优先经 SigFix 平台域创建原 Application", "SigFix.instantiateOriginalApplication(base, cl, targetName)" in app),
        ("SigFixApp 优先经 SigFix 平台域替换身份", "SigFix.swapApplicationIdentity(mBase, mOriginal, this)" in app),
        ("SigFixApp 不再吞原 Application 异常（直接调用 mOriginal.onCreate）", "mOriginal.onCreate();" in app and "转发 onCreate 失败" not in app),
        ("SigFixImpl 平台域 instantiateOriginalApplication 使用 getAppFactory", "instantiateOriginalApplication" in impl and "getAppFactory" in impl),
        ("SigFixImpl 平台域 swapIdentity 覆盖四个字段", all(k in impl for k in ("mInitialApplication", "mApplication", "mAllApplications", "mOuterContext"))),
        ("SigFix 暴露平台域 helper", "instantiateOriginalApplication" in fix and "swapApplicationIdentity" in fix),
    ]
    bad = 0
    for name, cond in checks:
        print(("  ✅ " if cond else "  ❌ ") + name)
        if not cond:
            bad += 1
    return bad


def main():
    if "--self-mutation" in sys.argv:
        print("=== 反向验证：删掉关键修复点必须变红 ===")
        src = open(SIGFIXAPP_JAVA, encoding="utf-8").read()
        muts = [
            ("getPackageName 不再返回空串",
             '    public String getPackageName() {\n        return "";\n    }',
             '    public String getPackageName() {\n        return super.getPackageName();\n    }'),
            ("createPackageContext 不 swap 身份",
             '            swapIdentity();\n            Log.i(TAG, "Provider 请求包上下文',
             '            Log.i(TAG, "Provider 请求包上下文'),
            ("不再经平台域工厂创建原 Application",
             'Application app = SigFix.instantiateOriginalApplication(base, cl, targetName);',
             'Application app = null;'),
            ("onCreate 吞掉原 Application 异常",
             '        mOriginal.onCreate();',
             '        try { mOriginal.onCreate(); } catch (Throwable t) { Log.e(TAG, "mut", t); }'),
        ]
        for name, old, new in muts:
            if old not in src:
                print("  ❌ 变异未命中: " + name)
                sys.exit(1)
            with tempfile.TemporaryDirectory(prefix="sigfixapp-mut-") as mw:
                mp = os.path.join(mw, "SigFixApp.java")
                open(mp, "w", encoding="utf-8").write(src.replace(old, new, 1))
                ok, out = run_harness(mp)
                red = not ok
                print(("  ✅ " if red else "  ❌ ") + "变异[" + name + "] → "
                      + ("变红" if red else "假绿！"))
                if not red:
                    print(out)
                    sys.exit(1)
        print("✅ SigFixApp 兼容性反向验证通过")
        return

    print("[① 宿主模拟 AOSP 启动流程]")
    ok, out = run_harness()
    print(out.strip())
    if not ok:
        sys.exit(1)
    print("[② 源码接线断言]")
    if source_checks():
        sys.exit(1)
    print("✅ test-sigfixapp-compat.py 全部通过")


if __name__ == "__main__":
    main()
