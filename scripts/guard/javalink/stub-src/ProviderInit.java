package com.android.support.loader;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.net.Uri;

/**
 * ProviderInit — 第四层 so 加载入口（AXML 注册 ContentProvider）
 *
 * ═══════════════════════════════════════════════════════════════════════
 * 为什么要有这一层（2026-12-11）
 * ═══════════════════════════════════════════════════════════════════════
 *
 * 前三层都在 dex 里（①②③ 分别插在 Application/Activity 的 onCreate 或
 * 业务 so 的 DT_NEEDED）。它们有一个共同弱点：**dex 层可被整体删改**。
 *
 * 本层不靠 dex 里的代码活着，而是靠 **AndroidManifest.xml**：
 *
 *     <provider android:name="...ProviderInit"
 *               android:authorities="<pkg>.ncinit"
 *               android:exported="false"/>
 *
 * Android 的组件执行顺序（AOSP ActivityThread.handleBindApplication，
 * android14 实测行号，不是推演）：
 *
 *     6959  makeApplicationInner()      ← 触发 Application.<clinit>
 *     ─── 到这里 Application 已 new 完、attachBaseContext 已跑完
 *     6983  installContentProviders()   ← 本层：Provider.onCreate
 *     6998  callApplicationOnCreate()   ← Application.onCreate
 *     （之后才有 Activity.onCreate）
 *
 * ⚠️ 所以严格的先后是：
 *     Application.<clinit> → attachBaseContext → 【本层】 → Application.onCreate
 *   旧注释把 attachBaseContext / Application.onCreate 都画在本层之后，是错的
 *   （2026-12-12 对照 AOSP 源码更正）。本层早于 Application.onCreate，
 *   但**晚于** Application.<clinit> —— 第①层插在 <clinit> 时比本层更早。
 *
 * 本层仍然是「唯一能在 Application.onCreate 之前跑起来的、且有 Context 的
 * Java 入口」——这也是 MT / ApkSignatureKiller 都挂 ContentProvider 的原因。
 *
 * 攻击者要删掉本层，必须同时：① 删 manifest 里的 <provider>；
 * ② 删本类。前者会让 manifest 与「正常 App 的组件表」不一致，
 * 后者会留下一个指向不存在类的 provider 声明 → 系统启动即崩。
 * 两种都留下了痕迹，不像删 dex 里一条 invoke-static 那样干净。
 *
 * ═══════════════════════════════════════════════════════════════════════
 * 为什么继承 ContentProvider 而不是别的（框架强制）
 * ═══════════════════════════════════════════════════════════════════════
 *
 * manifest 里能声明、且系统会自动实例化并回调的组件只有四类：
 *     Activity / Service / BroadcastReceiver / ContentProvider
 * 其中只有 ContentProvider 的 onCreate **不需要任何 Intent 触发**
 * （Activity 要启动、Service 要 startService、Receiver 要广播）。
 * 所以「无用户交互就执行」只有 Provider 一条路。
 *
 * 必须实现的那几个抽象方法全部返回空/0 —— 本类**不提供任何数据**，
 * 只借 onCreate 这一个回调。authorities 用「包名 + .ncinit」保证唯一
 * （同一个 App 里 authorities 不能重复，否则安装失败）。
 *
 * ═══════════════════════════════════════════════════════════════════════
 * ⚠️ 三条纪律
 * ═══════════════════════════════════════════════════════════════════════
 *
 * ① **绝不能抛异常**。ContentProvider.onCreate 抛异常会让 installProvider
 *    失败 → 进程启动即崩。加载 so 失败也不能抛（静默吞）。
 *
 * ② **不能做耗时操作**。它在主线程的 handleBindApplication 里跑，
 *    超过 ANR 阈值（10 秒）会卡启动。
 *
 * ③ **类名不能带 "nc"**。会进 dex 字符串池，`grep nc` 直接命中
 *    （第③层 LoaderInit 的教训）。所以叫 ProviderInit。
 *
 * ═══════════════════════════════════════════════════════════════════════
 * 注入契约（inject-provider-load.py 依赖这些）
 * ═══════════════════════════════════════════════════════════════════════
 *
 *   · 类名：com.android.support.loader.ProviderInit
 *   · 必须有无参构造（ContentProvider 规范）
 *   · onCreate() 返回 true（返回 false 会被系统当成初始化失败）
 *   · 直接复用 LoaderInit.load(Context) —— 不重复实现加载逻辑
 *     （so 路径拼接 / 幂等 / 日志 全在那边，单一真相）
 */
public final class ProviderInit extends ContentProvider {

    public ProviderInit() {
    }

    @Override
    public boolean onCreate() {
        // 诊断（2026-12-11）：确认本层真的被系统调起来了。
        // 之前只有 nc0 src=needed，看不出 Provider 到底跑没跑 ——
        // 如果它没跑，第④层就是摆设，必须立刻发现。
        //
        // ⚠️ 文案（2026-12-12 修）：原来写「本层已执行」，用户读不懂 ——
        //    「已执行」是"跑完了"还是"刚开始跑"？歧义。
        //    实际时机：这一行在 onCreate() **刚进入时**就写，此时还没做任何
        //    加载动作。所以写「进入」而不是「已执行」。
        LoaderInit.logLayer("L4", "进入本层（ContentProvider.onCreate 刚开始）", getContext());
        // 记录「进本层之前 nc 是否已加载」。已加载 = 被更早的层抢了
        // （② DT_NEEDED，或 ① Application.<clinit> —— Java 层分不出是哪个，
        //  看 native 的 src=：needed → ②，direct → Java）。
        // ⚠️ 本方法只报事实，不反推来源（2026-12-12 删掉了反推逻辑）。
        LoaderInit.logEarlyLayers(getContext(), "L4");
        try {
            // ⚠️ 复用第③层的加载器，不重复实现。
            //    getContext() 此时已就绪（ContentProvider.attachInfo 先于
            //    onCreate 调用，mContext 已赋值）。
            LoaderInit.load(getContext(), "L4");
        } catch (Throwable t) {
            // ⚠️ 必须吞掉：onCreate 抛异常 → installProvider 失败 →
            //    进程启动即崩。加载失败只是「少一层兜底」，不该让 App 起不来。
        }
        return true;
    }

    // ── 以下四个方法是 ContentProvider 的强制抽象方法 ──────────────
    //    本类不提供数据，全部返回空。不要「优化」掉它们（编译不过）。

    @Override
    public Cursor query(Uri uri, String[] projection, String selection,
                        String[] selectionArgs, String sortOrder) {
        return null;
    }

    @Override
    public String getType(Uri uri) {
        return null;
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        return null;
    }

    @Override
    public int delete(Uri uri, String selection, String[] selectionArgs) {
        return 0;
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection,
                      String[] selectionArgs) {
        return 0;
    }
}
