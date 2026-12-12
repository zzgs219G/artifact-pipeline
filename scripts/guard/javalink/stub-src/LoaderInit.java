package com.android.support.loader;

/**
 * LoaderInit — 第三层 so 加载兜底（直接调用 System.load + 方法内字符串加密）
 *
 * ═══════════════════════════════════════════════════════════════════════
 * 为什么要有这一层（用户需求 2026-12-10）
 * ═══════════════════════════════════════════════════════════════════════
 *
 * 四层冗余里的第③层（完整分工见 流程文档 §3.12.12）。四层任一层单独
 * 都能把 nc 拉起来 —— 这是「兜底」成立的前提，已逐层真机验证。
 *
 *   ① dex 直调   System.loadLibrary("nc")        ← inject-loadlib.py
 *   ② ELF 依赖   DT_NEEDED libnc.so              ← inject-needed.py
 *   ③ 本类       直接调用 System.load(绝对路径)   ← inject-reflect-load.py
 *   ④ AXML 组件  Manifest 注册 ContentProvider    ← inject-provider-load.py
 *
 * 本类的价值：dex 里搜不到 "nc"、搜不到 "loadLibrary"，只能看到
 * byte[] 初始化数据。删掉它需要先认出「这段循环是在解一个字符串」。
 * （脚本名与类名里的 "reflect" 是 2026-12-10 的历史遗留 —— 当时确实用反射，
 *   12-12 真机验证后改成直接调用，见下。名字不改是为了不动测试与 CI。）
 *
 * ═══════════════════════════════════════════════════════════════════════
 * ⚠️ 为什么是 System.load(绝对路径) 而不是 loadLibrary(soname)
 * ═══════════════════════════════════════════════════════════════════════
 *
 * 2026-12-10 真机实测：loadLibrary("nc") 这条路**必然失败**：
 *
 *   nativeloader: Load libnc.so using APEX ns com_android_art
 *                 for caller /apex/com.android.art/javalib/core-oj.jar:
 *                 dlopen failed: library "libnc.so" not found
 *
 * 根因：loadLibrary 走 **soname 解析**，而 soname 解析的 namespace 由
 * 【调用栈上的 ClassLoader】决定。本类被注入后调用方是 App 的类，但若
 * 中间隔了一层反射，栈顶就是 java.lang.reflect.Method（JDK 类，来自
 * core-oj.jar）→ ART 选 APEX namespace → 那儿没有 App 的 libnc.so。
 *
 * 这不是权限问题，是 bionic 的 namespace 隔离。
 * 同型坑见 dpt-shell/dpt.cpp:1250（JNI_OnLoad 里 loadLibrary 踩过一模一样）。
 *
 * 绝对路径从 Context.getApplicationInfo().nativeLibraryDir 取
 * （系统解压 so 的真实位置，不用猜）。
 *
 * ⚠️⚠️ 但「用 System.load 就 namespace 无关」是**错的**（2026-12-10 的错误
 *    结论，12-12 推翻）：
 *      · System.load 虽然不查 soname，但仍按【调用栈顶的 ClassLoader】选 ns
 *      · 反射调用 → 栈顶 core-oj.jar → APEX ns → JNI_ERR → kill() → 崩
 *      · 直接调用 → 栈顶本类 → App 的 clns-* ns → RegisterNatives 成功
 *    详见下方 load() 方法里的「2026-12-12 真机实测：必须【直接调用】」。
 *
 * ═══════════════════════════════════════════════════════════════════════
 * 为什么字符串要加密（实测依据，2026-12-12 按直接调用形态重测）
 * ═══════════════════════════════════════════════════════════════════════
 *
 * javac → d8 后逐条比对 dex 字符串池（真机产物实测）：
 *
 *   直调 loadLibrary 版：  "nc" ✓  "loadLibrary" ✓  "java.lang.System" ✓
 *   本类（加密 + 直接调 System.load）：
 *                          "nc" ✗  "loadLibrary" ✗  "java.lang.System" ✗
 *                          只剩 "getMethod" 等 JDK 通用名（零指向性）
 *
 * 密文以 byte[] 的 .array-data 形式存在，strings 扫不到。
 *
 * ⚠️ 代价（诚实记录）：直接调用 System.load 会让 dex 里出现
 *    `Ljava/lang/System;->load(...)` 的**方法引用**（不是字符串，所以
 *    上面的字符串池比对看不到它）。静态扫描要反汇编才看得到 —— 比明文
 *    字符串弱一点，但 12-12 已证明反射在功能上不可用（见上），功能优先。
 *
 * ⚠️ 别用 `grep forName` 判断本层在不在：本类已不用反射，forName 早就
 *    不在产物里了。判断本层存在与否看类描述符
 *    `Lcom/android/support/loader/LoaderInit;` 是否进了字符串池。
 *
 * ═══════════════════════════════════════════════════════════════════════
 * ⚠️ 为什么是 .java 而不是手写 .smali（纪律）
 * ═══════════════════════════════════════════════════════════════════════
 *
 * 见 build-guard.sh 头部注释记的真机事故：手写 smali 时给
 * Os.setenv(String,String,Z)V 只写了两个寄存器，SmaliBuilder 照样汇编
 * 通过、本地测试全绿，真机却在类校验阶段被拒（VerifyError）→ 类加载
 * 失败 → FATAL。**汇编器只管语法，不校验实参个数；只有真机 verifier 会。**
 *
 * 所以本类必须由 build-guard.sh（javac → d8 → baksmali）生成 smali，
 * 人永不手改 stub-src/LoaderInit.smali。
 *
 * ═══════════════════════════════════════════════════════════════════════
 * 注入契约（inject-reflect-load.py 依赖这些）
 * ═══════════════════════════════════════════════════════════════════════
 *
 *   · 类名：com.android.support.loader.LoaderInit（中性名）
 *     ⚠️ 绝不能叫 com.nc.xxx —— 类名会进 dex 字符串池，`grep nc` 直接命中。
 *   · 入口：public static void load(android.content.Context)
 *     **必须传 Context**：要靠它取 nativeLibraryDir 拼绝对路径。
 *     注入方插 `invoke-static {p0}, LoaderInit;->load(Landroid/content/Context;)V`
 *     （onCreate 的 p0 是 MainActivity，本身是 Context，零额外寄存器）
 *     这个单参重载只是转调 `load(ctx, "L3")`，日志里才分得清来源。
 *   · 第二入口：public static void load(Context, String fromLayer)（2026-12-12）
 *     第④层 ProviderInit 复用本方法时传 "L4"，否则日志会把 Provider 触发
 *     也打成 L3，真机上看不出「到底谁加载的」。**新增调用方一律用这个重载。**
 *   · 幂等：重复调用无害（dlopen 有引用计数，第二次只 +1）
 *   · 不抛异常：插在 onCreate 里，失败不能把宿主搞崩
 */
public final class LoaderInit {

    private LoaderInit() {
    }

    // ── 密文（XOR 0x5A）────────────────────────────────────────────
    // ⚠️ 生成方式：每个字节 = ord(明文字符) ^ 0x5A。改明文必须用脚本重算，
    //    别手写（2026-12-10 踩过：手算的密文长度和内容全错，反射静默失败）。
    //    build-guard.sh 有编译期自检，密文不对直接 fail-fast。
    //
    //  "java.lang.System" XOR 0x5A（16 字节）
    private static final byte[] C_SYSTEM = {
        0x30, 0x3B, 0x2C, 0x3B, 0x74, 0x36, 0x3B, 0x34,
        0x3D, 0x74, 0x09, 0x23, 0x29, 0x2E, 0x3F, 0x37,
    };
    //  "load" XOR 0x5A（4 字节）—— 用 load 不是 loadLibrary
    private static final byte[] C_METHOD = {
        0x36, 0x35, 0x3B, 0x3E,
    };
    //  "/libnc.so" XOR 0x5A（9 字节）—— 拼在 nativeLibraryDir 后面
    private static final byte[] C_SUFFIX = {
        0x75, 0x36, 0x33, 0x38, 0x34, 0x39, 0x74, 0x29, 0x35,
    };

    //  NcLink 的完整类名 XOR 0x5A（18 字节）—— isNativeReady 用
    //  ⚠️ 必须密文化：明文类名里有 "nc"，会进 dex 字符串池被 grep 命中
    //     （与本类 LoaderInit 名字的取舍同理）
    private static final byte[] C_NCLINK = {
        0x39, 0x35, 0x37, 0x74, 0x34, 0x39, 0x74, 0x36, 0x33,
        0x34, 0x31, 0x74, 0x14, 0x39, 0x16, 0x33, 0x34, 0x31,
    };
    //  "lastJudge" XOR 0x5A（9 字节）
    private static final byte[] C_LASTJUDGE = {
        0x36, 0x3B, 0x29, 0x2E, 0x10, 0x2F, 0x3E, 0x3D, 0x3F,
    };

    //  "nc" XOR 0x5A（2 字节）
    private static final byte[] C_SONAME = {
        0x34, 0x39,
    };

    //  "/proc/self/maps" XOR 0x5A（15 字节）—— isNativeReady 用
    private static final byte[] C_MAPS = {
        0x75, 0x2A, 0x28, 0x35, 0x39, 0x75, 0x29, 0x3F, 0x36, 0x3C,
        0x75, 0x37, 0x3B, 0x2A, 0x29,
    };

    private static final int K_SYSTEM = 0x5A;
    private static final int K_METHOD = 0x5A;
    private static final int K_SUFFIX = 0x5A;

    /**
     * nc 是否已经映射进本进程（判据：/proc/self/maps 里有 libnc.so 的映射行）。
     *
     * 为什么需要它：见 load() 里 2026-12-11 的注释。简单说 —— 第④层 Provider
     * 可能比 Application.onCreate 更早执行（AOSP: installContentProviders 在
     * callApplicationOnCreate 之前），那时 nc 还没加载；如果无条件 System.load，
     * 会做【首次加载】且可能落在错的 namespace，JNI_OnLoad 找不到 App 的类 →
     * JNI_ERR → soinfo 坏掉 → 后续 loadLibrary 抛 ULE → Guard kill → 闪退。
     *
     * ⚠️ 判据的演进（别退回去）：
     *    ① NcLink.lastJudge()  —— weak 符号，没编入时返回 null 指针 → 抛异常
     *                             → 误判「未就绪」，而 nc 其实好好的
     *    ② System.loadLibrary 试一次 —— 一次失败就把 soinfo 弄脏
     *    ③ 读 /proc/self/maps（现在这个）—— 内核真相，不会被 Java 层假象骗到
     *
     * ⚠️ 语义边界：本方法只回答「so 有没有被 mmap 进来」，**不保证**
     *    JNI_OnLoad 成功、native 方法已注册。但作为「要不要再 load 一次」的
     *    判据足够 —— 已映射就别重复 load（重复 load 才可能弄坏 soinfo）。
     *
     * ⚠️ 本方法已不用反射（旧注释说「用反射调 NcLink」已过时）。
     *    任何异常都返回 false（= 当作未就绪，走正常加载路径）。
     */
    static boolean isNativeReady() {
        // ═══ 2026-12-11 第三次修：改用 /proc/self/maps 判断 ═══
        //
        // 前两版判据都不行：
        //   ① NcLink.lastJudge() —— 它是 weak 符号，没编入时返回 null 指针，
        //      调用抛异常 → 判 false（而 nc 其实已经加载好了）
        //   ② System.loadLibrary 试一次 —— 一次失败就把 soinfo 弄脏
        //
        // 现在直接读 /proc/self/maps（内核真相）：里面已有 libnc.so 的映射行
        // = nc 确实在这个进程里加载过。这是唯一不会被 Java 层假象骗到的判据。
        //
        // 代价：一次文件读（几 KB）。Provider.onCreate 在主线程，
        // 但读 /proc/self/maps 是微秒级，可接受。
        java.io.BufferedReader br = null;
        try {
            br = new java.io.BufferedReader(
                    new java.io.FileReader(decode(C_MAPS, K_SYSTEM)));
            String line;
            while ((line = br.readLine()) != null) {
                if (line.contains(decode(C_SUFFIX, K_SUFFIX))) {
                    // C_SUFFIX 是 "/libnc.so" —— maps 行里出现它
                    // = 这个 so 已经被映射进本进程
                    return true;
                }
            }
            return false;
        } catch (Throwable t) {
            return false;
        } finally {
            if (br != null) {
                try { br.close(); } catch (Throwable ignored) { }
            }
        }
    }

    /**
     * 把「哪一层触发了加载」写进 sigcheck_log.txt（2026-12-11）。
     *
     * ═══ 为什么需要它 ═══
     *
     * 用户反馈：日志里只有 `nc0 rc=0 src=needed`，看不出是第几层。
     * 因为 native 侧只能判断「被 so 依赖带起」还是「Java 主动加载」——
     * 而第①③④层全都算「Java 主动」，分不出来。
     *
     * 所以每层自己在加载前写一行，带上层号（2026-12-12 起全中文，每行自带结论）：
     *     [layer] L1 ✅ 本层正在加载 nc          ← 这一层干的
     *     [layer] L3 ⏭️ 跳过（nc 已加载，不是本层干的）
     *     [layer] L4 本层已执行（ContentProvider.onCreate）
     *     [layer] early L4 执行时 nc 还没加载
     *
     * 第②层没有 Java 代码，由 native 的 `src=needed` 体现。
     *
     * ═══ 为什么直接写文件而不是打 logcat ═══
     *
     * logcat 几秒就被冲掉（用户实测「找不到日志」）。写文件才能留存。
     * 目标目录 = App 自己的 files/（sigcheck_log.txt 就在那儿，有写权限）。
     *
     * ⚠️ 失败必须静默：本方法在 constructor/Provider.onCreate 里跑，
     *    抛异常会让 App 起不来。加载 so 失败只是「少一层兜底」。
     *
     * @param layer 层标识（"L1"/"L3"/"L4"）
     * @param what  该层在做什么（中文描述，如「✅ 本层正在加载 nc」）
     * @param ctx   Context（用来定位 files 目录）
     */
    /**
     * 判定进本层之前 nc 是否已被加载（2026-12-11，2026-12-12 修）
     *
     * ═══ 为什么不能直接打日志 ═══
     *
     * L1（`<clinit>` 里的 System.loadLibrary）没有 Context，写不了文件。
     * L2（DT_NEEDED）根本没有 Java 代码 —— 是 linker 行为。
     *
     * ═══ 只报事实，不反推是谁 ═══
     *
     * 进本层时查一次 isNativeReady()：
     *     · 已加载 → 报「之前 nc 已被加载」
     *     · 未加载 → 报「执行时 nc 还没加载」
     *
     * ⚠️ 曾经在这里做「反推是哪层加载的」，2026-12-12 删掉了：那个推断假设
     *    「L4 时未加载 + 之后已加载 = L1 干的」，但 L4 自己也加载、状态又不
     *    更新 → 真机把 L4 加载的误报成 L1。现在每层都自己打 `✅ 本层正在
     *    加载 nc`，反推只会制造假信息。
     *
     * ⚠️ 「L1 还是 L2 加载的」Java 层分不出来（L1 无 Context / L2 无 Java
     *    代码），要看 native 的 src=：needed → L2，direct → Java 主动。
     *
     * @param ctx       Context
     * @param fromLayer 调用方层号（当前是 "L4"）
     */



    static void logEarlyLayers(android.content.Context ctx, String fromLayer) {
        try {
            boolean ready = isNativeReady();
            if (ready) {
                // ⚠️ 已加载，但**无法从 Java 层精确区分**是 L1 还是 L2：
                //   L1 在 Application.<clinit>（无 Context，写不了日志）
                //   L2 是 linker 行为（根本没有 Java 代码）
                // 所以只报「早就有了」，具体是谁看 native 的 src=：
                //   src=needed → L2（DT_NEEDED）
                //   src=direct → L1（Java 主动，caller 是 base.apk）
                // ⚠️ 用 "early" 而不是 "L12"（2026-12-12 用户反馈：
                //    "L12" 是我自造的名字，看不懂）。
                //    含义就是「进 " + fromLayer + " 之前 nc 已经在进程里了」——
                //    是谁加载的看 native 的 src=（needed=L2 / direct=L1）。
                logLayer("early", fromLayer + " 进来时 nc 已经在进程里了 → 不是本层干的，"
                         + "是更早的层（①或②）。Java 层分不出这两者，看 ncguard_log.md 的 "
                         + "src=：needed=②（so 依赖带起）, direct=①（Java 主动加载）", ctx);
            } else {
                logLayer("early", fromLayer + " 进来时 nc 还没加载 → 若本层也没加载，说明前面全失效", ctx);
            }
        } catch (Throwable ignored) {
        }
    }

    /** 进程内日志序号（2026-12-12）。用于在**没有时钟同步**的情况下判断先后。 */
    private static int s_seq = 0;
    /** 本进程第一次写日志的时刻（elapsedRealtime 毫秒）。0 = 还没写过。 */
    private static long s_t0 = 0L;

    static void logLayer(String layer, String what, android.content.Context ctx) {
        java.io.FileWriter fw = null;
        try {
            if (ctx == null) return;
            java.io.File dir = ctx.getExternalFilesDir(null);
            if (dir == null) dir = ctx.getFilesDir();
            if (dir == null) return;
            if (!dir.exists()) dir.mkdirs();

            // ⚠️ 2026-12-12 加时间戳 + 序号（用户反馈「根本看不出来谁先执行」）。
            //
            //   原来只写 `[layer] L4 ⏭️ 跳过…`，没有时间、没有序号。
            //   而 nc0 的 src= 行写在**另一个文件**（ncguard_log.md），
            //   两份日志无法对齐时间 → 只能靠「排他法」推断谁先跑的。
            //
            //   现在每行带：
            //     +1234ms  = 相对**本进程第一次写日志**的毫秒数
            //     #3       = 本进程第几条 [layer] 日志
            //   序号的作用：即使两次调用落在同一毫秒（毫秒分辨率不够），
            //   序号仍然严格递增 → 先后永远可判。
            int seq;
            synchronized (LoaderInit.class) {
                s_seq += 1;
                seq = s_seq;
            }
            long now = android.os.SystemClock.elapsedRealtime();
            if (s_t0 == 0L) {
                synchronized (LoaderInit.class) {
                    if (s_t0 == 0L) s_t0 = now;
                }
            }
            long rel = now - s_t0;

            fw = new java.io.FileWriter(
                    new java.io.File(dir, "sigcheck_log.txt"), true);
            fw.write("[layer] +" + rel + "ms #" + seq + " "
                    + layer + " " + what + "\n");
            fw.flush();
        } catch (Throwable ignored) {
            // 静默：见上方注释
        } finally {
            if (fw != null) {
                try { fw.close(); } catch (Throwable ignored) { }
            }
        }
    }

    /** XOR 解密。逐字符还原，不留中间 String 常量。 */
    private static String decode(byte[] cipher, int key) {
        char[] out = new char[cipher.length];
        for (int i = 0; i < cipher.length; i++) {
            out[i] = (char) (cipher[i] ^ key);
        }
        return new String(out);
    }

    /**
     * 反射调用 System.load(&lt;nativeLibraryDir&gt;/libnc.so)。
     *
     * 为什么传 Context：只能从它拿到 nativeLibraryDir（系统解压 so 的真实
     * 目录）。硬编码路径不可行 —— /data/app/~~xxx==/ 那段是安装时随机生成的。
     *
     * @param ctx 任意 Context（MainActivity / Application 都行）
     */
    public static void load(android.content.Context ctx) {
        load(ctx, "L3");
    }

    /**
     * 带来源标识的加载入口（2026-12-12）。
     *
     * ⚠️ 为什么需要：第④层 Provider 也复用本方法，但它不是 L3。
     *    原来日志硬编码 `[layer] L3 reflect LOADING` —— Provider 触发时
     *    也打成 L3，导致真机日志里「L4 明明执行了却没加载」的错觉
     *    （实际是 L4 加载的，只是日志标错了）。
     *
     * @param fromLayer 谁在调（"L3" 反射 / "L4" Provider）
     */
    public static void load(android.content.Context ctx, String fromLayer) {
        try {
            if (ctx == null) {
                return;
            }
            String dir = ctx.getApplicationInfo().nativeLibraryDir;
            if (dir == null || dir.length() == 0) {
                return;
            }

            // ⚠️⚠️ 2026-12-11 真机闪退（囧次元，第④层 Provider 引发）：
            //
            //   本方法原先无条件执行 System.load(绝对路径)。第④层的
            //   ContentProvider 比 Application.onCreate **更早**执行，
            //   那时 nc 还没被任何路径加载过 → 这次 load 成了【首次加载】，
            //   而且发生在 APEX namespace（caller=core-oj.jar，反射调用的
            //   固有问题）：
            //
            //     nativeloader: Load libnc.so using APEX ns com_android_art
            //                   for caller core-oj.jar: ok
            //     LoaderInit: reflect load failed: UnsatisfiedLinkError:
            //                 JNI_ERR returned from JNI_OnLoad
            //
            //   nc 的 JNI_OnLoad 要 RegisterNatives 到 NcLink 类上，而在
            //   APEX ns 里找不到这个 App 的类 → 返回 JNI_ERR → 那份 soinfo
            //   变成"加载过但坏的"。随后 NativeGuard.c() →
            //   NcLink.ensureLoaded() → loadLibrary("nc") 拿到同一份坏
            //   soinfo → UnsatisfiedLinkError → Guard 的 catch → kill()
            //   → **进程自杀**。
            //
            //   第③层以前不会踩到，是因为它插在 Activity.onCreate ——
            //   那时第①②层早就把 nc 加载好了，本方法只是"重复 load"，
            //   bionic 返回 already-opened，无害。**Provider 抢跑打破了这个
            //   隐含前提**。
            //
            // 修法：先判断 nc 是否【已经可用】。可用就不做任何加载 ——
            //   重复加载不但没用，还可能把 soinfo 弄坏。
            //
            //   判据用 NcLink 的 native 方法能否调用：它是最直接的"nc 真的
            //   注册好了"的证据（比 ClassLoader.findLibrary 可靠 ——
            //   findLibrary 只查文件，不查是否已 dlopen）。
            if (isNativeReady()) {
                /* 已加载 —— 不是本层干的，直接跳过。
                 *
                 * ⚠️ 2026-12-12 删掉了这里的「反推是哪层加载的」逻辑。
                 *    原实现假设「L4 时未加载 + 现在已加载 = L1 干的」，但第④层
                 *    Provider 也复用本方法、它自己会加载，而那个状态标记是 L4
                 *    进入时记的、不会更新 → 真机把「L4 加载的」误报成 L1。
                 *    现在每层都自己打 `[layer] X LOADING`，反推只会制造假信息。 */
                logLayer(fromLayer, "⏭️ 本层没干活（进来时 nc 已经有了，不需要本层加载）", ctx);
                return;
            }
            logLayer(fromLayer, "✅ 是【本层】加载的 nc —— 本进程的四层冗余里，这一层是实际生效的", ctx);

            // ⚠️ 为什么这里【不先试 loadLibrary】（2026-12-11 踩过，别再改回去）
            //
            //    loadLibrary("nc") 走 soname 解析，namespace 由调用栈决定 ——
            //    本方法被 Provider / onCreate 调时，栈顶可能是 JDK 类 →
            //    去 com_android_art（APEX）里找 libnc.so → not found。
            //
            //    更糟的是它失败后会**污染 soinfo**：那份 so 变成"加载过但坏"，
            //    后续 Guard 里的 loadLibrary 拿到同一份坏 soinfo 也失败 →
            //    UnsatisfiedLinkError → kill()。所以不能为了「少一次失败」
            //    就把 loadLibrary 放前面。
            //
            // ⚠️ 旧注释曾断言「System.load 直接 dlopen 文件 → ns 无关 → 必然成功」。
            //    **这个结论是错的**（2026-12-12 推翻）：System.load 同样按调用栈
            //    选 ns，只是不查 soname。真正决定成败的是【调用方式】——
            //    见下面 2026-12-12 的实测。
            // ═══ 2026-12-12 真机实测：必须【直接调用】，不能反射 ═══
            //
            // 对比同一个包、同样只剩第③层时的两种写法：
            //
            //   反射调用：  Load libnc.so using APEX ns
            //              for caller core-oj.jar          ← 错的 ns
            //              → JNI_ERR from JNI_OnLoad → kill
            //
            //   直接调用：  Load libnc.so using class loader ns clns-10
            //              caller=base.apk                 ← 正确的 ns ✅
            //
            // 根因：ART 按【调用栈顶的 ClassLoader】选 namespace。反射时栈顶是
            // java.lang.reflect.Method（core-oj.jar 的类）→ 选 APEX ns；直接调时
            // 栈顶是本类（App 的类）→ 选 App 的 clns-* ns → 能看到 NcLink。
            //
            // 所以：字符串仍然加密（静态隐蔽性不丢），但调用方式改成直接。
            // 代价：dex 里会出现 System.load 的符号引用（不是字符串，静态扫描
            // 要反汇编才看得到，比明文字符串弱一点，但功能优先）。

            String suffix = decode(C_SUFFIX, K_SUFFIX);
            try {
                // 直接调用：栈顶是本类 → ART 用 App 的 ClassLoader → 正确 ns
                // （千万别改成 forName+invoke，理由见上面 12-12 那段）
                System.load(dir + suffix);
            } catch (Throwable t2) {
                // 直接调用失败 —— 记录但不抛（兜底层失败不该把宿主搞崩）
                android.util.Log.w(decode(C_SONAME, K_SYSTEM),
                        "direct load failed: " + t2.getClass().getName()
                                + ": " + t2.getMessage());
            }
        } catch (Throwable t) {
            // 故意吞掉（兜底层失败不该把宿主搞崩），但要留下痕迹。
            //
            // ⚠️ InvocationTargetException 的 getMessage() 恒为 null ——
            //    真正原因在 getCause() 里（2026-12-10 真机踩过：
            //    只打 getMessage() 等于什么都没说，又是一轮盲猜）。
            //    现在本类已不用反射，正常路径不会再产生 InvocationTargetException，
            //    但 keep 着：万一将来有人把 System.load 包进反射，这段能救场。
            Throwable root = t;
            if (t instanceof java.lang.reflect.InvocationTargetException
                    && t.getCause() != null) {
                root = t.getCause();
            }
            android.util.Log.w("LoaderInit",
                    "load failed: " + root.getClass().getName()
                            + ": " + root.getMessage()
                            + (root.getCause() != null
                               ? " <- " + root.getCause().getClass().getName()
                                 + ": " + root.getCause().getMessage()
                               : ""));
        }
    }
}
