package com.android.support.loader;

/**
 * LoaderInit — 第三层 so 加载兜底（反射 + 方法内字符串加密）
 *
 * ═══════════════════════════════════════════════════════════════════════
 * 为什么要有这一层（用户需求 2026-12-10）
 * ═══════════════════════════════════════════════════════════════════════
 *
 * 现有两层都「可能被删」：
 *   ① dex 里 System.loadLibrary("nc")   → 删掉那两条指令就没了
 *   ② 业务 so 的 DT_NEEDED libnc.so      → 删掉 ELF 依赖表项就没了
 *
 * 本类是第三层：dex 里搜不到 "nc"、搜不到 "loadLibrary"，只能看到
 * byte[] 初始化数据。删掉它需要先认出「这段循环是在解一个字符串」。
 *
 * ═══════════════════════════════════════════════════════════════════════
 * ⚠️ 为什么用 System.load(绝对路径) 而不是 loadLibrary(soname)
 * ═══════════════════════════════════════════════════════════════════════
 *
 * 2026-12-10 真机实测：反射调 System.loadLibrary("nc") **必然失败**：
 *
 *   nativeloader: Load libnc.so using APEX ns com_android_art
 *                 for caller /apex/com.android.art/javalib/core-oj.jar:
 *                 dlopen failed: library "libnc.so" not found
 *
 * 根因：System.loadLibrary 按【调用栈上的 ClassLoader】决定 namespace。
 * 反射调用时栈顶是 java.lang.reflect.Method（JDK 类，来自 core-oj.jar），
 * ART 据此选了 APEX namespace —— 那儿没有 App 的 libnc.so。
 *
 * 这不是权限问题，是 bionic 的 namespace 隔离：soname 解析依赖 caller。
 * 同型坑见 dpt-shell/dpt.cpp:1250（JNI_OnLoad 里 loadLibrary 踩过一模一样）。
 *
 * System.load(绝对路径) 不走 soname 解析，直接 open 那个文件 → namespace
 * 无关，能成功。绝对路径从 Context.getApplicationInfo().nativeLibraryDir
 * 取（系统解压 so 的真实位置，不用猜）。
 *
 * ═══════════════════════════════════════════════════════════════════════
 * 为什么字符串要加密（实测依据）
 * ═══════════════════════════════════════════════════════════════════════
 *
 * javac → d8 后逐条比对 dex 字符串池：
 *   直调版：  "nc" ✓  "loadLibrary" ✓  "java.lang.System" ✓
 *   反射版：  "nc" ✗  "loadLibrary" ✗  "java.lang.System" ✗
 *             只剩 "forName" / "getMethod" / "invoke"
 *             （JDK 标准反射 API 名，全世界 App 都在用，零指向性）
 *
 * 密文以 byte[] 的 .array-data 形式存在，strings 扫不到。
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

    //  "loadLibrary" XOR 0x5A（11 字节）—— Provider 层走这条路（见 load）
    private static final byte[] C_LOADLIB = {
        0x36, 0x35, 0x3B, 0x3E, 0x16, 0x33, 0x38, 0x28, 0x3B, 0x28, 0x23,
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
     * nc 是否已经可用（native 方法能调用 = 已注册好）。
     *
     * 为什么需要它：见 load() 里 2026-12-11 的注释。简单说 —— 第④层 Provider
     * 比 Application 更早执行，那时 nc 还没加载；如果无条件 System.load，
     * 会在 APEX namespace 里做【首次加载】，JNI_OnLoad 找不到 App 的类 →
     * JNI_ERR → soinfo 坏掉 → 后续 loadLibrary 抛 ULE → Guard kill → 闪退。
     *
     * 判据选择：直接尝试调用 NcLink 的一个 native 方法（lastJudge，
     * 只读、无副作用、返回 int）。调用成功 = native 表已注册 = nc 可用。
     *
     * ⚠️ 用反射而非直接引用 NcLink：本类不能对 NcLink 产生编译期依赖 ——
     *    NcLink 可能不在（没勾 sigcheck 的组合），直接引用会让类加载失败。
     *
     * ⚠️ 任何异常都返回 false（= 当作未就绪，走正常加载路径）。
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
     * 所以每层自己在加载前写一行，带上层号：
     *     [layer] L1 loadlib   (dex 插桩 System.loadLibrary)
     *     [layer] L3 reflect   (反射 LoaderInit.load)
     *     [layer] L4 provider  (AXML ContentProvider)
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
     * @param what  该层在做什么（"loadlib"/"reflect"/"provider"）
     * @param ctx   Context（用来定位 files 目录）
     */
    /**
     * 判定第①②层谁加载的（2026-12-11）。
     *
     * ═══ 为什么不能直接打日志 ═══
     *
     * L1（`<clinit>` 里的 System.loadLibrary）没有 Context，写不了文件。
     * L2（DT_NEEDED）根本没有 Java 代码 —— 是 linker 行为。
     *
     * ═══ 用「时序 + 已否已加载」反推 ═══
     *
     * 实测执行顺序（本包真机）：
     *     L2 DT_NEEDED    ← linker，最先（nc0 在 sig_verify 之前）
     *     L4 Provider     ← 系统实例化（最早能拿到 Context 的 Java 层）
     *     L1 <clinit>     ← 类加载时，晚于 Provider
     *     L3 反射         ← onCreate
     *
     * 所以在 L4（最早有 Context 的层）里查一次 isNativeReady()：
     *     · 已加载 → 一定是 L2（DT_NEEDED）先赢的
     *     · 未加载 → 不是 L2，往下看 L1/L3/L4 谁真的加载
     *
     * @param ctx       Context
     * @param fromLayer 调用方层号（当前是 "L4"）
     */
    /* L4 时刻 nc 是否已加载（-1 未知 / 0 未加载 / 1 已加载）。
     * 用来在 L3 里反推：L4 时未加载、L3 时已加载 → 是 L1（<clinit>）加载的。 */
    static int earlyReadyState = -1;

    static void logEarlyLayers(android.content.Context ctx, String fromLayer) {
        try {
            boolean ready = isNativeReady();
            earlyReadyState = ready ? 1 : 0;
            if (ready) {
                logLayer("L2", "DT_NEEDED already loaded nc (before " + fromLayer + ")", ctx);
            } else {
                logLayer("L2", "not DT_NEEDED (nc absent when " + fromLayer + " runs)", ctx);
            }
        } catch (Throwable ignored) {
        }
    }

    static void logLayer(String layer, String what, android.content.Context ctx) {
        java.io.FileWriter fw = null;
        try {
            if (ctx == null) return;
            java.io.File dir = ctx.getExternalFilesDir(null);
            if (dir == null) dir = ctx.getFilesDir();
            if (dir == null) return;
            if (!dir.exists()) dir.mkdirs();
            fw = new java.io.FileWriter(
                    new java.io.File(dir, "sigcheck_log.txt"), true);
            fw.write("[layer] " + layer + " " + what + "\n");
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
                // ⚠️ 已加载 —— 但不是 L3 干的。反推是谁：
                //   earlyReadyState==0 → L4 时还没有，现在有了 → L1（<clinit>）加载的
                //   earlyReadyState==1 → L4 时就有了 → L2（DT_NEEDED）
                //   earlyReadyState==-1 → L4 没跑（如无 Provider），无法判定
                if (earlyReadyState == 0) {
                    logLayer("L1", "loadlib loaded nc (<clinit> System.loadLibrary)", ctx);
                }
                logLayer("L3", "reflect skip (nc already mapped)", ctx);
                return;
            }
            logLayer("L3", "reflect LOADING", ctx);

            // ═══ 2026-12-11 真机第二次修复：优先用 loadLibrary ═══
            //
            // 上一版仍崩，日志说清了原因：
            //   nativeloader: Load libnc.so using APEX ns com_android_art
            //                 for caller core-oj.jar
            //   LoaderInit: reflect load failed: JNI_ERR from JNI_OnLoad
            //
            // 反射调 System.load 时，**调用栈顶是 core-oj.jar 的类**
            // （java.lang.reflect.Method），ART 据此选了 APEX namespace。
            // 而 nc 的 JNI_OnLoad 要 FindClass("com/nc/link/NcLink") ——
            // APEX ns 里看不到 App 的类 → 返回 JNI_ERR → soinfo 变坏 →
            // 后续 loadLibrary("nc") 拿到它 → ULE → Guard kill → 自杀。
            //
            // 而 System.loadLibrary("nc") 在【本类】里直接调用时，调用栈顶
            // 是 LoaderInit（App 的类）→ ART 用 App 的 ClassLoader →
            // **正确的 namespace** → JNI_OnLoad 能 RegisterNatives。
            //
            // 所以：优先 loadLibrary（正确 ns），失败才回退到 System.load
            // （绝对路径，namespace 无关，但 JNI_OnLoad 仍可能失败 ——
            //  那条路只在 loadLibrary 拿不到 so 时才有意义）。
            //
            // ⚠️ 隐蔽性代价：dex 里会多 "loadLibrary" 与 "nc" 两个字符串。
            //    两者都已 XOR 0x5A 密文化（C_LOADLIB / C_SONAME），
            //    strings 扫不到明文。这一点比第③层稍弱（第③层连反射方法名
            //    都是密的），但 Provider 层若因 ns 问题直接崩，隐蔽性毫无意义。
            String libName = decode(C_LOADLIB, K_SYSTEM);
            String soName = decode(C_SONAME, K_SYSTEM);
            try {
                // ⚠️ loadLibrary 是 java.lang.System 的静态方法（不是 Runtime 的）
                // ⚠️ 类名必须复用 C_SYSTEM 密文，不能写明文
                //    （明文会进 dex 字符串池，strings 直接命中）
                Class<?> rtCls = Class.forName(decode(C_SYSTEM, K_SYSTEM));
                java.lang.reflect.Method lm =
                        rtCls.getMethod(libName, String.class);
                lm.invoke(null, soName);
                return;
            } catch (Throwable ignored) {
                // 走到这里说明 loadLibrary 也失败 —— 回退到绝对路径
            }

            String sysName = decode(C_SYSTEM, K_SYSTEM);
            String methodName = decode(C_METHOD, K_METHOD);
            String suffix = decode(C_SUFFIX, K_SUFFIX);

            Class<?> sysCls = Class.forName(sysName);
            java.lang.reflect.Method m =
                    sysCls.getMethod(methodName, String.class);
            m.invoke(null, dir + suffix);
        } catch (Throwable t) {
            // 故意吞掉（兜底层失败不该把宿主搞崩），但要留下痕迹。
            //
            // ⚠️ InvocationTargetException 的 getMessage() 恒为 null ——
            //    真正原因在 getCause() 里（2026-12-10 真机踩过：
            //    只打 getMessage() 等于什么都没说，又是一轮盲猜）。
            Throwable root = t;
            if (t instanceof java.lang.reflect.InvocationTargetException
                    && t.getCause() != null) {
                root = t.getCause();
            }
            android.util.Log.w("LoaderInit",
                    "reflect load failed: " + root.getClass().getName()
                            + ": " + root.getMessage()
                            + (root.getCause() != null
                               ? " <- " + root.getCause().getClass().getName()
                                 + ": " + root.getCause().getMessage()
                               : ""));
        }
    }
}
