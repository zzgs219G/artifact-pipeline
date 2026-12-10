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

    private static final int K_SYSTEM = 0x5A;
    private static final int K_METHOD = 0x5A;
    private static final int K_SUFFIX = 0x5A;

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
