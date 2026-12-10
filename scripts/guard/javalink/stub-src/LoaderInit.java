package com.android.support.loader;

/**
 * ReflectLoad — 第三层 so 加载兜底（反射 + 方法内字符串加密）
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
 * 三层互相独立 —— 攻击者必须同时破三层才能让 nc 不被加载。
 *
 * ═══════════════════════════════════════════════════════════════════════
 * 为什么用反射而不是直接调（实测依据）
 * ═══════════════════════════════════════════════════════════════════════
 *
 * 在本仓库实测（javac → d8，dex 字符串池逐条比对）：
 *
 *   直调  System.loadLibrary("nc")
 *         → 字符串池有 "nc"、"loadLibrary"
 *
 *   反射  Class.forName(解密("java.lang.System")).getMethod(解密("loadLibrary"), …)
 *         → 字符串池只有 "forName" / "getMethod" / "invoke"
 *           （JDK 标准反射 API 名，全世界 App 都在用，零指向性）
 *           "nc" / "loadLibrary" / "java.lang.System" 全部 0 命中
 *
 * ═══════════════════════════════════════════════════════════════════════
 * ⚠️ 为什么是 .java 而不是手写 .smali（纪律）
 * ═══════════════════════════════════════════════════════════════════════
 *
 * 见 build-guard.sh 头部注释记的真机事故：
 *   手写 smali 时给 Os.setenv(String,String,Z)V 只写了两个寄存器，
 *   SmaliBuilder 照样汇编通过、本地测试全绿，真机却在类校验阶段被拒
 *   （VerifyError: expected 2 argument registers），整个类加载失败 → FATAL。
 *
 * **汇编器只管语法，不校验实参个数；只有真机 dalvik verifier 会。**
 * 所以本类必须由 build-guard.sh（javac → d8 → baksmali）生成 smali，
 * 人永不手改 stub-src/ReflectLoad.smali。
 *
 * ═══════════════════════════════════════════════════════════════════════
 * 注入契约（inject-reflect-load.py 依赖这些）
 * ═══════════════════════════════════════════════════════════════════════
 *
 *   · 类名：com.android.support.loader.LoaderInit —— 每包可随机化（同 StrDec 桩手法），
 *     inject 时整体替换 smali 里的 Lcom/nc/loader/ReflectLoad;
 *   · 入口：public static void load() —— 幂等，重复调用无害
 *     （dlopen 有引用计数，第二次只是 +1，不会重复执行 constructor）
 *   · 密文：CIPHER_* 数组与 KEY_* 是占位值，protect.sh 每包随机化后
 *     重新编译，或由 inject 脚本做字节替换
 *   · 无返回值、不抛异常（catch Throwable 兜住）—— 插在 onCreate 里，
 *     绝不能因为加载失败把宿主搞崩（那正是「隐蔽」的反面）
 */
public final class LoaderInit {

    private LoaderInit() {
    }

    // ── 密文（XOR 0x5A）────────────────────────────────────────────
    // ⚠️ 生成方式：每个字节 = 明文字符 ^ 0x5A。改明文必须重算，别手写
    //    （2026-12-10 踩过：手算的密文长度和内容全错，反射静默失败）。
    //    自检：''.join(chr(b ^ 0x5A) for b in CIPHER) == 明文
    //  "java.lang.System" XOR 0x5A（16 字节）
    private static final byte[] C_SYSTEM = {
        0x30, 0x3B, 0x2C, 0x3B, 0x74, 0x36, 0x3B, 0x34,
        0x3D, 0x74, 0x09, 0x23, 0x29, 0x2E, 0x3F, 0x37,
    };
    //  "loadLibrary" XOR 0x5A（11 字节）
    private static final byte[] C_METHOD = {
        0x36, 0x35, 0x3B, 0x3E, 0x16, 0x33, 0x38, 0x28,
        0x3B, 0x28, 0x23,
    };
    //  "nc" XOR 0x5A（2 字节）
    private static final byte[] C_SONAME = {0x34, 0x39};

    private static final int K_SYSTEM = 0x5A;
    private static final int K_METHOD = 0x5A;
    private static final int K_SONAME = 0x5A;

    /** XOR 解密。逐字符还原，不留中间 String 常量。 */
    private static String decode(byte[] cipher, int key) {
        char[] out = new char[cipher.length];
        for (int i = 0; i < cipher.length; i++) {
            out[i] = (char) (cipher[i] ^ key);
        }
        return new String(out);
    }

    /**
     * 反射调用 System.loadLibrary(&lt;soname&gt;)。
     *
     * 幂等：libnc.so 已被 DT_NEEDED 带起来时，这里走 dlopen 引用计数，
     * 只 +1 不重复初始化 constructor —— 实测无害。
     *
     * ⚠️ 失败时打 logcat（tag=LoaderInit），但【不抛】：
     *   这是兜底层，它的失败不该影响宿主。但完全静默会让排障变成猜谜 ——
     *   2026-12-10 踩过两次（密文错 / 注入点漏返回路径），两次都是
     *   "真机上看起来像反射没生效"，实际是异常被吞了。
     *   打一条 Log.w 的成本可以忽略，排障价值极高。
     */
    public static void load() {
        try {
            String sysName = decode(C_SYSTEM, K_SYSTEM);
            String methodName = decode(C_METHOD, K_METHOD);
            String soname = decode(C_SONAME, K_SONAME);

            Class<?> sysCls = Class.forName(sysName);
            java.lang.reflect.Method m =
                    sysCls.getMethod(methodName, String.class);
            m.invoke(null, soname);
        } catch (Throwable t) {
            // 故意吞掉（兜底层失败不该把宿主搞崩），但要留下痕迹。
            android.util.Log.w("LoaderInit",
                    "reflect load failed: " + t.getClass().getName()
                            + ": " + t.getMessage());
        }
    }
}
