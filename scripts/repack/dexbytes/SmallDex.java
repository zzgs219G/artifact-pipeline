package dexbytes;

import brut.androlib.smali.SmaliBuilder;
import com.android.tools.smali.dexlib2.Opcodes;
import com.android.tools.smali.dexlib2.writer.builder.DexBuilder;
import com.android.tools.smali.dexlib2.writer.io.FileDataStore;

import java.io.File;

/**
 * 把几个 smali 汇编成**一个独立的小 dex**（artifact-pipeline 的注入类）。
 *
 * <p>为什么不是「塞进大 dex」：
 * <ul>
 *   <li>注入类（Guard / LoaderInit / ProviderInit / NcLink）**带 try/catch**
 *       （实测 LoaderInit 20 个 try、Guard 4 个），而 DexPatcher 的
 *       {@code DexClassBuilder} 不支持 tries（{@code CodeItemBuilder} 硬编码
 *       {@code tries_size=0}）。</li>
 *   <li>这里用 apktool 自带的 {@code brut.androlib.smali.SmaliBuilder}
 *       只汇编那 5 个小文件（实测 0.28s）→ 拿到的 dex tries 是现成的。</li>
 * </ul>
 *
 * <p>{@code apktool b} 在 {@code -s}（不反汇编）模式下会把解包目录**根部**的
 * {@code classes2.dex} 原样带上（实测）。跨 dex 引用（{@code classes.dex} 调
 * {@code classes2.dex} 里的类）ART 支持。
 *
 * <p>⚠️ {@code apktool.jar} 里的 dexlib2 是**精简版**：{@code Opcodes} 只有
 * {@code Opcodes(int)} 构造器（没有 {@code forApi}）。所以这里用
 * {@code new Opcodes(26)}。**不要**把这个 classpath 换成完整版
 * {@code smali-dexlib2.jar} —— 那会让 {@code SmaliBuilder} 的
 * {@code Opcodes.<init>(int)} 找不到（实测 {@code NoSuchMethodError}）。
 *
 * <p>用法：
 * <pre>
 * java -cp apktool.jar:dexbytes dexbytes.SmallDex out.dex a.smali b.smali ...
 * </pre>
 */
public final class SmallDex {

    public static void main(String[] args) throws Exception {
        if (args.length < 2) {
            System.err.println("用法: SmallDex <out.dex> <a.smali> [b.smali ...]");
            System.exit(2);
        }
        File out = new File(args[0]);
        DexBuilder builder = new DexBuilder(new Opcodes(26));
        SmaliBuilder sb = new SmaliBuilder(26);
        for (int i = 1; i < args.length; i++) {
            sb.buildFile(new File(args[i]), builder);
        }
        builder.writeTo(new FileDataStore(out));
        System.out.println("SmallDex → " + out + " (" + out.length() + " B, "
            + (args.length - 1) + " 个 smali)");
    }
}
