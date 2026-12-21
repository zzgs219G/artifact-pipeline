package dexbytes;

import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.writer.io.FileDataStore;
import com.android.tools.smali.dexlib2.writer.pool.DexPool;

import java.io.File;

/**
 * 把一个小 dex 的**类**合并进另一个 dex（artifact-pipeline 2026-12-22）。
 *
 * <h3>为什么需要它</h3>
 *
 * 同一个解包目录里两处注入各算一次 n+1：
 * <pre>
 *   inject-dex-bytes.py  → classes2.dex（4 个注入类，8060 B，72 个方法）
 *   encrypt-strings.py   → classes3.dex（C 桩，592 B，3 个方法）
 * </pre>
 * 两份合计 ~8.6 KB、方法数远没到 65536 —— **本该合成一份**。
 * smali 路径早有「本轮自建 dex 可复用」规则（`dex-capacity.pick_target_dir`
 * 决策第 1 条），字节层当时没接（现在就接上了，见
 * `scripts/lib/lib-dex.py` 的 `inject_dex_with_room`）。
 * 但「复用了目标 dex」还需要一个**把类真的写进去**的动作 ——
 * `dexbytes.SmallDex` 只会**新建** dex（`new DexBuilder(...)`），
 * `DexClassBuilder.addClasses` 要手写 insns/tries（本场景的桩是 smali 文本）。
 * 所以加这个 40 行的合并器。
 *
 * <h3>用法</h3>
 * <pre>
 * java -cp smali-dexlib2.jar:dexbytes dexbytes.MergeSmallDex 目标.dex 小.dex [别名.dex ...]
 * </pre>
 * 语义：把 `小.dex` 里的**全部类**写进 `目标.dex`，原地覆盖 `目标.dex`。
 *
 * <h3>⚠️ 注意</h3>
 * - `.class` 输出用 `FileDataStore`（**不是** MemoryDataStore）——
 *   后者容量固定，写出来的文件尾部会带零填充（2026-12-22 踩过：
 *   `classes2.dex` 1,048,576 B 而 header file_size 只有 8060 → ART 拒）。
 * - 目标 dex 里的**已有类会保留**（这是「合并」不是「替换」）。
 * - 重复类名 → `DexBuilder.internClass` 直接抛
 *   `ExceptionWithContext: Multiple definitions for ...`（fail-fast，不静默）。
 */
public final class MergeSmallDex {

    public static void main(String[] args) throws Exception {
        if (args.length < 2) {
            System.err.println("用法: MergeSmallDex <目标.dex> <小.dex> [别名.dex ...]");
            System.exit(2);
        }
        File target = new File(args[0]);
        if (!target.isFile()) {
            System.err.println("目标 dex 不存在: " + target);
            System.exit(2);
        }
        // 用目标 dex 自己的 opcodes（dex 版本可能不是默认 26）
        DexBackedDexFile tf = new DexBackedDexFile(null, readAll(target));
        DexPool out = new DexPool(tf.getOpcodes());
        int n = 0;
        for (ClassDef c : tf.getClasses()) { out.internClass(c); n++; }
        int added = 0;
        for (int i = 1; i < args.length; i++) {
            File small = new File(args[i]);
            if (!small.isFile()) {
                System.err.println("小 dex 不存在: " + small);
                System.exit(2);
            }
            DexBackedDexFile sf = new DexBackedDexFile(null, readAll(small));
            for (ClassDef c : sf.getClasses()) { out.internClass(c); added++; }
        }
        out.writeTo(new FileDataStore(target));
        System.out.println("MergeSmallDex → " + target
            + " (" + target.length() + " B)：原有 " + n + " 类 + 合并 " + added + " 类");
    }

    private static byte[] readAll(File f) throws java.io.IOException {
        byte[] b = new byte[(int) f.length()];
        try (java.io.FileInputStream in = new java.io.FileInputStream(f)) {
            int off = 0;
            while (off < b.length) {
                int r = in.read(b, off, b.length - off);
                if (r < 0) break;
                off += r;
            }
        }
        return b;
    }
}
