package dexbytes;

import dexpatcher.DexSplit;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;

/**
 * SplitDex — 字节层 dex 拆分入口（protect.sh 调；内核是 DexPatcher 0.2.13 的 DexSplit（0.2.13 起纯 JVM 原始字节实现、不依赖 dexlib2））。
 *
 * 用法：{@code java -cp dexpatcher.jar:kotlin-stdlib.jar:smali-dexlib2.jar:classes dexbytes.SplitDex <解包目录> [maxPoolIds]}
 *
 * 做三件事（失败不丢原 dex）：
 *   ① 调 {@code DexSplit.splitDirectory(解包目录, 临时目录, maxPoolIds)} 重排根部 classes*.dex；
 *   ② 旧的根部 classes*.dex 先挪进备份目录，新的连续 classes.dex/classes2.dex… 挪进解包目录；
 *   ③ 成功后删备份目录；中途失败则把旧 dex 恢复回去并清理临时目录。
 *
 * ⚠️ 不碰 assets/ 等子目录里的 dex；不原地重建（DexSplit 要求输出目录不同且为空）。
 */
public final class SplitDex {

    private static final String ROOT_DEX = "classes\\.dex|classes(?:[2-9]|[1-9][0-9]+)\\.dex";

    public static void main(String[] args) throws Exception {
        if (args.length < 2) {
            System.err.println("用法: SplitDex <解包目录> <maxPoolIds>");
            System.exit(2);
        }
        File dec = new File(args[0]);
        if (!dec.isDirectory()) {
            System.err.println("❌ 解包目录不存在: " + dec);
            System.exit(2);
        }
        int maxPool = Integer.parseInt(args[1]);
        File newDir = new File(dec.getParentFile(), dec.getName() + ".split-new");
        File oldDir = new File(dec.getParentFile(), dec.getName() + ".split-old");
        deleteRec(newDir);
        deleteRec(oldDir);

        long t0 = System.currentTimeMillis();
        DexSplit.Result r = DexSplit.splitDirectory(dec, newDir, maxPool);
        long t1 = System.currentTimeMillis();

        oldDir.mkdirs();
        boolean movedOld = false;
        try {
            for (File f : dec.listFiles()) {
                if (f.isFile() && f.getName().matches(ROOT_DEX)) {
                    Files.move(f.toPath(), new File(oldDir, f.getName()).toPath(),
                        StandardCopyOption.REPLACE_EXISTING);
                    movedOld = true;
                }
            }
            for (File f : r.getFiles()) {
                Files.move(f.toPath(), new File(dec, f.getName()).toPath(),
                    StandardCopyOption.REPLACE_EXISTING);
            }
        } catch (Exception e) {
            // 回滚：把旧 dex 挪回解包目录、删掉搬了一半的新 dex
            if (movedOld) {
                for (File f : oldDir.listFiles()) {
                    Files.move(f.toPath(), new File(dec, f.getName()).toPath(),
                        StandardCopyOption.REPLACE_EXISTING);
                }
            }
            for (File f : newDir.listFiles() == null ? new File[0] : newDir.listFiles()) {
                f.delete();
            }
            deleteRec(oldDir);
            throw e;
        }
        deleteRec(oldDir);
        deleteRec(newDir);

        System.out.println("  SplitDex: " + r.getTotalClasses() + " 类 → " + r.getFiles().size()
            + " 个 dex（耗时 " + (t1 - t0) + "ms + 搬移 " + (System.currentTimeMillis() - t1) + "ms）");
        for (DexSplit.Counts c : r.getCounts()) {
            System.out.println("    " + c.getName() + " classes=" + c.getClasses()
                + " maxPool=" + c.getMaxPool());
        }
    }

    private static void deleteRec(File f) throws IOException {
        if (!f.exists()) return;
        if (f.isDirectory()) {
            File[] kids = f.listFiles();
            if (kids != null) {
                for (File k : kids) deleteRec(k);
            }
        }
        Files.deleteIfExists(f.toPath());
    }
}
