package com.nc.uncheck;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;

/**
 * 多进程共享 code_cache 文件的原子写工具（纯 java.io，宿主可编译/测试）。
 *
 * 背景（M6）：App 多进程冷启动会同时释放 payload.dex / origin.apk /
 * marker 等共享文件。旧实现直接 FileOutputStream 覆盖（或先 delete 再写），
 * 另一进程可能读到缺失/半截文件 → ZipException/DexFile 失败，甚至触发
 * guard 路 0 短路延时杀。这里统一改成：
 *   同目录唯一临时文件写完整 + fsync → rename(2) 原子替换目标。
 * 读者只会看到旧完整文件或新完整文件，不会看到半截。
 */
final class SigFixAtomic {
    private SigFixAtomic() {
    }

    /** 同目录唯一临时文件；写入失败时自动删除，不污染最终目标。 */
    static File extractToTemp(InputStream in, File dir) throws IOException {
        if (in == null) throw new IOException("input null");
        if (dir == null) throw new IOException("dir null");
        if (!dir.isDirectory() && !dir.mkdirs()) {
            throw new IOException("mkdirs failed: " + dir);
        }
        File tmp = File.createTempFile(".sigfix-", ".part", dir);
        boolean ok = false;
        try {
            FileOutputStream os = new FileOutputStream(tmp);
            try {
                byte[] buf = new byte[65536];
                int n;
                while ((n = in.read(buf)) > 0) {
                    os.write(buf, 0, n);
                }
                os.flush();
                try {
                    os.getFD().sync();
                } catch (Throwable ignored) {
                }
            } finally {
                os.close();
            }
            ok = true;
            return tmp;
        } finally {
            if (!ok && tmp.exists()) tmp.delete();
        }
    }

    /** 写小文件（marker 等）并原子替换目标。 */
    static void writeBytesAtomic(File dst, byte[] data, String prefix) throws IOException {
        if (dst == null || data == null) throw new IOException("writeBytesAtomic null");
        File dir = dst.getParentFile();
        if (dir == null) throw new IOException("no parent: " + dst);
        if (!dir.isDirectory() && !dir.mkdirs()) {
            throw new IOException("mkdirs failed: " + dir);
        }
        String pfx = (prefix != null && prefix.length() >= 3) ? prefix : ".sigfix-";
        File tmp = File.createTempFile(pfx, ".tmp", dir);
        try {
            FileOutputStream os = new FileOutputStream(tmp);
            try {
                os.write(data);
                os.flush();
                try {
                    os.getFD().sync();
                } catch (Throwable ignored) {
                }
            } finally {
                os.close();
            }
            atomicReplace(tmp, dst);
            tmp = null;
        } finally {
            if (tmp != null && tmp.exists()) tmp.delete();
        }
    }

    /** 原子复制（用于对齐 origin 元数据前先复制到唯一临时文件）。 */
    static File copyToTemp(File src, File dir) throws IOException {
        if (src == null || dir == null) throw new IOException("copyToTemp null");
        FileInputStream in = new FileInputStream(src);
        try {
            return extractToTemp(in, dir);
        } finally {
            try {
                in.close();
            } catch (Throwable ignored) {
            }
        }
    }

    /**
     * 用临时文件原子替换目标：rename(2) 直接替换目录项，不先删目标。
     * File.renameTo 在 POSIX/Android 上应替换已存在目标；若某实现拒绝覆盖，
     * 再反射调 android.system.Os.rename（API 21+）兜底，仍不先删目标。
     */
    static void atomicReplace(File tmp, File dst) throws IOException {
        if (tmp == null || dst == null) {
            throw new IOException("atomicReplace null");
        }
        if (tmp.renameTo(dst)) return;
        try {
            Class<?> osCls = Class.forName("android.system.Os");
            java.lang.reflect.Method rename = osCls.getMethod(
                    "rename", String.class, String.class);
            rename.invoke(null, tmp.getAbsolutePath(), dst.getAbsolutePath());
            return;
        } catch (Throwable t) {
            throw new IOException("atomicReplace failed: " + tmp + " -> " + dst, t);
        }
    }
}
