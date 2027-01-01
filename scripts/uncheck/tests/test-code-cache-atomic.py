#!/usr/bin/env python3
"""test-code-cache-atomic.py — M6 多进程 code_cache 原子写回归

覆盖：
  ① 宿主编译并运行生产 `SigFixAtomic.java`：
     - 写临时文件 + 原子 rename 覆盖已存在（含只读目标）；
     - 中途读失败时清理临时文件，不污染目录；
     - 并发写/读压力：读者永远读到完整旧内容或完整新内容（无半截/缺失）；
     - copyToTemp / 缺失临时文件失败时目标保持原样。
  ② SigFix.java 写入路径接线：payload dex / origin / marker / manifest 重建 /
     Signing Block 注入全部走唯一临时文件 + SigFixAtomic，不再先删目标或用
     固定 .old/.sb 中转。
  ③ 产物：boot.dex 含 SigFixAtomic，payload.dex 不含引导器组。
  ④ --self-mutation：改成直接覆盖目标必须让并发测试变红。

用法: python3 scripts/uncheck/tests/test-code-cache-atomic.py
"""
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
SRC_DIR = os.path.join(ROOT, "scripts", "uncheck", "payload", "src", "com", "nc", "uncheck")
ATOMIC_JAVA = os.path.join(SRC_DIR, "SigFixAtomic.java")
SIGFIX_JAVA = os.path.join(SRC_DIR, "SigFix.java")
PAYLOAD = os.path.join(ROOT, "scripts", "uncheck", "payload")

HARNESS_JAVA = r"""
package com.nc.uncheck;
import java.io.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;

public class Harness {
    static void ck(boolean cond, String msg) {
        if (!cond) { System.err.println("FAIL: " + msg); fail++; }
    }
    static int fail = 0;

    static byte[] readAll(File f) throws IOException {
        FileInputStream in = new FileInputStream(f);
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] b = new byte[65536];
            int n;
            while ((n = in.read(b)) > 0) bos.write(b, 0, n);
            return bos.toByteArray();
        } finally { in.close(); }
    }
    static byte[] fill(int n, int v) {
        byte[] b = new byte[n];
        Arrays.fill(b, (byte) v);
        return b;
    }
    static boolean uniform(byte[] b, int n) {
        if (b.length != n) return false;
        if (n == 0) return true;
        for (int i = 1; i < n; i++) if (b[i] != b[0]) return false;
        return true;
    }

    public static void main(String[] args) throws Exception {
        File dir = new File(args[0]);
        dir.mkdirs();

        // 1) 覆盖已存在的只读文件
        File dst = new File(dir, "marker.bin");
        try (FileOutputStream o = new FileOutputStream(dst)) { o.write("old".getBytes()); }
        dst.setReadOnly();
        SigFixAtomic.writeBytesAtomic(dst, "new-content".getBytes(), ".sigfix-mk-");
        ck(new String(readAll(dst), "UTF-8").equals("new-content"), "replace read-only target");
        ck(!new File(dir, "marker.bin.tmp").exists(), "no leftover temp");

        // 2) extractToTemp 中途失败清理临时文件
        final int before = dir.list().length;
        InputStream bad = new InputStream() {
            int n = 0;
            public int read() throws IOException {
                if (n++ < 100) return 65;
                throw new IOException("boom");
            }
        };
        boolean threw = false;
        try { SigFixAtomic.extractToTemp(bad, dir); } catch (IOException e) { threw = true; }
        ck(threw, "extract failure throws");
        ck(dir.list().length == before, "failed extract cleans temp");
        ck(!new File(dir, "x").exists(), "sanity");

        // 3) extractToTemp + atomicReplace 正常路径
        ByteArrayInputStream good = new ByteArrayInputStream(fill(100000, 7));
        File tmp = SigFixAtomic.extractToTemp(good, dir);
        ck(tmp.isFile() && readAll(tmp).length == 100000, "extract temp complete");
        File dst2 = new File(dir, "payload.dex");
        try (FileOutputStream o = new FileOutputStream(dst2)) { o.write("stale".getBytes()); }
        SigFixAtomic.atomicReplace(tmp, dst2);
        byte[] r2 = readAll(dst2);
        ck(r2.length == 100000 && uniform(r2, 100000) && r2[0] == 7, "atomic replace payload");
        ck(!tmp.exists(), "temp renamed away");

        // 4) copyToTemp 保留原文件
        File copied = SigFixAtomic.copyToTemp(dst2, dir);
        ck(copied.length() == dst2.length() && readAll(copied).length == 100000, "copyToTemp");
        copied.delete();

        // 5) 缺失 tmp 时 atomicReplace 抛错且目标不变
        File missing = new File(dir, "no-such.tmp");
        boolean threw2 = false;
        try { SigFixAtomic.atomicReplace(missing, dst2); } catch (IOException e) { threw2 = true; }
        ck(threw2, "missing temp throws");
        ck(dst2.length() == 100000, "target intact after failed replace");

        // 6) 并发写/读：目标永远完整（全 A 或全 B，不能半截/缺失）
        final int N = 256 * 1024;
        final File shared = new File(dir, "origin.apk");
        SigFixAtomic.writeBytesAtomic(shared, fill(N, 'A'), ".sigfix-t-");
        final AtomicBoolean stop = new AtomicBoolean(false);
        final AtomicInteger badReads = new AtomicInteger();
        final AtomicInteger reads = new AtomicInteger();
        final AtomicInteger writes = new AtomicInteger();
        int nReaders = 3, nWriters = 2;
        Thread[] readers = new Thread[nReaders];
        for (int i = 0; i < nReaders; i++) {
            readers[i] = new Thread(new Runnable() {
                public void run() {
                    while (!stop.get()) {
                        try {
                            byte[] b = readAll(shared);
                            if (!(b.length == N && uniform(b, N)
                                  && (b[0] == 'A' || b[0] == 'B'))) {
                                badReads.incrementAndGet();
                            }
                        } catch (Throwable t) {
                            badReads.incrementAndGet();
                        }
                        reads.incrementAndGet();
                    }
                }
            });
            readers[i].start();
        }
        Thread[] writers = new Thread[nWriters];
        for (int i = 0; i < nWriters; i++) {
            final int id = i;
            writers[i] = new Thread(new Runnable() {
                public void run() {
                    byte[] a = fill(N, 'A');
                    byte[] b = fill(N, 'B');
                    for (int k = 0; k < 40; k++) {
                        try {
                            SigFixAtomic.writeBytesAtomic(shared,
                                    ((k + id) % 2 == 0) ? a : b, ".sigfix-c-");
                            writes.incrementAndGet();
                        } catch (Throwable t) {
                            badReads.incrementAndGet();
                        }
                    }
                }
            });
            writers[i].start();
        }
        for (Thread w : writers) w.join();
        stop.set(true);
        for (Thread r : readers) r.join();
        ck(badReads.get() == 0, "concurrent readers saw only complete files (bad="
                + badReads.get() + ", reads=" + reads.get() + ", writes=" + writes.get() + ")");
        ck(reads.get() > 0 && writes.get() == 80, "concurrency actually ran");

        if (fail > 0) { System.exit(1); }
        System.out.println("atomic checks OK (reads=" + reads.get() + ", writes=" + writes.get() + ")");
    }
}
"""


def javac_bin():
    for c in ("javac",):
        p = shutil.which(c)
        if p:
            return p
    raise RuntimeError("javac not found")


def run_atomic(atomic_override=None):
    with tempfile.TemporaryDirectory(prefix="m6-atomic-") as w:
        src = atomic_override or ATOMIC_JAVA
        shutil.copy(src, os.path.join(w, "SigFixAtomic.java"))
        open(os.path.join(w, "Harness.java"), "w").write(HARNESS_JAVA)
        outdir = os.path.join(w, "classes")
        os.makedirs(outdir)
        r = subprocess.run([javac_bin(), "-encoding", "UTF-8", "-d", outdir,
                            os.path.join(w, "SigFixAtomic.java"),
                            os.path.join(w, "Harness.java")],
                           capture_output=True, text=True)
        if r.returncode != 0:
            return False, "javac failed:\n" + r.stderr
        data_dir = os.path.join(w, "data")
        os.makedirs(data_dir)
        java = shutil.which("java") or "java"
        p = subprocess.run([java, "-cp", outdir, "com.nc.uncheck.Harness", data_dir],
                           capture_output=True, text=True, timeout=60)
        return p.returncode == 0, p.stdout + p.stderr


def main():
    if "--self-mutation" in sys.argv:
        print("=== 反向验证：改成非原子直接覆盖必须让并发测试变红 ===")
        src = open(ATOMIC_JAVA, encoding="utf-8").read()
        old = '''            FileOutputStream os = new FileOutputStream(tmp);
            try {
                os.write(data);'''
        mut = '''            FileOutputStream os = new FileOutputStream(dst);
            try {
                os.write(data);'''
        if old not in src:
            print("  ❌ 变异未命中生产代码")
            sys.exit(1)
        code = src.replace(old, mut, 1)
        with tempfile.TemporaryDirectory(prefix="m6-mut-") as mw:
            mp = os.path.join(mw, "SigFixAtomic.java")
            open(mp, "w").write(code)
            ok, detail = run_atomic(mp)
            red = not ok
            print(f"  {'✅' if red else '❌'} 变异[writeBytesAtomic 直接写目标] → {'变红' if red else '假绿！'}")
            if not red:
                sys.exit(1)
        print("✅ 原子写反向验证通过")
        return

    print("[① 宿主行为测试：SigFixAtomic.java]")
    ok, detail = run_atomic()
    print(("  ✅ " if ok else "  ❌ ") + detail.strip().replace("\n", " | "))
    if not ok:
        sys.exit(1)

    print("[② 源码/产物断言]")
    sf = open(SIGFIX_JAVA, encoding="utf-8").read()
    bs = open(os.path.join(PAYLOAD, "build.sh"), encoding="utf-8").read()
    at = open(ATOMIC_JAVA, encoding="utf-8").read()
    checks = [
        ("SigFixAtomic 纯 java.io（不 import android）",
         "import android." not in at and "android.system.Os" in at),
        ("SigFix 调用 SigFixAtomic.extractToTemp",
         "SigFixAtomic.extractToTemp(in, dir)" in sf),
        ("SigFix 调用 SigFixAtomic.atomicReplace",
         "SigFixAtomic.atomicReplace(tmp, dst)" in sf),
        ("SigFix marker 原子写走 writeBytesAtomic",
         "SigFixAtomic.writeBytesAtomic(mark," in sf),
        ("SigFix 对齐 origin 走 copyToTemp + 原子替换",
         "SigFixAtomic.copyToTemp(rep, rep.getParentFile())" in sf),
        ("payload dex 不再先 delete 旧文件",
         "dexOut.delete()" not in sf and "extractAsset(ctx, PAYLOAD_ASSET, dexOut);" in sf),
        ("origin 释放不再先 delete 旧文件",
         "rep.delete()" not in sf and "extractAssetToTemp(ctx, ORIGIN_ASSET, rep.getParentFile())" in sf),
        ("Signing Block 注入不再先 delete zip、用唯一临时文件",
         "zip.delete()" not in sf and 'File.createTempFile(".sigfix-sb-"' in sf
         and "atomicReplace(tmp, zip);" in sf),
        ("origin manifest 重建不再用固定 .old 中转",
         "sigfix-origin.old" not in sf and 'File.createTempFile(".sigfix-m0-"' in sf
         and "rebuildZipWithManifest(target, tmp, repl);" in sf),
        ("extractAsset 先对临时文件 setReadOnly 再原子替换",
         "tmp.setReadOnly();" in sf and "atomicReplace(tmp, out);" in sf),
        ("build.sh 引导器组含 SigFixAtomic 且不进 payload",
         "SigFixAtomic.class" in bs
         and bs.count("SigFixAtomic.class|SigFixAtomic\\$*") >= 2),
    ]
    failed = 0
    for name, cond in checks:
        print(f"  {'✅' if cond else '❌'} {name}")
        if not cond:
            failed += 1

    # 产物 DEX 断言
    sys.path.insert(0, os.path.join(ROOT, "tools/Dex2C"))
    from androguard.core.bytecodes.dvm import DalvikVMFormat
    boot = {c.get_name() for c in DalvikVMFormat(
        open(os.path.join(PAYLOAD, "boot.dex"), "rb").read()).get_classes()}
    payload = {c.get_name() for c in DalvikVMFormat(
        open(os.path.join(PAYLOAD, "payload.dex"), "rb").read()).get_classes()}
    checks2 = [
        ("boot.dex 含 SigFixAtomic", "Lcom/nc/uncheck/SigFixAtomic;" in boot),
        ("payload.dex 不含 SigFixAtomic", "Lcom/nc/uncheck/SigFixAtomic;" not in payload),
        ("build.sh 引导器组含 SigFixAtomic", "SigFixAtomic.class" in open(
            os.path.join(PAYLOAD, "build.sh"), encoding="utf-8").read()),
    ]
    for name, cond in checks2:
        print(f"  {'✅' if cond else '❌'} {name}")
        if not cond:
            failed += 1
    if failed:
        sys.exit(1)
    print("✅ test-code-cache-atomic.py 全部通过")


if __name__ == "__main__":
    main()
