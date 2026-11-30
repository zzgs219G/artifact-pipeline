/*
 * SigBlockReader.java — APK Signing Block 证书 DER 提取（纯 stdlib，无 Android 依赖）。
 *
 * ==== 为什么单独一个类 ====
 * 探针（ProbeApp）要"自读 APK 证书指纹"，uncheck 的 IO 重定向保的是
 * Signing Block 里的证书 DER。这个解析逻辑：
 *   · 被 ProbeApp（运行期）调用；
 *   · 被宿主对拍测试（tests/test-sigblock-reader.sh）直接编译调用 ——
 *     与 scripts/guard/hash/extract-cert-fp.py 逐字节对拍。
 * 抽成无 android 依赖的独立类，两边共用同一份代码，避免"测试抄一份
 * 生产逻辑"（AGENTS.md §2.2：测试替生产保密）。
 *
 * ==== 它必须与 extract-cert-fp.py 语义一致 ====
 *   EOCD（尾部 comment_len 自洽的最后一个）
 *   → Signing Block（cd_off-16 处 magic "APK Sig Block 42"）
 *   → ID-value pairs 遍历，v3(0xf05368c0) 优先、退 v2(0x7109871a)
 *   → signer 五层长度前缀 → 第一张证书 DER
 *
 * ⚠️ 2026-11-28 实测踩过两个坑（都有对拍测试钉住）：
 *   ① ZIP 字段是【小端】；Java 的 readInt()/readLong() 是【大端】——
 *      用 readInt() 比 magic 常量永远不等（探针报 EOCD not found）。
 *      本类全部用 u32le/u64le/u16le 手工组装。
 *   ② 逐字节 seek 扫 EOCD 是 6 万次系统调用 —— 尾部整块读进内存再扫。
 */
package com.nc.probe;

import java.io.RandomAccessFile;

/* public：宿主对拍 Driver 在默认包调用它（测试单文件不进 APK，
 * build-probe.sh 只编 src 下 *.java，见其白名单注释）。 */
public final class SigBlockReader {

    private static final String MAGIC_STR = "APK Sig Block 42";
    private static final long V2_BLOCK_ID = 0x7109871AL;
    private static final long V3_BLOCK_ID = 0xF05368C0L;

    private SigBlockReader() {}

    /** 读 APK 里第一张签名证书的 DER（v3 优先）。失败抛 Exception（调用方兜底）。
     *  public：宿主对拍 Driver 调用（见 tests/test-sigblock-reader.sh）。 */
    public static byte[] readFirstCertDer(String apkPath) throws Exception {
        RandomAccessFile raf = new RandomAccessFile(apkPath, "r");
        try {
            long len = raf.length();
            long eocd = findEocd(raf, len);
            if (eocd < 0) throw new Exception("EOCD not found");

            raf.seek(eocd + 16);
            long cd = readU32(raf);
            if (cd == 0 || cd == 0xFFFFFFFFL || cd < 32 || cd > len) {
                throw new Exception("bad cd_off " + cd);
            }

            byte[] magic = new byte[16];
            raf.seek(cd - 16);
            raf.readFully(magic);
            if (!MAGIC_STR.equals(new String(magic, "US-ASCII"))) {
                throw new Exception("no signing block");
            }
            long sizeTotal = readU64At(raf, cd - 24);
            if (sizeTotal + 8 > cd) throw new Exception("bad block size");
            long blockStart = cd - 8 - sizeTotal;

            long pos = blockStart + 8;               /* 跳头部 size */
            long pairsEnd = cd - 24;
            long valueOff = -1, valueLen = 0;
            while (pos + 12 <= pairsEnd) {
                long plen = readU64At(raf, pos);
                long bid = readU32At(raf, pos + 8);
                if (plen < 4 || pos + 8 + plen > pairsEnd) break;
                if (bid == V2_BLOCK_ID || bid == V3_BLOCK_ID) {
                    valueOff = pos + 12;
                    valueLen = plen - 4;
                    if (bid == V3_BLOCK_ID) break;    /* v3 优先 */
                }
                pos += 8 + plen;
            }
            if (valueOff < 0) throw new Exception("no v2/v3 signer");

            byte[] v = readAt(raf, valueOff, (int) valueLen);
            /* 五层长度前缀，每层都从各自 buffer 的【0】开始（extract_cert_der
             * 的 read_len_prefixed 链就是每层 off=0；层间偏移不继承）。
             * ⚠️ 2026-11-28 实测踩过：抽类时图省事共享一个 adv 游标，
             *    第二层从上一层的位置接着读 → OOB。对拍测试当场抓住。 */
            byte[] signers = lengthPrefixed(v, 0);        /* signers 区 */
            byte[] signer = lengthPrefixed(signers, 0);   /* signer */
            byte[] sd = lengthPrefixed(signer, 0);        /* signed_data */
            byte[] digests = lengthPrefixed(sd, 0);       /* digests（长度用于定位 certs） */
            byte[] certsBlob = lengthPrefixed(sd, 4 + digests.length);
            byte[] cert = lengthPrefixed(certsBlob, 0);
            if (cert.length == 0) throw new Exception("empty cert");
            return cert;
        } finally {
            raf.close();
        }
    }

    /** 尾部整块扫描 EOCD（comment_len 自洽的最后一个），返回绝对偏移或 -1。 */
    private static long findEocd(RandomAccessFile raf, long len) throws Exception {
        int tailLen = (int) Math.min(len, 65557);
        byte[] tail = new byte[tailLen];
        raf.seek(len - tailLen);
        raf.readFully(tail);
        long base = len - tailLen;
        for (int i = tailLen - 22; i >= 0; i--) {
            if (u32le(tail, i) != 0x06054b50L) continue;      /* "PK\x05\x06" */
            int clen = u16le(tail, i + 20);
            if (base + i + 22 + clen == len) return base + i;
        }
        return -1;
    }

    /** 从 buf 的 [off] 处读一个 uint32-LE 长度前缀字段，返回其内容。 */
    private static byte[] lengthPrefixed(byte[] buf, long off) throws Exception {
        if (off + 4 > buf.length) throw new Exception("structure OOB");
        long n = u32le(buf, (int) off);
        off += 4;
        if (off + n > buf.length) throw new Exception("length OOB");
        byte[] out = new byte[(int) n];
        System.arraycopy(buf, (int) off, out, 0, (int) n);
        return out;
    }

    private static byte[] readAt(RandomAccessFile raf, long off, int n) throws Exception {
        byte[] b = new byte[n];
        raf.seek(off);
        raf.readFully(b);
        return b;
    }

    private static long readU32(RandomAccessFile raf) throws Exception {
        byte[] b = new byte[4];
        raf.readFully(b);
        return u32le(b, 0);
    }

    private static long readU64At(RandomAccessFile raf, long off) throws Exception {
        byte[] b = new byte[8];
        raf.seek(off);
        raf.readFully(b);
        return u64le(b);
    }

    private static long readU32At(RandomAccessFile raf, long off) throws Exception {
        byte[] b = new byte[4];
        raf.seek(off);
        raf.readFully(b);
        return u32le(b, 0);
    }

    private static int u16le(byte[] b, int o) {
        return (b[o] & 0xFF) | ((b[o + 1] & 0xFF) << 8);
    }

    private static long u32le(byte[] b, int o) {
        return (b[o] & 0xFFL) | ((b[o + 1] & 0xFFL) << 8)
             | ((b[o + 2] & 0xFFL) << 16) | ((b[o + 3] & 0xFFL) << 24);
    }

    private static long u64le(byte[] b) {
        /* 小端：b[0] 是最低字节 —— i 从 0 递增，高位在后面。
         * ⚠️ 2026-11-28 实测踩过：写成 `for i=7..0; v=(v<<8)|b[i]`
         *    （i 递减 + 先左移再或）= 大端拼法，读 size 字段得到巨大值
         *    → pairs_end 判定 immediately break，全链 silent 取错块。 */
        long v = 0;
        for (int i = 0; i < 8; i++) v |= (b[i] & 0xFFL) << (8 * i);
        return v;
    }
}