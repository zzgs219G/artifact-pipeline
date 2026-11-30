/*
 * Driver.java — SigBlockReader 的宿主对拍驱动（测试用，不进 APK）。
 *
 * 用法: java Driver <apk路径>
 * 输出: 第一张证书 DER 的 SHA-256 十六进制（stdout）
 *
 * 它被 tests/test-sigblock-reader.sh 调用，与生产工具
 * scripts/guard/hash/extract-cert-fp.py 的输出逐字节对拍 ——
 * 同一份解析逻辑（SigBlockReader.java）在宿主上验证，不抄第二份。
 */
import com.nc.probe.SigBlockReader;

import java.io.File;
import java.nio.file.Files;
import java.security.MessageDigest;

public class Driver {
    public static void main(String[] args) throws Exception {
        if (args.length != 1) {
            System.err.println("用法: Driver <apk>");
            System.exit(2);
        }
        byte[] der = SigBlockReader.readFirstCertDer(args[0]);
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] d = md.digest(der);
        StringBuilder sb = new StringBuilder(64);
        for (int i = 0; i < d.length; i++) {
            sb.append(Character.forDigit((d[i] >> 4) & 0xF, 16));
            sb.append(Character.forDigit(d[i] & 0xF, 16));
        }
        System.out.println(sb);
        /* 顺手把 DER 长度打到 stderr —— 对拍失败时区分"内容错"还是"取错证书" */
        System.err.println("der_len=" + der.length);
    }
}