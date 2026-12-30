package com.nc.probe;

import android.content.Context;

import java.util.LinkedHashMap;

/**
 * ProbeEngine —— 23 项签名/完整性探针的统一调度入口。
 *
 * 说明：
 *   · 每项检查实现放在 SignChecks / EnvChecks / ProcessChecks，源码都是本项目
 *     自己写的干净 Java；ProbeResult 保存单项结果。
 *   · runAll 顺序执行 1..23 项；调用方需要并发可单独调 run(i, ...)。
 *   · 第 4/17 项依赖 manifest 里注册 ProbeIsolatedService（isolatedProcess=true），
 *     未注册时这两项会返回 NA，不影响其它项。
 */
public final class ProbeEngine {
    public static final int CHECK_COUNT = 23;

    public static final String[] TITLES = {
            "",
            "PackageManager",
            "IPackageManager 直连",
            "直接读 APK 文件",
            "隔离进程解析",
            "Key Attestation",
            "IO 重定向 / fd 完整性",
            "MANIFEST 摘要校验",
            "CREATOR 代理检测",
            "安装路径检测",
            "Application 类名校验",
            "AppComponentFactory 检测",
            "ClassLoader dex 来源",
            "签名公钥指纹",
            "自实现 Binder 事务取签名",
            "签名方案齐全度",
            "so 来源与完整性",
            "多进程状态一致性",
            "系统类身份自检",
            "归档解析",
            "私有副本签名解析",
            "多通道文件元数据交叉",
            "PMS 动态代理检测",
            "hidden API 政策探针"
    };

    private ProbeEngine() {
    }

    public static ProbeResult run(int index, Context ctx, String expectedFp,
                                  String expectedKeyFp) {
        String title = (index >= 1 && index <= CHECK_COUNT) ? TITLES[index] : "?";
        long t0 = System.nanoTime();
        ProbeResult r;
        try {
            switch (index) {
                case 1: r = SignChecks.run1(ctx, expectedFp, expectedKeyFp); break;
                case 2: r = ProcessChecks.run2(ctx, expectedFp, expectedKeyFp); break;
                case 3: r = SignChecks.run3(ctx, expectedFp, expectedKeyFp); break;
                case 4: r = ProcessChecks.run4(ctx, expectedFp, expectedKeyFp); break;
                case 5: r = ProcessChecks.run5(ctx, expectedFp, expectedKeyFp); break;
                case 6: r = EnvChecks.run6(ctx, expectedFp, expectedKeyFp); break;
                case 7: r = SignChecks.run7(ctx, expectedFp, expectedKeyFp); break;
                case 8: r = EnvChecks.run8(ctx, expectedFp, expectedKeyFp); break;
                case 9: r = EnvChecks.run9(ctx, expectedFp, expectedKeyFp); break;
                case 10: r = EnvChecks.run10(ctx, expectedFp, expectedKeyFp); break;
                case 11: r = EnvChecks.run11(ctx, expectedFp, expectedKeyFp); break;
                case 12: r = EnvChecks.run12(ctx, expectedFp, expectedKeyFp); break;
                case 13: r = SignChecks.run13(ctx, expectedFp, expectedKeyFp); break;
                case 14: r = ProcessChecks.run14(ctx, expectedFp, expectedKeyFp); break;
                case 15: r = SignChecks.run15(ctx, expectedFp, expectedKeyFp); break;
                case 16: r = EnvChecks.run16(ctx, expectedFp, expectedKeyFp); break;
                case 17: r = ProcessChecks.run17(ctx, expectedFp, expectedKeyFp); break;
                case 18: r = ProcessChecks.run18(ctx, expectedFp, expectedKeyFp); break;
                case 19: r = SignChecks.run19(ctx, expectedFp, expectedKeyFp); break;
                case 20: r = SignChecks.run20(ctx, expectedFp, expectedKeyFp); break;
                case 21: r = EnvChecks.run21(ctx, expectedFp, expectedKeyFp); break;
                case 22: r = EnvChecks.run22(ctx, expectedFp, expectedKeyFp); break;
                case 23: r = EnvChecks.run23(ctx, expectedFp, expectedKeyFp); break;
                default:
                    r = new ProbeResult(title).status(ProbeUtil.ERR)
                            .detail("未知检查编号: " + index);
            }
        } catch (Throwable th) {
            r = new ProbeResult(title).status(ProbeUtil.ERR)
                    .detail(th.getClass().getSimpleName() + ": " + th.getMessage());
        }
        if (r == null) {
            r = new ProbeResult(title).status(ProbeUtil.ERR).detail("未实现");
        }
        if (r.title == null || r.title.isEmpty()) r.title = title;
        r.ms = Math.max(0, (System.nanoTime() - t0) / 1000000L);
        return r;
    }

    public static ProbeResult[] runAll(Context ctx, String expectedFp,
                                       String expectedKeyFp) {
        ProbeResult[] out = new ProbeResult[CHECK_COUNT + 1];
        for (int i = 1; i <= CHECK_COUNT; i++) {
            out[i] = run(i, ctx, expectedFp, expectedKeyFp);
        }
        return out;
    }

    public static LinkedHashMap<String, Object> report(Context ctx, String expectedFp,
                                                       String expectedKeyFp) {
        ProbeResult[] all = runAll(ctx, expectedFp, expectedKeyFp);
        Statistical stat = summarize(all);
        LinkedHashMap<String, Object> out = new LinkedHashMap<>();
        out.put("counts", stat.toMap());
        out.put("results", all);
        return out;
    }

    public static final class Statistical {
        public int ok;
        public int mismatch;
        public int na;
        public int err;

        public int total() {
            return ok + mismatch + na + err;
        }

        public LinkedHashMap<String, Object> toMap() {
            LinkedHashMap<String, Object> m = new LinkedHashMap<>();
            m.put("ok", ok);
            m.put("mismatch", mismatch);
            m.put("na", na);
            m.put("err", err);
            return m;
        }
    }

    public static Statistical summarize(ProbeResult[] all) {
        Statistical s = new Statistical();
        for (int i = 1; i < all.length; i++) {
            ProbeResult r = all[i];
            if (r == null) continue;
            if (ProbeUtil.OK.equals(r.status)) s.ok++;
            else if (ProbeUtil.MISMATCH.equals(r.status)) s.mismatch++;
            else if (ProbeUtil.NA.equals(r.status)) s.na++;
            else s.err++;
        }
        return s;
    }
}
