#!/usr/bin/env python3
"""test-probe-stability.py — 探针分发稳定性回归（源码接线断言 + 自变异）

钉住 2027-01-01 这轮稳定性修复，防止以后回退：
  · #22 字段反射失败不能静默当正常：asBinder() 兜底；全跳过必须 NA
  · #10 LoadedApk 反射失败必须 NA，不能误报 MISMATCH；库基类不误杀
  · #11 清单 AppComponentFactory 与运行时 mAppComponentFactory 对不上要报异常
  · #12 只放行本包安装目录下的 base/split，不能放行任意路径 base.apk
  · #23 Parcel 字段异常参与判定，不再只看 CREATOR
  · #3 流式 SHA-256 对比，不再把整个 APK 读进内存；对比不可用记 NA
  · #7 支持 SHA-1/SHA-256/SHA-384/SHA-512/MD5 与 MANIFEST 折行
  · #4/#17 隔离服务超时 4s → 8s
  · build-probe-apk.sh 不再把 android.jar/aapt2/zipalign 写死在 $HOME

用法: python3 scripts/guard/probe/tests/test-probe-stability.py [--self-mutation]
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PROBE = os.path.dirname(HERE)
SRC = os.path.join(PROBE, "src", "com", "nc", "probe")


def read(name):
    with open(os.path.join(SRC, name), encoding="utf-8") as f:
        return f.read()


def build_checks(texts):
    env = texts["EnvChecks.java"]
    sign = texts["SignChecks.java"]
    util = texts["ProbeUtil.java"]
    proc = texts["ProcessChecks.java"]
    build = texts["build-probe-apk.sh"]
    return [
        ("#22 asBinder 兜底", "asBinder() 返回" in env and "isNativeBinder" in env),
        ("#22 全跳过返回 NA", "normal == 0" in env and "ProbeUtil.NA" in env
         and "PMS 动态代理无法判定" in env),
        ("#10 LoadedApk 反射失败返回 NA", "loadedChecked" in env
         and "反射不可用（不据此判异常）" in env and "status = ProbeUtil.NA" in env),
        ("#10 已知库基类白名单", "private static boolean isKnownLibraryAppClass(String name)" in env
         and "|| isKnownLibraryAppClass(actual)" in env
         and '"androidx."' in env and '"io.flutter."' in env),
        ("#11 运行时 mAppComponentFactory 校验", "mAppComponentFactory" in env
         and "清单与运行时 AppComponentFactory 不一致" in env),
        ("#12 只放行本包安装目录 base/split",
         "boolean inOwnApkDir = !apkDir.isEmpty()" in env
         and "|| inOwnApkDir" in env
         and "只放行本包安装目录" in env
         and '|| p.endsWith("/base.apk")' not in env),
        ("#23 Parcel 字段异常参与判定", "boolean c4Bad = false;" in env
         and "c4Bad = fs.length != 2;" in env
         and "(c4Bad ? 1 : 0)" in env and "1/3 路命中" not in env),
        ("#3 流式 SHA-256 对比",
         "StreamDigest viaProc = digestViaSubprocess(path);" in sign
         and "StreamDigest viaSelf = digestSelf(path);" in sign
         and "private static StreamDigest digestViaSubprocess(String path)" in sign
         and "ioUntested" in sign
         and "readBytesViaSubprocess" not in sign),
        ("#3 IO 对比不可用返回 NA", "if (ok && ioUntested)" in sign),
        ("#7 多摘要算法", "public static List<String> v1ManifestBadNames(String apkPath)" in util
         and '"SHA-512"' in util and '"SHA-1"' in util
         and "private static String digestEntry(" in util),
        ("#7 MANIFEST 折行处理",
         "private static List<String> unfoldLines(String text)" in util
         and "for (String line : unfoldLines(text))" in util),
        ("#4/#17 隔离服务超时 8s", "conn.await(8000L)" in proc
         and "conn.await(4000L)" not in proc),
        ("构建脚本不写死工具路径", "ANDROID_HOME" in build
         and "PROBE_AAPT2" in build and "command -v aapt2" in build
         and 'AAPT2="${PROBE_AAPT2:-$HOME' not in build),
    ]


def load_texts():
    return {
        "EnvChecks.java": read("EnvChecks.java"),
        "SignChecks.java": read("SignChecks.java"),
        "ProbeUtil.java": read("ProbeUtil.java"),
        "ProcessChecks.java": read("ProcessChecks.java"),
        "build-probe-apk.sh": open(os.path.join(PROBE, "build-probe-apk.sh"),
                                   encoding="utf-8").read(),
    }


def main():
    texts = load_texts()
    checks = build_checks(texts)
    if "--self-mutation" in sys.argv:
        print("=== 反向验证：删掉任一修复点必须让断言变红 ===")
        # 每个用例只变异一个关键 token，确认对应断言会失败。
        muts = [
            ("#22 asBinder 兜底", "EnvChecks.java", "asBinder() 返回"),
            ("#22 全跳过返回 NA", "EnvChecks.java", "normal == 0"),
            ("#10 LoadedApk 反射失败返回 NA", "EnvChecks.java", "status = ProbeUtil.NA"),
            ("#10 已知库基类白名单", "EnvChecks.java", "isKnownLibraryAppClass"),
            ("#11 运行时 mAppComponentFactory 校验", "EnvChecks.java", "mAppComponentFactory"),
            ("#12 只放行本包安装目录 base/split", "EnvChecks.java", "inOwnApkDir"),
            ("#23 Parcel 字段异常参与判定", "EnvChecks.java", "c4Bad"),
            ("#3 流式 SHA-256 对比", "SignChecks.java", "digestViaSubprocess"),
            ("#3 IO 对比不可用返回 NA", "SignChecks.java", "if (ok && ioUntested)"),
            ("#7 多摘要算法", "ProbeUtil.java", "v1ManifestBadNames"),
            ("#7 MANIFEST 折行处理", "ProbeUtil.java", "unfoldLines"),
            ("#4/#17 隔离服务超时 8s", "ProcessChecks.java", "conn.await(8000L)"),
            ("构建脚本不写死工具路径", "build-probe-apk.sh", "PROBE_AAPT2"),
        ]
        bad = 0
        for name, fname, needle in muts:
            mutated = dict(texts)
            if needle not in mutated[fname]:
                print("  ❌ 变异未命中生产代码: " + name)
                bad += 1
                continue
            mutated[fname] = mutated[fname].replace(needle, "__MUTATED__", 1)
            results = dict((n, ok) for n, ok in build_checks(mutated))
            red = not results.get(name, True)
            print(("  ✅ " if red else "  ❌ ") + "变异[" + name + "] → "
                  + ("变红" if red else "假绿！"))
            if not red:
                bad += 1
        if bad:
            sys.exit(1)
        print("✅ test-probe-stability.py 自变异通过")
        return

    print("[源码稳定性接线断言]")
    bad = 0
    for name, ok in checks:
        print(("  ✅ " if ok else "  ❌ ") + name)
        if not ok:
            bad += 1
    if bad:
        sys.exit(1)
    print("✅ test-probe-stability.py 全部通过")


if __name__ == "__main__":
    main()
