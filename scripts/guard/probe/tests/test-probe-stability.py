#!/usr/bin/env python3
"""test-probe-stability.py — 探针分发稳定性回归（源码接线断言 + 自变异）

钉住 2027-01-01/02 这轮稳定性修复，防止以后回退：
  · #22 A/B 主通道全跳过必须 NA；asBinder() 兜底；C 路正常不能绕过 NA
  · #10 已检测到 coreOk 异常必须先报 MISMATCH；仅反射失败才 NA；库基类不误杀
  · #11 运行时 ACF 取不到返回 NA；黑名单只匹配具体工具特征
  · #12 只放行本包安装目录下的 base/split；隐藏 API 失败归 NA
  · #23 Parcel 不再硬编码字段数，只查关键字段；setHiddenApiExemptions 不产生清空副作用
  · #3 流式 SHA-256 对比；对比不可用返回 NA；子进程 stderr 排空
  · #7 支持多摘要算法与 MANIFEST 折行；读取失败 ERR；缺失条目计异常
  · #5 Software 证明归 NA（设备不支持不是篡改）；唯一 alias 防并发冲突
  · #15 v1 可选、至少 v2/v3；v1 叶子证书指纹匹配
  · #16 匿名 W+X（JIT/V8）不直接判可疑
  · #4 隔离进程解析失败归 NA
  · #4/#17 隔离服务超时 4s → 8s
  · build-probe-apk.sh 从 ANDROID_HOME/SDK_ROOT/PATH 查找工具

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
    attest = texts["AttestVerify.java"]
    jar = texts["ProbeJarVerify.java"]
    build = texts["build-probe-apk.sh"]
    build_dex = texts["build-probe.sh"]
    return [
        ("#22 asBinder 兜底", "asBinder() 返回" in env and "isNativeBinder" in env),
        ("#22 A/B 主通道全跳过 NA",
         "pmsNormal == 0" in env and "pmsNormal++" in env
         and "PMS 动态代理无法判定" in env),
        ("#10 先报核心 MISMATCH 再 NA",
         "if (!coreOk)" in env and "status = ProbeUtil.MISMATCH" in env
         and "else if (!loadedChecked)" in env),
        ("#10 已知库基类白名单", "private static boolean isKnownLibraryAppClass(String name)" in env
         and "|| isKnownLibraryAppClass(actual)" in env
         and '"androidx."' in env and '"io.flutter."' in env),
        ("#11 运行时 ACF 取不到返回 NA",
         "mAppComponentFactory" in env and "运行时 AppComponentFactory 未验证（NA）" in env
         and "else if (runtimeName == null)" in env),
        ("#11 HiddenApiBypass 读运行时 ACF",
         "org.lsposed.hiddenapibypass.HiddenApiBypass" in env
         and "getInstanceFields(loadedApk.getClass())" in env),
        ("#11 多信号 ACF/重打包检测",
         "private static final String[] ACF_STUB_CLASSES =" in env
         and "LSPAppComponentFactoryStub" in env
         and "npatch/config.json" in env and "metadata 含重打包键" in env
         and "libnpatch" in env and "sourceDir 指向缓存/重打包路径" in env),
        ("#12 只放行本包安装目录 base/split",
         "boolean inOwnApkDir = !apkDir.isEmpty()" in env
         and "|| inOwnApkDir" in env
         and "只放行本包安装目录" in env
         and '|| p.endsWith("/base.apk")' not in env),
        ("#12 隐藏 API 失败归 NA", "隐藏 API 不可用：" in env),
        ("#23 不硬编码 Parcel 字段数",
         "boolean c4Bad = false;" in env and "boolean hasStringCreator = false;" in env
         and "c4Bad = !hasStringCreator;" in env
         and "mNativePtr 未暴露" in env and "fs.length != 2" not in env),
        ("#23 不产生清空豁免副作用",
         'vm.getDeclaredMethod("getHiddenApiExemptions")' in env
         and "setHiddenApiExemptions(new String[0])" not in env),
        ("#3 流式 SHA-256 对比",
         "StreamDigest viaProc = digestViaSubprocess(path);" in sign
         and "StreamDigest viaSelf = digestSelf(path);" in sign
         and "private static StreamDigest digestViaSubprocess(String path)" in sign
         and "ioUntested" in sign
         and "readBytesViaSubprocess" not in sign),
        ("#3 IO 对比不可用返回 NA", "if (ok && ioUntested)" in sign),
        ("#3 子进程 stderr 排空", "nc-probe-stderr" in sign),
        ("#7 多摘要算法", "public static List<String> v1ManifestBadNames(String apkPath)" in util
         and '"SHA-512"' in util and '"SHA-1"' in util
         and "private static String digestEntry(" in util),
        ("#7 MANIFEST 折行处理",
         "private static List<String> unfoldLines(String text)" in util
         and "for (String line : unfoldLines(text))" in util
         and "\\\\r\\\\n|\\\\n|\\\\r" in util),
        ("#7 读取失败/缺条目计异常", "return new int[]{-1, 0};" in util
         and "MANIFEST 引用了条目但 APK 里已删除" in util),
        ("#5 Software 证明归 NA", "software attestation unsupported" in attest
         and "ST_NA" in attest),
        ("#15 v1 可选、至少 v2/v3", "boolean strongOk = hasV2 || hasV3;" in sign
         and "boolean v1Ok = !v1Present || jar.ok;" in sign),
        ("#15 只认叶子证书", "Certificate leaf = certs[0];" in jar
         and "ex.equals(fp)" in jar),
        ("#16 匿名 W+X 不判可疑", "!isMemfd && !path.isEmpty()" in env),
        ("#4 隔离进程解析失败归 NA", "隔离进程未解析出证书" in proc),
        ("#2 空期望值返回 NA", "未提供期望指纹，无法判定是否一致" in proc),
        ("#4/#17 隔离服务超时 8s", "conn.await(8000L)" in proc
         and "conn.await(4000L)" not in proc),
        ("构建脚本不写死工具路径", "ANDROID_HOME" in build
         and "PROBE_AAPT2" in build and "command -v aapt2" in build
         and 'AAPT2="${PROBE_AAPT2:-$HOME' not in build
         and 'build-tools/*/apksigner' in build),
        ("stub 编译期隔离（不进 dex）",
         'javac -nowarn -d "$WORK/stub-classes"' in build
         and 'javac -nowarn -d "$WORK/stub-classes"' in build_dex
         and 'find "$_HERE/stubs"' in build and 'find "$_HERE/stubs"' in build_dex),
    ]


def load_texts():
    return {
        "EnvChecks.java": read("EnvChecks.java"),
        "SignChecks.java": read("SignChecks.java"),
        "ProbeUtil.java": read("ProbeUtil.java"),
        "ProcessChecks.java": read("ProcessChecks.java"),
        "AttestVerify.java": read("AttestVerify.java"),
        "ProbeJarVerify.java": read("ProbeJarVerify.java"),
        "build-probe-apk.sh": open(os.path.join(PROBE, "build-probe-apk.sh"),
                                   encoding="utf-8").read(),
        "build-probe.sh": open(os.path.join(PROBE, "build-probe.sh"),
                               encoding="utf-8").read(),
    }


def main():
    texts = load_texts()
    checks = build_checks(texts)
    if "--self-mutation" in sys.argv:
        print("=== 反向验证：删掉任一修复点必须让断言变红 ===")
        muts = [
            ("#22 asBinder 兜底", "EnvChecks.java", "asBinder() 返回"),
            ("#22 A/B 主通道全跳过 NA", "EnvChecks.java", "pmsNormal == 0"),
            ("#10 先报核心 MISMATCH 再 NA", "EnvChecks.java", "if (!coreOk)"),
            ("#10 已知库基类白名单", "EnvChecks.java", "isKnownLibraryAppClass"),
            ("#11 运行时 ACF 取不到返回 NA", "EnvChecks.java", "else if (runtimeName == null)"),
            ("#11 HiddenApiBypass 读运行时 ACF", "EnvChecks.java", "getInstanceFields(loadedApk.getClass())"),
            ("#11 多信号 ACF/重打包检测", "EnvChecks.java", "private static final String[] ACF_STUB_CLASSES ="),
            ("#12 只放行本包安装目录 base/split", "EnvChecks.java", "inOwnApkDir"),
            ("#12 隐藏 API 失败归 NA", "EnvChecks.java", "隐藏 API 不可用："),
            ("#23 不硬编码 Parcel 字段数", "EnvChecks.java", "boolean hasStringCreator = false;"),
            ("#23 不产生清空豁免副作用", "EnvChecks.java", 'vm.getDeclaredMethod("getHiddenApiExemptions")'),
            ("#3 流式 SHA-256 对比", "SignChecks.java", "digestViaSubprocess"),
            ("#3 IO 对比不可用返回 NA", "SignChecks.java", "if (ok && ioUntested)"),
            ("#3 子进程 stderr 排空", "SignChecks.java", "nc-probe-stderr"),
            ("#7 多摘要算法", "ProbeUtil.java", "v1ManifestBadNames"),
            ("#7 MANIFEST 折行处理", "ProbeUtil.java", "unfoldLines"),
            ("#7 读取失败/缺条目计异常", "ProbeUtil.java", "return new int[]{-1, 0};"),
            ("#5 Software 证明归 NA", "AttestVerify.java", "software attestation unsupported"),
            ("#15 v1 可选、至少 v2/v3", "SignChecks.java", "boolean strongOk = hasV2 || hasV3;"),
            ("#15 只认叶子证书", "ProbeJarVerify.java", "Certificate leaf = certs[0];"),
            ("#16 匿名 W+X 不判可疑", "EnvChecks.java", "!isMemfd && !path.isEmpty()"),
            ("#4 隔离进程解析失败归 NA", "ProcessChecks.java", "隔离进程未解析出证书"),
            ("#2 空期望值返回 NA", "ProcessChecks.java", "未提供期望指纹，无法判定是否一致"),
            ("#4/#17 隔离服务超时 8s", "ProcessChecks.java", "conn.await(8000L)"),
            ("构建脚本不写死工具路径", "build-probe-apk.sh", "PROBE_AAPT2"),
            ("stub 编译期隔离（不进 dex）", "build-probe-apk.sh", 'javac -nowarn -d "$WORK/stub-classes"'),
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
