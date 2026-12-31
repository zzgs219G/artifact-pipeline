#!/usr/bin/env python3
"""test-sigfix-sdone.py — 去校验不得「半生效却标完成、永不重试」

背景（2026-12-31 审查 F-P1-3）：
  旧 SigFix.boot 先装 native 再调 SigFixImpl.install（void，内部失败全
  catch 吞掉），只要没抛异常外层就 sDone=true，后续注入点直接 return。
  一旦 Java hook 只成功一半或 native 失败，App 会出现「PM 报真实新签名、
  文件读 origin 证书」跨源不一致，自检失败可能自杀闪退。

判据：
  ① SigFixImpl.install 返回 boolean，只有 ActivityThread + 已有 PM 两个
     hook 都成功才返回 true；任何失败路径 return false。
  ② SigFix.boot 返回 boolean：native 未就绪直接 false；Java install
     返回 false 时 boot 返回 false。
  ③ SigFix.install 仅在 boot()==true 时置 sDone=true；隔离进程仅 memfd
     成功才置 sDone。
  ④ 已提交产物 boot.dex / payload.dex 确实由新源码编出（含新日志字符串）。

用法: python3 scripts/uncheck/tests/test-sigfix-sdone.py
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
PAYLOAD = os.path.join(ROOT, "scripts", "uncheck", "payload")
SF = os.path.join(PAYLOAD, "src/com/nc/uncheck/SigFix.java")
SI = os.path.join(PAYLOAD, "src/com/nc/uncheck/SigFixImpl.java")

passed, failed = [], []


def chk(name, cond, detail=""):
    (passed if cond else failed).append(name)
    print(f"  {'✅' if cond else '❌'} {name}" + (f"  {detail}" if detail and not cond else ""))


def main():
    sf = open(SF, encoding="utf-8").read()
    si = open(SI, encoding="utf-8").read()

    print("[① SigFixImpl 返回真实成败]")
    chk("install 返回 boolean",
        "public static boolean install(Context ctx, String certB64, String originalApp)" in si)
    chk("install 最终 return ok（两 hook 都成功）",
        bool(re.search(r"boolean okAt\s*=\s*hookActivityThread\(\);", si))
        and bool(re.search(r"boolean okPm\s*=\s*hookExistingPackageManager\(ctx\);", si))
        and bool(re.search(r"boolean ok\s*=\s*okAt\s*&&\s*okPm;", si))
        and bool(re.search(r"return ok;\s*\n\s*\}\s*\n\s*// ─", si)))
    chk("install 失败路径 return false（构造证书/包名/隐藏API）",
        "构造 Signature 失败" in si and "return false;" in si
        and "隐藏 API 仍不可访问" in si
        and len(re.findall(r"return false;", si)) >= 5)
    chk("hookActivityThread 返回 boolean",
        "private static boolean hookActivityThread()" in si)
    chk("hookExistingPackageManager 返回 boolean",
        "private static boolean hookExistingPackageManager(Context ctx)" in si)
    chk("hookActivityThread 返回 wrapIpmBinder 结果",
        bool(re.search(r"boolean ok = wrapIpmBinder\(clsIpm, real\);[\s\S]{0,300}?return ok;", si)))

    print("[② SigFix.boot 返回 boolean 并校验两段结果]")
    chk("boot 返回 boolean", "private static boolean boot(Context ctx)" in sf)
    chk("native 未就绪时 boot 返回 false",
        bool(re.search(r"if \(!installNativeRedirect\(ctx\)\)\s*\{[\s\S]{0,200}?return false;", sf)))
    chk("boot 检查 payload install 返回值",
        "Boolean.TRUE.equals(ret)" in sf and bool(re.search(r"return javaOk;", sf)))
    chk("installNativeRedirect 返回 boolean",
        "private static boolean installNativeRedirect(Context ctx)" in sf)
    chk("installNativeRedirect 失败返回 false / 成功 true",
        bool(re.search(r"nativeHookApkPath\([^;]+;[\s\S]{0,300}?return true;[\s\S]{0,200}?return false;", sf)))
    chk("memfd 返回 boolean", "private static boolean installNativeRedirectMemfd(Context ctx)" in sf)

    print("[③ 仅真成功才置 sDone]")
    chk("install() 仅 boot 返回 true 才 sDone = true",
        bool(re.search(r"if \(boot\(ctx\)\)\s*\{\s*sDone = true;", sf)))
    # 不能出现「无条件 boot(ctx); sDone = true;」旧写法
    chk("不存在无条件 boot(ctx) 后置 sDone",
        not re.search(r"\bboot\(ctx\);\s*\n\s*sDone = true;", sf))
    chk("隔离进程仅 memfd 成功才 sDone = true",
        bool(re.search(r"if \(installNativeRedirectMemfd\(ctx\)\)\s*\{\s*sDone = true;", sf)))

    print("[④ 已提交产物与源码同步]")
    boot_dex = open(os.path.join(PAYLOAD, "boot.dex"), "rb").read()
    payload_dex = open(os.path.join(PAYLOAD, "payload.dex"), "rb").read()
    chk("boot.dex 含新日志「去校验引导完成」",
        "去校验引导完成（native + Java PM hook 均生效）".encode("utf-8") in boot_dex,
        "改了 Java 忘了跑 build.sh？")
    chk("payload.dex 含新日志「Java PM hook 未完整生效」",
        "Java PM hook 未完整生效（ActivityThread=".encode("utf-8") in payload_dex,
        "改了 Java 忘了跑 build.sh？")
    chk("dex magic 合法",
        boot_dex[:4] == b"dex\n" and payload_dex[:4] == b"dex\n")

    print(f"=== 结果: {len(passed)} 通过, {len(failed)} 失败 ===")
    if failed:
        print("❌ 失败项: " + ", ".join(failed), file=sys.stderr)
        return 1
    print("✅ test-sigfix-sdone.py 全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
