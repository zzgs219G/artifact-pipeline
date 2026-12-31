#!/usr/bin/env python3
"""test-binderrelay-safety.py — 去校验 Java 代理的异常放大与漏改回归

背景（2026-12-31 审查 F-P1-4 / U9）：
  · BinderRelay.transact 把 mReal.transact 抛出的异常 catch 后返回 true +
    空 reply，上层 readException 拿到残段会抛 RuntimeException 崩。
  · 多签名者只改 arr[0]，arr[1..] 仍是新证书。
  · PackageInfo 里的 applicationInfo.className 仍是 SigFixApp，穿帮。

判据：
  ① 底层 mReal.transact 结果先判定，异常不吞成 true（改写失败只回退
     tmp 里的原始 reply，且仅发生在 mReal.transact 成功之后）。
  ② contents/history 两个数组都全量元素替换为 fake[0]。
  ③ patchOne 同时修正 applicationInfo.className，且调用链传入 originalApp。
  ④ 已提交 payload.dex 由新源码编出（与新日志/方法参数同步）。

用法: python3 scripts/uncheck/tests/test-binderrelay-safety.py
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
PAYLOAD = os.path.join(ROOT, "scripts", "uncheck", "payload")
SI = os.path.join(PAYLOAD, "src/com/nc/uncheck/SigFixImpl.java")

passed, failed = [], []


def chk(name, cond, detail=""):
    (passed if cond else failed).append(name)
    print(f"  {'✅' if cond else '❌'} {name}" + (f"  {detail}" if detail and not cond else ""))


def main():
    si = open(SI, encoding="utf-8").read()

    print("[① BinderRelay 不把底层异常吞成 true]")
    chk("mReal.transact 结果先落 boolean ok",
        "final boolean ok = mReal.transact(code, data, tmp, flags);" in si)
    # 旧写法：try { boolean ok = mReal.transact... } catch (Throwable t) { ... return true; }
    chk("transact 不能被外层 catch(Throwable) 包住后返回 true",
        not re.search(r"try\s*\{\s*boolean ok = mReal\.transact\([^;]+;(?:(?!finally).)*?"
                      r"catch \(Throwable t\) \{\s*Log\.w\(TAG, \"BinderRelay transact 改写失败",
                      si, re.S))
    _i0 = si.find("final boolean ok = mReal.transact(code, data, tmp, flags);")
    _i1 = si.find("BinderRelay transact 改写失败", _i0) if _i0 >= 0 else -1
    _seg = si[_i0:_i1] if _i0 >= 0 and _i1 > _i0 else ""
    chk("改写失败 catch 在 mReal.transact 成功之后的嵌套 try 内",
        "if (!ok)" in _seg and "try {" in _seg and "catch (Throwable t)" in _seg
        and "return false;" in _seg)

    print("[② 多签名者全部替换]")
    _c = si.find('getMethod("getApkContentsSigners")')
    _h = si.find('getMethod("getSigningCertificateHistory")')
    chk("contents 数组全元素替换",
        _c >= 0 and "for (int i = 0; i < arr.length; i++) arr[i] = fake[0];"
        in si[_c:_c + 1500])
    chk("history 数组全元素替换",
        _h >= 0 and "for (int i = 0; i < arr.length; i++) arr[i] = fake[0];"
        in si[_h:_h + 900])
    chk("不存在只改 arr[0] 的旧写法",
        "arr[0] = fake[0];" not in si.replace("arr[i] = fake[0];", ""))

    print("[③ PackageInfo.applicationInfo.className 同步修正]")
    chk("patchOne 接收 originalApp",
        "private static void patchOne(PackageInfo pi, Signature[] fake,\n"
        "                                 String targetPkg, String originalApp)" in si)
    chk("patchOne 调 patchAppInfo(pi.applicationInfo)",
        "patchAppInfo(pi.applicationInfo, targetPkg, want);" in si)
    chk("patchPackageInfos 透传 originalApp",
        "patchPackageInfos(Object ret, Signature[] fake,\n"
        "                                          String targetPkg, String originalApp)" in si
        and si.count("patchOne(arr[i], fake, targetPkg, originalApp);") >= 1
        and si.count("patchOne((PackageInfo) ret, fake, targetPkg, originalApp);") >= 1)
    chk("IpmHandler 传入 mOriginalApp",
        "patchPackageInfos(ret, mFake, mTargetPkg, mOriginalApp);" in si)
    chk("BinderRelay 传入 mOriginalApp",
        "patchOne(pi, mFake, mPkg, mOriginalApp);" in si)

    print("[④ 产物非空且与源码同步]")
    dex = open(os.path.join(PAYLOAD, "payload.dex"), "rb").read()
    chk("payload.dex magic 合法", dex[:4] == b"dex\n")
    chk("payload.dex 含 BinderRelay 改写回退日志",
        "BinderRelay transact 改写失败，回退原始 reply".encode("utf-8") in dex)

    print(f"=== 结果: {len(passed)} 通过, {len(failed)} 失败 ===")
    if failed:
        print("❌ 失败项: " + ", ".join(failed), file=sys.stderr)
        return 1
    print("✅ test-binderrelay-safety.py 全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
