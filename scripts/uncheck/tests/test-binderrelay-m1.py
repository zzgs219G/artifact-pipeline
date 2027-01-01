#!/usr/bin/env python3
"""test-binderrelay-m1.py — 中风险 M1 回归（BinderRelay 漏接口）

覆盖：
  ① hasSigningCertificate / hasUidSigningCertificate 拦截：读入参、按原证书
     重算 bool（RAW_X509=0 / SHA256=1），只对本包/本 uid 生效，恢复 data 位置。
  ② getInstalledPackages / getInstalledApplications：解析 ParceledListSlice，
     改列表内本包条目后写回。
  ③ getPackageArchiveInfo(String, PackageInfoFlags) 调用点改写为
     SigFix.getPackageArchiveInfoFlags(pm,path,Object)，且 helper 描述符不直接
     引用 PackageInfoFlags（防 Android <33 类验证失败）。
  ④ 已提交 boot.dex / payload.dex 与源码同步。

用法: python3 scripts/uncheck/tests/test-binderrelay-m1.py
"""
import importlib.util
import os
import re
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
PAYLOAD = os.path.join(ROOT, "scripts", "uncheck", "payload")
SI = os.path.join(PAYLOAD, "src/com/nc/uncheck/SigFixImpl.java")
SF = os.path.join(PAYLOAD, "src/com/nc/uncheck/SigFix.java")
INJECT = os.path.join(ROOT, "scripts", "uncheck", "inject.py")

passed, failed = [], []


def chk(name, cond, detail=""):
    (passed if cond else failed).append(name)
    print(f"  {'✅' if cond else '❌'} {name}" + (f"  {detail}" if detail and not cond else ""))


def load_mod(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main():
    si = open(SI, encoding="utf-8").read()
    sf = open(SF, encoding="utf-8").read()

    print("[① hasSigningCertificate* 拦截]")
    for fld in ("TRANSACTION_hasSigningCertificate",
                "TRANSACTION_hasUidSigningCertificate",
                "TRANSACTION_getInstalledPackages",
                "TRANSACTION_getInstalledApplications"):
        chk(f"staticInt 读取 {fld}",
            f'"{fld}"' in si)
    chk("RAW_X509(type=0) 按 DER 字节比较",
        "type == 0" in si and "java.util.Arrays.equals(der, cert)" in si)
    chk("SHA256(type=1) 按证书 DER 的 SHA-256 比较",
        'getInstance("SHA-256")' in si and "Arrays.equals(digest, cert)" in si)
    chk("hasSigningCertificate 读取 String 入参并比对 mPkg",
        "String reqPkg = data.readString();" in si
        and "reqPkg.equals(mPkg)" in si)
    chk("hasUidSigningCertificate 读取 int uid 并比对 mTargetUid",
        "int reqUid = data.readInt();" in si
        and "reqUid == mTargetUid" in si)
    chk("解析入参前保存并恢复 dataPosition",
        "int savedPos = data.dataPosition();" in si
        and "data.setDataPosition(savedPos);" in si)
    chk("bool reply 按原证书重写（不是照抄真实值）",
        "out.writeInt(certResult ? 1 : 0);" in si)
    chk("构造时传入 targetUid 与事务号数组",
        "targetUid = android.os.Process.myUid();" in si
        and "new int[] { codePkg, codeApp, codeHasCert," in si
        and "IBinder.class, Signature[].class, String.class, String.class,\n"
            "                    int.class, int[].class" in si)

    print("[② 安装包列表 ParceledListSlice 改写（公开 Parcel API）]")
    chk("按 wire format 读：N / readParcelableCreator(null) / readStrongBinder",
        "int n = p.readInt();" in si
        and "p.readParcelableCreator(null)" in si
        and "p.readStrongBinder()" in si)
    chk("分片列表用 retriever transact(FIRST_CALL_TRANSACTION) 取剩余",
        "IBinder.FIRST_CALL_TRANSACTION" in si
        and "retriever.transact(" in si
        and "reply.readException();" in si)
    chk("不反射 @hide ParceledListSlice（handlerLoader 是应用域会被拦）",
        'Class.forName("android.content.pm.ParceledListSlice")' not in si
        and "readParceledListSlice" not in si
        and "writeParceledListSlice" not in si)
    chk("列表内本包 PackageInfo / ApplicationInfo 都改",
        "patchPackageInfos(list, mFake, mPkg, mOriginalApp);" in si
        and "patchApplicationInfos(list, mPkg, mOriginalApp);" in si)
    chk("改完全部 inline 写回 out（writeParcelableCreator + writeToParcel）",
        "out.writeParcelableCreator(first);" in si
        and "writeToParcel(out, 0);" in si)

    print("[③ getPackageArchiveInfo(String, PackageInfoFlags)]")
    chk("SigFix 提供 getPackageArchiveInfoFlags(Object) 重载",
        "getPackageArchiveInfoFlags(\n"
        "            android.content.pm.PackageManager pm, String path, Object flags)" in sf)
    chk("helper 描述符不直接引用 PackageInfoFlags（Object 占位）",
        "String path, Object flags)" in sf)
    chk("反射调用 PackageManager$PackageInfoFlags 重载",
        'Class.forName(\n                        "android.content.pm.PackageManager$PackageInfoFlags")' in sf
        and '"getPackageArchiveInfo", String.class, flagsCls' in sf)
    chk("fallback 重试同样走 callGetPackageArchiveInfo（保留 flags 类型）",
        sf.count("callGetPackageArchiveInfo(") >= 3
        and "pi = callGetPackageArchiveInfo(\n                                pm, dst.getAbsolutePath(), flags, flagsObj);" in sf)
    chk("archive 结果 signingInfo 多签名者全元素替换",
        sf.count("for (int i = 0; i < arr.length; i++) arr[i] = fake[0];") >= 1
        and sf.count("for (int i = 0; i < hist.length; i++) hist[i] = fake[0];") >= 1)

    print("[④ inject.py 调用点改写（行为测试）]")
    inject = load_mod("uncheck_inject_m1", INJECT)
    with tempfile.TemporaryDirectory() as td:
        smali_dir = os.path.join(td, "smali_classes2", "com", "example")
        os.makedirs(smali_dir)
        fpath = os.path.join(smali_dir, "Caller.smali")
        with open(fpath, "w", encoding="utf-8") as f:
            f.write(
                ".method public test(Landroid/content/pm/PackageManager;Ljava/lang/String;I)V\n"
                "    invoke-virtual {v0, v1, v2}, Landroid/content/pm/PackageManager;->getPackageArchiveInfo(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;\n"
                "    move-result-object v3\n"
                "    invoke-virtual/range {v0 .. v2}, Landroid/content/pm/PackageManager;->getPackageArchiveInfo(Ljava/lang/String;Landroid/content/pm/PackageManager$PackageInfoFlags;)Landroid/content/pm/PackageInfo;\n"
                "    move-result-object v3\n"
                "    invoke-virtual {v0}, Landroid/content/pm/PackageManager;->getPackageInfo(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;\n"
                ".end method\n"
            )
        patched = inject.patch_archive_info_calls(td)
        out = open(fpath, encoding="utf-8").read()
        chk("命中 2 处（int + PackageInfoFlags；带 PackageInfoFlags 的 /range 也命中）",
            patched == ["smali_classes2/com/example/Caller.smali"]
            and out.count(inject.CALL_MARKER) == 2,
            f"patched={patched} markers={out.count(inject.CALL_MARKER)}")
        chk("int 重载改写为 getPackageArchiveInfo(pm,path,int)",
            "invoke-static {v0, v1, v2}, Lcom/nc/uncheck/SigFix;->getPackageArchiveInfo"
            "(Landroid/content/pm/PackageManager;Ljava/lang/String;I)"
            "Landroid/content/pm/PackageInfo;" in out)
        chk("PackageInfoFlags 重载改写为 getPackageArchiveInfoFlags(pm,path,Object)",
            "invoke-static/range {v0 .. v2}, Lcom/nc/uncheck/SigFix;->getPackageArchiveInfoFlags"
            "(Landroid/content/pm/PackageManager;Ljava/lang/String;Ljava/lang/Object;)"
            "Landroid/content/pm/PackageInfo;" in out)
        chk("无关的 getPackageInfo 调用不动",
            "Landroid/content/pm/PackageManager;->getPackageInfo(Ljava/lang/String;I)"
            "Landroid/content/pm/PackageInfo;" in out)
        # 幂等：再跑一次不应重复插入
        inject.patch_archive_info_calls(td)
        out2 = open(fpath, encoding="utf-8").read()
        chk("重复执行幂等（marker 阻止二次改写）",
            out2.count(inject.CALL_MARKER) == 2)

    print("[⑤ 已提交产物 DEX 行为断言]")
    sys.path.insert(0, os.path.join(ROOT, "tools/Dex2C"))
    from androguard.core.bytecodes.dvm import DalvikVMFormat

    def classes_of(path):
        dvm = DalvikVMFormat(open(path, "rb").read())
        return {c.get_name(): c for c in dvm.get_classes()}

    boot = classes_of(os.path.join(PAYLOAD, "boot.dex"))
    payload = classes_of(os.path.join(PAYLOAD, "payload.dex"))
    sf_cls = boot.get("Lcom/nc/uncheck/SigFix;")
    br_cls = payload.get("Lcom/nc/uncheck/SigFixImpl$BinderRelay;")
    chk("boot.dex 含 SigFix", sf_cls is not None)
    chk("payload.dex 含 BinderRelay", br_cls is not None)
    if sf_cls:
        ms = {m.get_name(): re.sub(r"\s+", "", m.get_descriptor())
              for m in sf_cls.get_methods()}
        chk("boot.dex 有 getPackageArchiveInfoFlags(PackageManager,String,Object)",
            ms.get("getPackageArchiveInfoFlags")
            == "(Landroid/content/pm/PackageManager;Ljava/lang/String;Ljava/lang/Object;)"
               "Landroid/content/pm/PackageInfo;",
            str(ms.get("getPackageArchiveInfoFlags")))
    if br_cls:
        names = {m.get_name() for m in br_cls.get_methods()}
        for mn in ("transact", "matchesFakeCert", "readElement",
                   "readSliceElements", "writeSliceElements"):
            chk(f"payload.dex BinderRelay.{mn} 存在", mn in names)
    boot_raw = open(os.path.join(PAYLOAD, "boot.dex"), "rb").read()
    chk("boot.dex 字符串含 PackageManager$PackageInfoFlags（反射目标）",
        b"android.content.pm.PackageManager$PackageInfoFlags" in boot_raw)

    print(f"=== 结果: {len(passed)} 通过, {len(failed)} 失败 ===")
    if failed:
        print("❌ 失败项: " + ", ".join(failed), file=sys.stderr)
        return 1
    print("✅ test-binderrelay-m1.py 全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
