#!/usr/bin/env python3
"""test-low-risk-fixes.py — 低风险修复 + U3 纯 zip 基础回归

覆盖：
  ① axml_edit.read_attrs 的 vtype 读 p+15（dataType）而非 p+12（size）
  ② payload/build.sh 的 javac 失败不被管道吞；不再生成 smali / 不依赖 apktool
  ③ U3 run.py 纯 dex/zip：next_dex_name 行为；run.py 不调用 apktool/inject.py

用法: python3 scripts/uncheck/tests/test-low-risk-fixes.py
"""
import importlib.util
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))

passed, failed = [], []


def chk(name, cond, detail=""):
    (passed if cond else failed).append(name)
    print(f"  {'✅' if cond else '❌'} {name}" + (f"  {detail}" if detail and not cond else ""))


def load_mod(name, rel):
    path = os.path.join(ROOT, rel)
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main():
    axml = load_mod("uncheck_axml_lowrisk", "scripts/uncheck/axml_edit.py")

    print("[① read_attrs vtype 偏移 = p+15]")
    axml._AC = None  # 强制走 Python 路径
    data = bytearray(80)
    elem_off, hsize, attr_start, attr_count, attr_size = 0, 16, 20, 1, 20
    p = elem_off + hsize + attr_start
    struct.pack_into("<III", data, p, 0x1111, 0x2222, 0xFFFFFFFF)
    struct.pack_into("<H", data, p + 12, 8)        # Res_value.size
    data[p + 14] = 0                               # res0
    data[p + 15] = 0x03                            # dataType = STRING
    struct.pack_into("<I", data, p + 16, 0x12345678)
    attrs = axml.read_attrs(bytes(data), elem_off, hsize, attr_start, attr_count, attr_size)
    chk("解析出 1 个属性", len(attrs) == 1)
    if attrs:
        ns, name, raw, vtype, vdata = attrs[0]
        chk("ns/name/raw 正确", (ns, name, raw) == (0x1111, 0x2222, 0xFFFFFFFF))
        chk("vtype=3（STRING）而非 8", vtype == 3, f"vtype={vtype}")
        chk("vdata=0x12345678", vdata == 0x12345678, f"vdata={vdata:#x}")

    print("[② payload/build.sh：javac 不吞错 + U3 无 smali]")
    bs = open(os.path.join(ROOT, "scripts/uncheck/payload/build.sh"), encoding="utf-8").read()
    chk("javac 失败显式 exit 1（非管道 || true）",
        "if ! javac" in bs and "javac 编译失败" in bs and "exit 1" in bs)
    chk("不再有 javac ... | grep ... || true 旧写法",
        not any("javac" in ln and "| grep" in ln and "|| true" in ln for ln in bs.splitlines()))
    chk("不再依赖 apktool/baksmali", "APKTOOL" not in bs and "java -jar" not in bs
        and "baksmali" not in bs.lower())
    chk("复制前仍清理旧 SigFix*.smali（防残留）", 'rm -f "$OUT_DIR"/SigFix*.smali' in bs)
    chk("同时产出 boot.dex / payload.dex 并自检",
        "boot.dex" in bs and "payload.dex" in bs and "dex 自检" in bs)

    print("[③ U3 run.py：纯 dex/zip 装配]")
    run = load_mod("uncheck_run_lowrisk", "scripts/uncheck/run.py")
    chk("next_dex_name(classes.dex) → classes2.dex",
        run.next_dex_name(["classes.dex", "AndroidManifest.xml"]) == "classes2.dex")
    chk("next_dex_name(classes.dex,classes3.dex) → classes4.dex（max+1，与 lib-dex/jian_box 一致）",
        run.next_dex_name(["classes.dex", "classes3.dex"]) == "classes4.dex")
    chk("next_dex_name(classes.dex,classes2.dex) → classes3.dex",
        run.next_dex_name(["classes.dex", "classes2.dex"]) == "classes3.dex")
    chk("next_dex_name 仅 classes2.dex → classes3.dex（绝不新建主 dex classes.dex）",
        run.next_dex_name(["classes2.dex"]) == "classes3.dex")
    rsrc = open(os.path.join(ROOT, "scripts/uncheck/run.py"), encoding="utf-8").read()
    chk("run.py 不再调用 apktool", "APKTOOL" not in rsrc and "apktool d " not in rsrc)
    chk("run.py 不再调用 inject.py", "'inject.py'" not in rsrc and "inject.py\", decompiled" not in rsrc)
    chk("run.py 不再汇编 smali", "assemble_smali" not in rsrc and "ensure_smali_verifier" not in rsrc)
    chk("run.py 追加现成 boot.dex 为 classesN.dex",
        "payload', 'boot.dex'" in rsrc.replace('"', "'") or "payload/boot.dex" in rsrc)

    print(f"=== 结果: {len(passed)} 通过, {len(failed)} 失败 ===")
    if failed:
        print("❌ 失败项: " + ", ".join(failed), file=sys.stderr)
        return 1
    print("✅ test-low-risk-fixes.py 全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
