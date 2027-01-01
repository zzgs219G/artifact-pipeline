#!/usr/bin/env python3
"""test-low-risk-fixes.py — 2027-01-01 低风险修复回归

覆盖：
  ① inject._first_instruction_idx 跳过 .annotation 块（不把 value= 当指令）
  ② axml_edit.read_attrs 的 vtype 读 p+15（dataType）而非 p+12（size）
  ③ payload/build.sh 的 javac 失败不被管道吞 + 复制前清理旧 SigFix*.smali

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
    inject = load_mod("uncheck_inject_lowrisk", "scripts/uncheck/inject.py")
    axml = load_mod("uncheck_axml_lowrisk", "scripts/uncheck/axml_edit.py")

    print("[① _first_instruction_idx 跳过 annotation 块]")
    lines = [
        ".method public onCreate(Landroid/os/Bundle;)V",
        "    .registers 4",
        "    .annotation runtime Ljava/lang/Deprecated;",
        "        value = \"x\"",
        "    .end annotation",
        "    .line 10",
        "    invoke-super {p0, p1}, Landroid/app/Activity;->onCreate(Landroid/os/Bundle;)V",
        "    return-void",
        ".end method",
    ]
    idx = inject._first_instruction_idx(lines, 0)
    chk("跳过 value= 注解行，定位到 invoke-super",
        idx is not None and lines[idx].strip().startswith("invoke-super"), f"idx={idx}")
    # 反向：普通方法仍能定位
    idx2 = inject._first_instruction_idx(
        [".method public a()V", "    .locals 0", "    return-void", ".end method"], 0)
    chk("普通方法仍定位到 return-void",
        idx2 == 2, f"idx={idx2}")
    # 空方法（只有伪指令）返回 None
    chk("只有伪指令的方法返回 None",
        inject._first_instruction_idx([".method public a()V", "    .locals 0", ".end method"], 0) is None)

    print("[② read_attrs vtype 偏移 = p+15]")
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

    print("[③ build.sh javac 失败不被吞 + 清旧 smali]")
    bs = open(os.path.join(ROOT, "scripts/uncheck/payload/build.sh"), encoding="utf-8").read()
    chk("javac 失败显式 exit 1（非管道 || true）",
        "if ! javac" in bs and "javac 编译失败" in bs and "exit 1" in bs)
    chk("不再有 javac ... | grep ... || true 旧写法",
        not any("javac" in ln and "| grep" in ln and "|| true" in ln for ln in bs.splitlines()))
    chk("复制前清理旧 SigFix*.smali",
        'rm -f "$OUT_DIR"/SigFix*.smali' in bs)

    print(f"=== 结果: {len(passed)} 通过, {len(failed)} 失败 ===")
    if failed:
        print("❌ 失败项: " + ", ".join(failed), file=sys.stderr)
        return 1
    print("✅ test-low-risk-fixes.py 全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
