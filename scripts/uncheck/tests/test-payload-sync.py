#!/usr/bin/env python3
"""test-payload-sync.py — 载荷产物（dex）必须与 Java 源码一致

用法: python3 scripts/uncheck/tests/test-payload-sync.py

U3（2027-01-01）后 CLI 用现成 boot.dex，不再生成 smali；本测试改为直接对
DEX 产物做行为断言：
  ① SigFix.java 里所有 native 声明的方法描述符 == boot.dex 里 SigFix 的方法描述符
  ② boot.dex 含 SigFix/SigFixApp/SigFixAtomic、不含 SigFixImpl；
     payload.dex 含 SigFixImpl、不含引导器组
  ③ boot.dex SigFix.install(Context)V / payload.dex SigFixImpl.install(...)Z 存在
  ④ 仅提示 mtime（不判红；CI checkout 时间戳无意义）

历史（2026-11-27）：改了 SigFix.java 的 native 签名忘重跑 build.sh → JNI
注册失败静默失活。所以①必须钉死；DEX 是唯一真相。
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PAYLOAD = ROOT / "scripts/uncheck/payload"
JAVA = PAYLOAD / "src/com/nc/uncheck/SigFix.java"

passed, failed = [], []


def chk(name, cond, detail=""):
    (passed if cond else failed).append(name)
    print(f"  {'✅' if cond else '❌'} {name}" + (f"  {detail}" if detail and not cond else ""))


JTYPE = {"int": "I", "long": "J", "boolean": "Z", "byte": "B",
         "char": "C", "short": "S", "float": "F", "double": "D", "void": "V"}
JCLASS = {"String": "java/lang/String", "Object": "java/lang/Object",
          "Context": "android/content/Context"}


def java_type_to_desc(t: str) -> str:
    t = t.strip()
    if t.endswith("[]"):
        return "[" + java_type_to_desc(t[:-2])
    if t in JTYPE:
        return JTYPE[t]
    return "L" + JCLASS.get(t, t.replace(".", "/")) + ";"


print("[① Java native 声明 ↔ boot.dex 方法描述符]")
j = JAVA.read_text(encoding="utf-8")
natives = {}
for m in re.finditer(r'native\s+([\w.]+)\s+(\w+)\s*\(([^)]*)\)', j):
    ret, name, raw = m.group(1), m.group(2), m.group(3)
    params = [p.strip().rsplit(" ", 1)[0] for p in raw.split(",") if p.strip()]
    natives[name] = "(" + "".join(java_type_to_desc(x) for x in params) + ")" + java_type_to_desc(ret)
chk("Java 里至少有两个 native 声明", len(natives) >= 2, str(natives))

sys.path.insert(0, str(ROOT / "tools/Dex2C"))
from androguard.core.bytecodes.dvm import DalvikVMFormat


def dex_classes(path):
    dvm = DalvikVMFormat(open(path, "rb").read())
    return {c.get_name(): c for c in dvm.get_classes()}


def norm_desc(s):
    return re.sub(r"\s+", "", s)


boot_cls = dex_classes(PAYLOAD / "boot.dex")
payload_cls = dex_classes(PAYLOAD / "payload.dex")
sf = boot_cls.get("Lcom/nc/uncheck/SigFix;")
chk("boot.dex 含 SigFix", sf is not None)
sig = {}
if sf:
    sig = {m.get_name(): norm_desc(m.get_descriptor()) for m in sf.get_methods()}
for name, want in sorted(natives.items()):
    got = sig.get(name)
    chk(f"SigFix.{name} 描述符与 Java 一致（{want}）", got == want,
        f"boot.dex 是 {got} —— 改了 Java 没重跑 payload/build.sh")

print("\n[② 产物存在性与两段分离]")
for f in ("payload.dex", "boot.dex"):
    chk(f"{f} 存在", (PAYLOAD / f).is_file())
chk("boot.dex 含 SigFix/SigFixApp/SigFixAtomic",
    all(c in boot_cls for c in ("Lcom/nc/uncheck/SigFix;",
                               "Lcom/nc/uncheck/SigFixApp;",
                               "Lcom/nc/uncheck/SigFixAtomic;")))
chk("payload.dex 含 SigFixImpl 且不含引导器组",
    "Lcom/nc/uncheck/SigFixImpl;" in payload_cls
    and not any(c in payload_cls for c in ("Lcom/nc/uncheck/SigFix;", "Lcom/nc/uncheck/SigFixApp;")))
chk("boot.dex 不混入 SigFixImpl", "Lcom/nc/uncheck/SigFixImpl;" not in boot_cls)

payload_impl = payload_cls.get("Lcom/nc/uncheck/SigFixImpl;")
payload_sig = ({m.get_name(): norm_desc(m.get_descriptor())
                for m in payload_impl.get_methods()} if payload_impl else {})
chk("boot.dex SigFix.install(Context)V 存在",
    sig.get("install") == "(Landroid/content/Context;)V", str(sig.get("install")))
chk("payload.dex SigFixImpl.install(Context,String,String)Z 存在（返回 boolean）",
    payload_sig.get("install") == "(Landroid/content/Context;Ljava/lang/String;Ljava/lang/String;)Z",
    str(payload_sig.get("install")))
chk("payload.dex SigFixImpl 平台域 Application helper 存在",
    "instantiateOriginalApplication" in payload_sig and "swapApplicationIdentity" in payload_sig)

print("\n[③ 产物与源码的 mtime（仅提示）]")
if JAVA.is_file():
    jm = JAVA.stat().st_mtime
    for f in ("boot.dex", "payload.dex"):
        pm = (PAYLOAD / f).stat().st_mtime
        if pm < jm:
            print(f"  ⚠️  {f} 比 SigFix.java 旧，记得重跑 payload/build.sh")

print()
if failed:
    print(f"❌ 失败 {len(failed)} 项 / 通过 {len(passed)} 项")
    for x in failed:
        print(f"   · {x}")
    print("\n修法：bash scripts/uncheck/payload/build.sh（需 SIGFIX_ANDROID_JAR 与 SIGFIX_D8）")
    sys.exit(1)
print(f"✅ 全部通过：{len(passed)} 项断言")
