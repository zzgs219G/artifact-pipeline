#!/usr/bin/env python3
"""javahook 产物静态自检（无真机依赖）。"""
import json, os, subprocess, sys
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.dirname(os.path.dirname(HERE))
PAYLOAD = os.path.join(HERE, "payload")
ok = 0; bad = 0
def chk(name, cond):
    global ok, bad
    if cond:
        ok += 1; print(f"  ✅ {name}")
    else:
        bad += 1; print(f"  ❌ {name}")

dex = os.path.join(PAYLOAD, "javahook.dex")
chk("javahook.dex 存在且是合法 dex", os.path.isfile(dex) and open(dex, "rb").read(4) == b"dex\n")
raw = open(dex, "rb").read() if os.path.isfile(dex) else b""
chk("dex 含 HookEngine / MethodHooker / callback_method",
    b"HookEngine" in raw and b"MethodHooker" in raw and b"callback_method" in raw)
for abi in ("arm64-v8a", "armeabi-v7a"):
    jh = os.path.join(PAYLOAD, "lib", abi, "libjavahook.so")
    ls = os.path.join(PAYLOAD, "lib", abi, "liblsplant.so")
    chk(f"{abi} libjavahook.so/liblsplant.so 存在", os.path.isfile(jh) and os.path.isfile(ls))
    if not os.path.isfile(jh) or not os.path.isfile(ls):
        continue
    nm = subprocess.run(["nm", "-D", jh], capture_output=True, text=True).stdout
    chk(f"{abi} 导出 nativeHook/nativeHookNative/nativeIsReady",
        "Java_com_nc_javahook_HookEngine_nativeHook" in nm
        and "Java_com_nc_javahook_HookEngine_nativeHookNative" in nm
        and "Java_com_nc_javahook_HookEngine_nativeIsReady" in nm)
    rd = subprocess.run(["readelf", "-d", jh], capture_output=True, text=True).stdout
    chk(f"{abi} 动态链接 liblsplant.so", "liblsplant.so" in rd)
    chk(f"{abi} 不依赖 libc++_shared.so", "libc++_shared.so" not in rd)
    nm_ls = subprocess.run(["nm", "-D", ls], capture_output=True, text=True).stdout
    chk(f"{abi} liblsplant.so 导出 Hook/Init",
        "_ZN7lsplant2v24Hook" in nm_ls and "_ZN7lsplant2v24Init" in nm_ls)
    # libjavahook.so 的未定义 libc++ 符号必须能从 liblsplant.so 找到（否则运行时 dlopen 报 undefined symbol）
    u = set(subprocess.run(["nm", "-D", "--undefined-only", jh], capture_output=True, text=True).stdout.split())
    d = set(subprocess.run(["nm", "-D", "--defined-only", ls], capture_output=True, text=True).stdout.split())
    missing = [x for x in u if x.startswith("_ZNSt6__ndk1") and x not in d]
    chk(f"{abi} JNI bridge 无悬空 libc++ 符号", not missing)

example = os.path.join(PAYLOAD, "hooks.example.json")
try:
    d = json.load(open(example, encoding="utf-8"))
    hooks = d.get("hooks")
    chk("hooks.example.json 合法且含 rules", isinstance(hooks, list) and len(hooks) >= 1
        and all("class" in h and "method" in h for h in hooks))
except Exception as e:
    chk(f"hooks.example.json 解析失败: {e}", False)

for f in ("payload/LICENSES/LSPlant-LGPL-3.0.txt", "payload/LICENSES/GPL-3.0.txt",
          "licenses/LSPlant-LGPL-3.0.txt", "licenses/GPL-3.0.txt"):
    chk(f"许可证文件存在: {f}", os.path.isfile(os.path.join(HERE, f)))

print(f"\n结果: {ok} 通过, {bad} 失败")
sys.exit(0 if bad == 0 else 1)
