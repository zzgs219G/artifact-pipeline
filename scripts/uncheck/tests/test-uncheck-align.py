#!/usr/bin/env python3
"""test-uncheck-align.py — --java-only / extractNativeLibs=false 的 .so 必须 4K 页对齐

背景（2026-12-31 审查 F-P1-6）：
  run.py 的 rebuild_apk 重建 ZipInfo 时漏拷 info.extra，zipalign 只带 `-f 4`
  不带 `-p`。--java-only 保留原 extractNativeLibs=false 与 STORED .so，
  系统直接 mmap APK 内 .so 要求 4096 页对齐，仅 4 字节对齐会导致加载失败。

判据：
  ① run.py zipalign 调用带 -p；
  ② rebuild_apk 保留条目 extra 字段（行为实测）；
  ③ zipalign 产物中 STORED .so 数据偏移 4096 对齐（行为实测）。

用法: python3 scripts/uncheck/tests/test-uncheck-align.py
"""
import importlib.util
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
RUNPY = os.path.join(ROOT, "scripts", "uncheck", "run.py")

passed, failed = [], []


def chk(name, cond, detail=""):
    (passed if cond else failed).append(name)
    print(f"  {'✅' if cond else '❌'} {name}" + (f"  {detail}" if detail and not cond else ""))


def load_runpy():
    spec = importlib.util.spec_from_file_location("uncheck_run_align_test", RUNPY)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def which_zipalign():
    for cand in (os.environ.get("SIGFIX_ZIPALIGN"), shutil.which("zipalign"),
                 os.path.expanduser("~/逆向工具/bin/zipalign")):
        if cand and os.path.isfile(cand):
            return cand
    return None


def data_offset(apk, entry):
    raw = open(apk, "rb").read()
    with zipfile.ZipFile(apk) as z:
        info = z.getinfo(entry)
    off = info.header_offset
    nl = struct.unpack_from("<H", raw, off + 26)[0]
    el = struct.unpack_from("<H", raw, off + 28)[0]
    return off + 30 + nl + el


def main():
    runpy_src = open(RUNPY, encoding="utf-8").read()
    print("[① 源码调用带 -p]")
    chk("zipalign 调用含 '-f', '-p', '4'",
        "['-f', '-p', '4'" in runpy_src or '[cand, \'-f\', \'-p\', \'4\'' in runpy_src)

    print("[② 行为：extra 保留 + 4096 对齐]")
    if not which_zipalign():
        print("❌ 找不到 zipalign（CI 应已通过 build-tools 加入 PATH）")
        return 1
    mod = load_runpy()
    tmp = tempfile.mkdtemp(prefix="uncheck-align-")
    try:
        src = os.path.join(tmp, "src.apk")
        mid = os.path.join(tmp, "mid.apk")
        out = os.path.join(tmp, "out.apk")
        extra = b"\xfe\xca\x04\x00ABCD"   # 合法 extra 字段（id=0xcafe, len=4）
        with zipfile.ZipFile(src, "w") as z:
            zi = zipfile.ZipInfo("lib/armeabi-v7a/libfoo.so")
            zi.compress_type = zipfile.ZIP_STORED
            zi.extra = extra
            z.writestr(zi, b"\x7fELF" + b"x" * 10000)
            z.writestr(zipfile.ZipInfo("a.txt"), "hi")

        mod.rebuild_apk(src, mid, {})
        with zipfile.ZipFile(mid) as z:
            got_extra = z.getinfo("lib/armeabi-v7a/libfoo.so").extra
        chk("rebuild_apk 保留条目 extra", extra in got_extra,
            f"got={got_extra!r}")

        used = mod.zipalign(mid, out)
        chk("zipalign 成功找到工具", used is not None)
        if used:
            off = data_offset(out, "lib/armeabi-v7a/libfoo.so")
            chk("STORED .so 数据偏移 4096 对齐", off % 4096 == 0,
                f"offset={off} mod={off % 4096}")
            r = subprocess.run([used, "-c", "-p", "4", out],
                               capture_output=True, text=True)
            chk("zipalign -c -p 4 校验通过", r.returncode == 0,
                (r.stdout + r.stderr).strip())
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print(f"=== 结果: {len(passed)} 通过, {len(failed)} 失败 ===")
    if failed:
        print("❌ 失败项: " + ", ".join(failed), file=sys.stderr)
        return 1
    print("✅ test-uncheck-align.py 全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
