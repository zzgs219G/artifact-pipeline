#!/usr/bin/env python3
"""test-fast-repack.py — 字节层增量 ZIP 重打包（scripts/repack/fast-repack.py）回归

覆盖:
  T1 未改动条目 raw-copy 保留（名字/内容/压缩方式）；改动条目重压；新增条目入包
  T2 与 apktool b 一致的映射：unknown/ 前缀剥离、只跳过顶层 original/build/apktool.yml
  T3 apktool b 行为对齐：解包目录不存在的底包条目（旧 v1 签名）被省略
  T4 新增条目遵循 apktool.yml doNotCompress（png 存 0，其余 deflate 8）
  T4b 回编时直接修 dex 版本（classes3.dex 035→037，免掉独立 restore 整包重写）
  T5 ZIP 结构完好（testzip=None / 每条 CRC 正确）
  T6 非 -s 解包（存在 smali 目录）返回 3，不产出文件（调用方回落 apktool b）

用法: python3 scripts/repack/tests/test-fast-repack.py
"""
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
TOOL = os.path.join(ROOT, "scripts", "repack", "fast-repack.py")

PASS = FAIL = 0


def ok(m):
    global PASS
    PASS += 1
    print("  ✅ " + m)


def bad(m):
    global FAIL
    FAIL += 1
    print("  ❌ " + m, file=sys.stderr)


def put(root, rel, data, encoding=None):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    if isinstance(data, str):
        data = data.encode("utf-8")
    with open(p, "wb") as f:
        f.write(data)


def main():
    tmp = tempfile.mkdtemp(prefix="fast-repack-")
    try:
        base = os.path.join(tmp, "base.apk")
        old_manifest = (b'<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
                        b'<uses-sdk android:minSdkVersion="24"/></manifest>')
        old_dex = b"dex\n035\x00" + b"D" * 5000
        old_keep = b"KEEP" * 2000
        old_so = b"SO-OLD" * 3000
        old_foo = b"foo-content"
        old_props = b"props-content"
        with zipfile.ZipFile(base, "w") as z:
            z.writestr("classes.dex", old_dex, compress_type=zipfile.ZIP_DEFLATED)
            z.writestr("AndroidManifest.xml", old_manifest, compress_type=zipfile.ZIP_DEFLATED)
            z.writestr("resources.arsc", b"ARSC" * 500, compress_type=zipfile.ZIP_STORED)
            z.writestr("assets/keep.bin", old_keep, compress_type=zipfile.ZIP_DEFLATED)
            z.writestr("lib/arm64-v8a/liba.so", old_so, compress_type=zipfile.ZIP_DEFLATED)
            z.writestr("META-INF/foo.txt", old_foo, compress_type=zipfile.ZIP_DEFLATED)
            z.writestr("META-INF/com/android/build/props", old_props,
                       compress_type=zipfile.ZIP_DEFLATED)
            z.writestr("META-INF/CERT.SF", b"stale-signature",
                       compress_type=zipfile.ZIP_DEFLATED)

        dec = os.path.join(tmp, "dec")
        os.makedirs(dec)
        new_dex = b"dex\n037\x00" + b"X" * 7000
        new_so = b"SO-NEW" * 3500
        new_dex2_body = b"Y" * 3000
        new_dex2_in = b"dex\n035\x00" + new_dex2_body   # 需被版本修复为 037
        new_dex2 = b"dex\n037\x00" + new_dex2_body
        new_nc = b"NC-SO" * 4000
        new_png = b"\x89PNG" + b"PNG" * 100
        put(dec, "classes.dex", new_dex)
        put(dec, "AndroidManifest.xml", old_manifest)
        put(dec, "resources.arsc", b"ARSC" * 500)
        put(dec, "assets/keep.bin", old_keep)
        put(dec, "lib/arm64-v8a/liba.so", new_so)
        put(dec, "lib/arm64-v8a/libnc.so", new_nc)
        put(dec, "classes3.dex", new_dex2_in)
        put(dec, "res/drawable/x.png", new_png)
        # apktool -r 把未知文件放在 unknown/ 下；映射时剥掉 unknown/
        put(dec, "unknown/META-INF/foo.txt", old_foo)
        put(dec, "unknown/META-INF/com/android/build/props", old_props)
        put(dec, "apktool.yml", "version: 3.0.3\ndoNotCompress:\n- arsc\n- png\n")
        put(dec, "dex-versions.json", "{}")            # 工具辅助文件，不得入包
        put(dec, "dex-capacity.json", "{}")            # 同上
        put(dec, "original/AndroidManifest.xml", b"skip-original")
        put(dec, "build/apk/classes.dex", b"skip-build")

        out = os.path.join(tmp, "out.apk")
        r = subprocess.run([sys.executable, TOOL, base, dec, out],
                           capture_output=True, text=True)
        print(r.stdout.strip())
        if r.returncode != 0:
            bad(f"T0 退出码 {r.returncode}: {r.stderr[-300:]}")
            return 1

        with zipfile.ZipFile(out) as z:
            if z.testzip() is None:
                ok("T5 ZIP 结构完好（testzip=None）")
            else:
                bad("T5 testzip 发现坏条目")
                return 1
            names = z.namelist()
            got = {n: z.read(n) for n in names}
            methods = {i.filename: i.compress_type for i in z.infolist()}

        expect_names = {
            "classes.dex", "AndroidManifest.xml", "resources.arsc",
            "assets/keep.bin", "lib/arm64-v8a/liba.so", "META-INF/foo.txt",
            "META-INF/com/android/build/props", "lib/arm64-v8a/libnc.so",
            "classes3.dex", "res/drawable/x.png",
        }
        if set(names) == expect_names:
            ok(f"T1/T2/T3/T4 条目集合正确（{len(names)} 条，旧签名被省略，映射正确）")
        else:
            bad(f"条目集合不符: extra={sorted(set(names)-expect_names)} missing={sorted(expect_names-set(names))}")

        checks = [
            ("classes.dex", new_dex, 8),
            ("AndroidManifest.xml", old_manifest, 8),
            ("resources.arsc", b"ARSC" * 500, 0),
            ("assets/keep.bin", old_keep, 8),
            ("lib/arm64-v8a/liba.so", new_so, 8),
            ("META-INF/foo.txt", old_foo, 8),
            ("META-INF/com/android/build/props", old_props, 8),
            ("lib/arm64-v8a/libnc.so", new_nc, 8),
            ("classes3.dex", new_dex2, 8),
            ("res/drawable/x.png", new_png, 0),
        ]
        for n, want, meth in checks:
            if got.get(n) != want:
                bad(f"{n} 内容不符")
            elif methods.get(n) != meth:
                bad(f"{n} 压缩方式 {methods.get(n)} != {meth}")
        if not any(n.endswith("CERT.SF") or n == "apktool.yml" or n.startswith(("original/", "build/"))
                   for n in names):
            ok("T4 doNotCompress 生效；apktool.yml/original/build 未入包")
        else:
            bad("不该入包的条目出现了")

        # T6 非 -s（有 smali 目录）→ 退出 3，不产出文件
        put(dec, "smali/Lt/A.smali", ".class public Lt/A;\n")
        out2 = os.path.join(tmp, "out2.apk")
        r2 = subprocess.run([sys.executable, TOOL, base, dec, out2],
                            capture_output=True, text=True)
        if r2.returncode == 3 and not os.path.exists(out2):
            ok("T6 存在 smali 目录时返回 3 且不产出（回落 apktool b）")
        else:
            bad(f"T6 rc={r2.returncode} exists={os.path.exists(out2)}")

        print(f"=== 结果: {PASS} 通过, {FAIL} 失败 ===")
        return 1 if FAIL else 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
