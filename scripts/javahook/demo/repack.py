#!/usr/bin/env python3
"""把样本 APK 重打成注入 javahook 的 demo APK（保持原条目压缩方式，替换 manifest，追加 dex/so/assets）。"""
import sys, zipfile, os

def main():
    if len(sys.argv) != 5:
        raise SystemExit("usage: repack.py <src.apk> <dst.apk> <patched AndroidManifest.xml> <extra_root>")
    src, dst, manifest, extra_root = sys.argv[1:5]
    adds = {
        "classes2.dex": os.path.join(extra_root, "classes2.dex"),
        "classes3.dex": os.path.join(extra_root, "classes3.dex"),
        "lib/arm64-v8a/libjavahook.so": os.path.join(extra_root, "lib/arm64-v8a/libjavahook.so"),
        "lib/arm64-v8a/liblsplant.so": os.path.join(extra_root, "lib/arm64-v8a/liblsplant.so"),
        "lib/armeabi-v7a/libjavahook.so": os.path.join(extra_root, "lib/armeabi-v7a/libjavahook.so"),
        "lib/armeabi-v7a/liblsplant.so": os.path.join(extra_root, "lib/armeabi-v7a/liblsplant.so"),
        "assets/nc_javahook/hooks.json": os.path.join(extra_root, "assets/nc_javahook/hooks.json"),
        "assets/licenses/LSPlant-LGPL-3.0.txt": os.path.join(extra_root, "assets/licenses/LSPlant-LGPL-3.0.txt"),
        "assets/licenses/GPL-3.0.txt": os.path.join(extra_root, "assets/licenses/GPL-3.0.txt"),
    }
    for name, path in adds.items():
        if not os.path.isfile(path):
            raise SystemExit("missing add: " + path)
    sig_suffix = (".SF", ".RSA", ".DSA", ".EC")
    with zipfile.ZipFile(src) as zin, zipfile.ZipFile(dst, "w") as zout:
        existing = set(zin.namelist())
        for info in zin.infolist():
            name = info.filename
            if name in adds:
                continue
            if name == "AndroidManifest.xml":
                data = open(manifest, "rb").read()
            elif name.startswith("META-INF/") and (name.endswith(sig_suffix) or name == "META-INF/MANIFEST.MF"):
                continue
            else:
                data = zin.read(name)
            zi = zipfile.ZipInfo(name, date_time=info.date_time)
            zi.compress_type = info.compress_type
            zi.external_attr = info.external_attr
            zout.writestr(zi, data)
        for name, path in adds.items():
            zi = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            # 样本 manifest 是 extractNativeLibs=true，安装时系统会解压到 nativeLibraryDir，
            # 所以 so 也可以 DEFLATE（不压缩会让 APK 多 ~4MB）
            zi.compress_type = zipfile.ZIP_DEFLATED
            zout.writestr(zi, open(path, "rb").read())
    print(f"✅ repack: {dst} (+{len(adds)} 项, 原 {len(existing)} 项)")

if __name__ == "__main__":
    main()
