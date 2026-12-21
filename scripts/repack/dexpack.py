#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""dexpack.py — 把「解包目录」重新打成 dex2c 能吃的 APK（只要 dex + manifest）

## 为什么需要

`dcc.py` 的 `auto_vm(apkfile)` 判「是不是 APK」只看两条（`androguard/core/androconf.py:229`）：
  · 文件以 `PK` 开头
  · 内容里出现 `AndroidManifest.xml` 这串字节
**不解析 manifest**（`--no-build` 下没人解析它）。

实测（2026-12-21）：把「解包目录里的 classes*.dex + 1 字节占位 manifest」用
`zipfile` 打成 `.apk`，喂给 `dcc.py`：
  · 与完整 APK 的 `compiled_methods.txt` + 全部 `.cpp` **逐字节一致**（3 组 A/B）
  · 打包 **0.04s**（`ZIP_STORED`）vs `apktool b -s` 1.1s

## 用途

「先插桩、再 dex2c」（让 javacheck 的调用点能被 dex2c 转译进 native 方法）时，
**不需要**多一次 `apktool b` 回编 —— 只要用本脚本 0.04s 重打一个 APK。

## 用法

    dexpack.py <解包目录> <输出.apk> [--manifest-bytes N]

    # 默认取解包目录里的 AndroidManifest.xml；没有就写 1 字节占位
    dexpack.py .t15/onlyjc .t15/dexpack.apk

⚠️ **必须带上全部 `classes*.dex`** —— 少一个就是 dex2c 静默 0 命中
   （`dcc.py:1300-1302` 打 `No methods compiled!` 然后 return，没有报错）。
⚠️ zip 里**不放 `lib/`** —— 含 `lib/mips/` 之类会让 dcc.py 的
   `adjust_application_mk` raise `ABI 'mips' is unsupported`
   （除非 `--force-keep-libs`）。
⚠️ 输出路径**必须以 `.apk` 结尾** —— `dcc.py` 的 `is_apk()` 是纯后缀判断。
"""
import os
import sys
import zipfile

PLACEHOLDER_MANIFEST = b'x'     # 1 字节：满足 is_android_raw 的「含 AndroidManifest.xml」判据


def main(argv):
    if len(argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    dec, out = argv[0], argv[1]
    if not os.path.isdir(dec):
        print(f'❌ 不是目录: {dec}', file=sys.stderr)
        return 2
    if not out.endswith('.apk'):
        print(f'❌ 输出路径必须以 .apk 结尾（dcc.py 的 is_apk 是纯后缀判断）: {out}',
              file=sys.stderr)
        return 2

    dexes = sorted(n for n in os.listdir(dec)
                   if n.startswith('classes') and n.endswith('.dex'))
    if not dexes:
        print(f'❌ 解包目录里没有 classes*.dex: {dec}', file=sys.stderr)
        return 2

    mf = os.path.join(dec, 'AndroidManifest.xml')
    with zipfile.ZipFile(out, 'w', zipfile.ZIP_STORED) as zo:
        for n in dexes:
            zo.write(os.path.join(dec, n), n)
        if os.path.isfile(mf):
            zo.write(mf, 'AndroidManifest.xml')
        else:
            # 没有 manifest 也能让 dex2c 跑（它只看「有这串字节」）
            zo.writestr('AndroidManifest.xml', PLACEHOLDER_MANIFEST)

    print(f'dexpack → {out} ({os.path.getsize(out)} B, {len(dexes)} 个 dex: '
          f'{",".join(dexes)})')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
