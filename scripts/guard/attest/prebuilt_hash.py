#!/usr/bin/env python3
"""prebuilt_hash.py — Key Attestation 预编译静态库（mbedtls + aidl_gen + 固定 attest 源）的源码指纹。

预编译库只覆盖与「每包参数」无关的 57 个编译单元（每个 ABI）：
  · attest/third_party/mbedtls/library/*.c（24）
  · attest/aidl_gen/src/*.cpp（27）
  · attest/src/{attest_verify.c,attest_retry.c,attest_keystore2.cpp,
                attest_binder_shim.cpp,attest_cxx_stubs.c,ndk_shims.cpp}（6）
不覆盖：
  · attest_entry.c（include 每包生成的 attest_expected.h）
  · guard 的 sig_check.c / sig_guard2.c / nc_link*.c / nc_log.c 等（每包随机/证书哈希）

用法：
  python3 scripts/guard/attest/prebuilt_hash.py --hash
  python3 scripts/guard/attest/prebuilt_hash.py --write <prebuilt_dir>
  python3 scripts/guard/attest/prebuilt_hash.py --check <prebuilt_dir>
"""
import argparse
import hashlib
import os
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

# 改编译参数（lib-ndk.sh 的 APP_CFLAGS/APP_CPPFLAGS）时必须同步递增
FLAGS_VERSION = 'v1-2027-01-01-r29'

ABIS = ('armeabi-v7a', 'arm64-v8a')
LIB_NAME = 'libnc_attest_pre.a'

FIXED_SOURCES = [
    'scripts/guard/attest/src/attest_verify.c',
    'scripts/guard/attest/src/attest_verify.h',
    'scripts/guard/attest/src/attest_roots.h',
    'scripts/guard/attest/src/attest_retry.c',
    'scripts/guard/attest/src/attest_retry.h',
    'scripts/guard/attest/src/attest_keystore2.cpp',
    'scripts/guard/attest/src/attest_keystore2.h',
    'scripts/guard/attest/src/attest_binder_shim.cpp',
    'scripts/guard/attest/src/attest_cxx_stubs.c',
    'scripts/guard/attest/src/ndk_shims.cpp',
]
FIXED_DIRS = [
    'scripts/guard/attest/aidl_gen',
    'scripts/guard/attest/third_party/mbedtls',
]
NOX_LAYOUT_REL = 'nox/so-guard/nc_guard_layout.h'


def _walk_files(rel_dir):
    base = os.path.join(ROOT, rel_dir)
    out = []
    for dirpath, _dirnames, filenames in os.walk(base):
        for fn in filenames:
            if fn.endswith(('.pyc', '.pyo')):
                continue
            p = os.path.join(dirpath, fn)
            rel = os.path.relpath(p, ROOT).replace(os.sep, '/')
            out.append(rel)
    return out


def _nox_layout_bytes():
    local = os.path.join(ROOT, 'tools', 'nox', 'so-guard', 'nc_guard_layout.h')
    if os.path.isfile(local):
        return open(local, 'rb').read()
    zpath = os.path.join(ROOT, 'tools', 'nox.zip')
    if not os.path.isfile(zpath):
        raise FileNotFoundError('缺 tools/nox.zip，无法读取 nc_guard_layout.h')
    with zipfile.ZipFile(zpath) as z:
        return z.read(NOX_LAYOUT_REL)


def source_entries():
    entries = []
    for rel in FIXED_SOURCES:
        p = os.path.join(ROOT, rel)
        if not os.path.isfile(p):
            raise FileNotFoundError(rel)
        entries.append((rel, open(p, 'rb').read()))
    for d in FIXED_DIRS:
        for rel in _walk_files(d):
            entries.append((rel, open(os.path.join(ROOT, rel), 'rb').read()))
    entries.append(('tools/nox/so-guard/nc_guard_layout.h', _nox_layout_bytes()))
    entries.sort(key=lambda kv: kv[0])
    return entries


def compute_hash():
    h = hashlib.sha256()
    h.update(FLAGS_VERSION.encode('utf-8') + b'\0')
    for rel, data in source_entries():
        h.update(rel.encode('utf-8') + b'\0')
        h.update(str(len(data)).encode('ascii') + b'\0')
        h.update(data)
    return h.hexdigest()


def read_info(prebuilt_dir):
    p = os.path.join(prebuilt_dir, 'BUILD_INFO')
    info = {}
    if not os.path.isfile(p):
        return info
    for line in open(p, encoding='utf-8'):
        if '=' in line:
            k, v = line.strip().split('=', 1)
            info[k.strip()] = v.strip()
    return info


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--hash', action='store_true')
    ap.add_argument('--write', metavar='DIR')
    ap.add_argument('--check', metavar='DIR')
    args = ap.parse_args()
    cur = compute_hash()
    if args.hash:
        print(cur)
        return 0
    if args.write:
        os.makedirs(args.write, exist_ok=True)
        info = read_info(args.write)
        info['source_hash'] = cur
        info['flags_version'] = FLAGS_VERSION
        info['ndk'] = os.environ.get('PREBUILT_NDK_LABEL', 'r29')
        for abi in ABIS:
            p = os.path.join(args.write, abi, LIB_NAME)
            if os.path.isfile(p):
                info[f'sha256_{abi}'] = hashlib.sha256(open(p, 'rb').read()).hexdigest()
        with open(os.path.join(args.write, 'BUILD_INFO'), 'w', encoding='utf-8') as f:
            for k in sorted(info):
                f.write(f'{k}={info[k]}\n')
        print(cur)
        return 0
    if args.check:
        info = read_info(args.check)
        if not info:
            print(f'缺 BUILD_INFO: {args.check}', file=sys.stderr)
            return 1
        if info.get('flags_version') != FLAGS_VERSION:
            print(f'flags_version 过期: {info.get("flags_version")} != {FLAGS_VERSION}', file=sys.stderr)
            return 1
        if info.get('source_hash') != cur:
            print(f'预编译源码指纹过期: {info.get("source_hash")} != {cur}', file=sys.stderr)
            return 1
        if info.get('ndk') != 'r29':
            print(f'预编译库 NDK 不是 r29: {info.get("ndk")}', file=sys.stderr)
            return 1
        ndk_home = os.environ.get('ANDROID_NDK_HOME') or os.environ.get('ANDROID_NDK_ROOT')
        if ndk_home:
            sp = os.path.join(ndk_home, 'source.properties')
            try:
                rev = ''
                for line in open(sp, encoding='utf-8', errors='ignore'):
                    if line.startswith('Pkg.Revision'):
                        rev = line.split('=', 1)[1].strip()
                        break
            except OSError:
                rev = ''
            if not rev.startswith('29.'):
                print(f'当前 NDK 不是 r29（Pkg.Revision={rev or "未知"}），回落源码编译', file=sys.stderr)
                return 1
        for abi in ABIS:
            p = os.path.join(args.check, abi, LIB_NAME)
            if not os.path.isfile(p) or os.path.getsize(p) == 0:
                print(f'缺预编译静态库: {p}', file=sys.stderr)
                return 1
            want = info.get(f'sha256_{abi}')
            got = hashlib.sha256(open(p, 'rb').read()).hexdigest()
            if not want or want != got:
                print(f'预编译静态库 sha256 不符: {abi} want={want} got={got}', file=sys.stderr)
                return 1
        return 0
    ap.print_help()
    return 2


if __name__ == '__main__':
    sys.exit(main())
