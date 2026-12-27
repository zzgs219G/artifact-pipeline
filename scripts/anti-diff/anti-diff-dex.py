#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""anti-diff-dex.py — 防对比混淆的**dex 字节层**入口（不反汇编 smali）。

替代 `anti-diff.py` 的「apktool 反汇编 → 改 smali → 回编」慢路径：
直接改解包目录根部的 `classes*.dex`（`apktool d -r -s` 解出的形态），
再 `apktool b` 只做 ZIP 打包。云端实测：smali 路径 anti-diff 136s，
本路径在 7.26MB `classes.dex` 上约 5s。

真正的指令改写实现有两条路：
  · **Rust 核心** `scripts/anti-diff/antidiff/`（`build-antidiff.sh` 编出
    `rust-antidiff` 可执行文件，默认优先用）——直接改 dex 二进制，池子表原样保留，
    只重写 code_item/class_data；97MB 包实测 ~3s（Java 桥 ~75s）。
  · Java 桥 `AntiDiffBridge.java`（dexlib2 的 MutableMethodImplementation + DexPool）
    ——Rust 二进制不存在 / 不支持该 dex 版本 / 运行失败时自动回落。

本脚本只负责：
  ① 优先调 Rust 可执行文件处理目录下全部 `classes*.dex`；失败则回落 Java（Rust 侧
     先写临时文件、全部成功才替换，失败不会留下半成品被 Java 二次变换）
  ② 回落时按需编译 Java 桥（缓存在 `scripts/anti-diff/classes/`，不进 git）

用法：
    anti-diff-dex.py <解包目录> [--seed N] [--max-cond-flip 3] [--no-f]
"""
import argparse
import os
import subprocess
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(os.path.dirname(_HERE))
_JAR = os.path.join(_ROOT, 'tools', 'smali-dexlib2.jar')
_SRC = os.path.join(_HERE, 'AntiDiffBridge.java')
_CLS = os.path.join(_HERE, 'classes')
_DST = os.path.join(_CLS, 'dexbytes', 'AntiDiffBridge.class')
_RUST_BIN = os.path.join(_HERE, 'rust-antidiff')


def _rust_bin_ready():
    rb = os.environ.get('ANTIDIFF_RUST_BIN', _RUST_BIN)
    return bool(rb) and os.path.isfile(rb) and os.access(rb, os.X_OK)


# 给 scripts/dev/rust-status.py 看「这个核心当前会走谁」（rust / java）
BACKEND = ('rust' if (os.environ.get('ANTIDIFF_DISABLE_RUST', '') not in ('1', 'true', 'yes')
                      and _rust_bin_ready()) else 'java')


def _ensure_bridge():
    if os.path.isfile(_DST) and os.path.getmtime(_DST) >= os.path.getmtime(_SRC):
        return True
    os.makedirs(_CLS, exist_ok=True)
    r = subprocess.run(
        ['javac', '-cp', _JAR, '-d', _CLS, _SRC],
        capture_output=True, text=True)
    if r.returncode != 0:
        print('❌ 编译 AntiDiffBridge 失败: ' + (r.stderr or '')[:800], file=sys.stderr)
        return False
    return True


def main(argv=None):
    ap = argparse.ArgumentParser(description='anti-diff 防对比混淆（dex 字节层）')
    ap.add_argument('decompiled', help='apktool -r -s 解包目录（根部有 classes*.dex）')
    ap.add_argument('--seed', type=lambda x: int(x, 0), default=0,
                    help='确定性种子（默认 0）')
    ap.add_argument('--max-cond-flip', type=int, default=3,
                    help='单方法最多反折条件分支数（默认 3）')
    ap.add_argument('--no-f', action='store_true', help='关闭变换 F（shl⇄mul）')
    ap.add_argument('--no-d', action='store_true', help='关闭变换 D（寄存器重编号）')
    ap.add_argument('--no-c0', action='store_true', help='关闭变换 C0（locals 提升）')
    ap.add_argument('--no-e', action='store_true', help='关闭变换 E（条件反折）')
    args = ap.parse_args(argv)

    root = os.path.abspath(args.decompiled)
    if not os.path.isdir(root):
        print(f'❌ 解包目录不存在: {root}', file=sys.stderr)
        return 1
    dexes = sorted(n for n in os.listdir(root)
                   if n.endswith('.dex') and os.path.isfile(os.path.join(root, n)))
    if not dexes:
        print(f'⚠️ 解包目录没有 classes*.dex（不是 -s 模式解出来的？）: {root}',
              file=sys.stderr)
        return 0
    rust_bin = os.environ.get('ANTIDIFF_RUST_BIN', _RUST_BIN)
    disable_rust = os.environ.get('ANTIDIFF_DISABLE_RUST', '') in ('1', 'true', 'yes')
    if (not disable_rust) and rust_bin and os.path.isfile(rust_bin) and os.access(rust_bin, os.X_OK):
        rcmd = [rust_bin, '--dir', root, '--seed', str(args.seed),
                '--max-cond-flip', str(args.max_cond_flip)]
        if args.no_f:
            rcmd.append('--no-f')
        if args.no_d:
            rcmd.append('--no-d')
        if args.no_c0:
            rcmd.append('--no-c0')
        if args.no_e:
            rcmd.append('--no-e')
        rr = subprocess.run(rcmd)
        if rr.returncode == 0:
            return 0
        print(f'⚠️ Rust anti-diff 失败（rc={rr.returncode}），回落 Java 桥', file=sys.stderr)
    if not _ensure_bridge():
        return 1
    cp = os.pathsep.join([_JAR, _CLS])
    cmd = ['java', '-cp', cp, 'dexbytes.AntiDiffBridge',
           '--dir', root, '--seed', str(args.seed),
           '--max-cond-flip', str(args.max_cond_flip)]
    if args.no_f:
        cmd.append('--no-f')
    if args.no_d:
        cmd.append('--no-d')
    if args.no_c0:
        cmd.append('--no-c0')
    if args.no_e:
        cmd.append('--no-e')
    r = subprocess.run(cmd)
    return r.returncode


if __name__ == '__main__':
    sys.exit(main())
