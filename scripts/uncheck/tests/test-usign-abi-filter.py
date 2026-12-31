#!/usr/bin/env python3
"""test-usign-abi-filter.py — libusign.so 必须按原包 ABI 投放（不硬塞双 ABI）

背景（2026-12-31 审查 P0）：
  纯 32 位 App（仅 lib/armeabi-v7a/*.so）若被无条件塞入 lib/arm64-v8a/libusign.so，
  系统会选 64 位为主 ABI，业务 .so 在 arm64 目录下不存在 → 启动即
  UnsatisfiedLinkError 崩溃。run.py 现由 pick_libusign_abis() 决定投放目标。

判据：
  ① 原包仅 armeabi-v7a → 只投 armeabi-v7a（这是本次 P0 的核心）；
  ② 原包仅 arm64-v8a → 只投 arm64-v8a；
  ③ 原包双 ABI → 双投；
  ④ 原包纯 Java（没有任何 native .so）→ 双投（无业务 .so 可冲突）；
  ⑤ 原包仅 x86/x86_64（我们不支持的 ABI）→ 一个都不投，不改变原 ABI 集合；
  ⑥ 非 .so 条目不算 native 库（只有 lib/armeabi-v7a/notes.txt 时按纯 Java 处理）；
  ⑦ run.py 投放路径确实调用 pick_libusign_abis()，且没有恢复成硬编码双循环；
  ⑧ 只有真的投了 libusign.so 才改写 extractNativeLibs（x86-only/ --java-only 不白改）。

用法: python3 scripts/uncheck/tests/test-usign-abi-filter.py
"""
import importlib.util
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
RUNPY = os.path.join(ROOT, "scripts", "uncheck", "run.py")

passed, failed = [], []


def chk(name, cond, detail=""):
    (passed if cond else failed).append(name)
    print(f"  {'✅' if cond else '❌'} {name}" + (f"  {detail}" if detail and not cond else ""))


def load_runpy():
    spec = importlib.util.spec_from_file_location("uncheck_run_abi_test", RUNPY)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main():
    mod = load_runpy()
    pick = mod.pick_libusign_abis

    print("[①~⑥ pick_libusign_abis 行为]")
    cases = [
        ("仅 32 位 native 包 → 只投 armeabi-v7a",
         ["classes.dex", "lib/armeabi-v7a/libfoo.so", "lib/armeabi-v7a/libbar.so"],
         [("armeabi-v7a", "libusign_armv7.so")]),
        ("仅 64 位 native 包 → 只投 arm64-v8a",
         ["classes.dex", "lib/arm64-v8a/libfoo.so"],
         [("arm64-v8a", "libusign_arm64.so")]),
        ("双 ABI native 包 → 双投",
         ["lib/arm64-v8a/libfoo.so", "lib/armeabi-v7a/libbar.so"],
         [("arm64-v8a", "libusign_arm64.so"), ("armeabi-v7a", "libusign_armv7.so")]),
        ("纯 Java 包（无 native .so）→ 双投",
         ["classes.dex", "AndroidManifest.xml", "resources.arsc"],
         [("arm64-v8a", "libusign_arm64.so"), ("armeabi-v7a", "libusign_armv7.so")]),
        ("仅 x86_64 native 包 → 不投（保持原 ABI 集合）",
         ["lib/x86_64/libfoo.so"],
         []),
        ("只有 lib/armeabi-v7a 非 .so 条目 → 视为纯 Java 双投",
         ["lib/armeabi-v7a/notes.txt", "lib/x86_64/readme.txt"],
         [("arm64-v8a", "libusign_arm64.so"), ("armeabi-v7a", "libusign_armv7.so")]),
    ]
    for name, names, want in cases:
        got = pick(names)
        chk(name, got == want, f"got={got} want={want}")

    print("[⑦ 投放路径接入 + 防回退]")
    src = open(RUNPY, encoding="utf-8").read()
    chk("投放前调用 pick_libusign_abis(src_names)",
        bool(re.search(r"target_abis\s*=\s*pick_libusign_abis\(\s*src_names\s*\)", src)))
    # 反回退：旧的硬编码双 ABI 循环不能再出现
    chk("无硬编码双 ABI 投放循环",
        "for abi, so_name in (('arm64-v8a', 'libusign_arm64.so')," not in src
        and 'for abi, so_name in (("arm64-v8a", "libusign_arm64.so"),' not in src)
    chk("按 target_abis 投放",
        bool(re.search(r"for abi, so_name in target_abis:", src)))

    print("[⑧ extractNativeLibs 仅在真投 so 时改写]")
    chk("改写条件为 native_so_added（非 USIGN_NO_NATIVE 反向判断）",
        bool(re.search(r"if native_so_added:\s*\n\s*import subprocess as _sp", src)))
    chk("投放成功才置 native_so_added = True",
        bool(re.search(r"replaced\[f'lib/\{abi\}/libusign\.so'\]\s*=\s*f\.read\(\)\s*\n\s*native_so_added\s*=\s*True", src)))

    print(f"=== 结果: {len(passed)} 通过, {len(failed)} 失败 ===")
    if failed:
        print("❌ 失败项: " + ", ".join(failed), file=sys.stderr)
        return 1
    print("✅ test-usign-abi-filter.py 全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
