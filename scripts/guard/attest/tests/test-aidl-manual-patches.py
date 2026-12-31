#!/usr/bin/env python3
"""test-aidl-manual-patches.py — aidl_gen 手工补丁必须还在（重生成会丢）

背景（2026-12-31 审查 U10）：
  aidl --lang=ndk 重生成会覆盖三个接口 cpp 的手工补丁：
  ① 顶部 pthread.h
  ② _g_clazz 初始化为 nullptr + fromBinder 互斥锁惰性 defineClass
     （旧 pthread_once 首次失败会把 once 固化，永远 nullptr）
  ③ readFromParcel wire null 返回 STATUS_OK（兼容 @nullable 字段）
  丢补丁后 fromBinder 全返回 null → attest 静默失效。

用法: python3 scripts/guard/attest/tests/test-aidl-manual-patches.py
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(HERE))))
A = os.path.join(ROOT, "scripts", "guard", "attest")
FILES = ["IKeystoreOperation", "IKeystoreSecurityLevel", "IKeystoreService"]

passed, failed = [], []


def chk(name, cond, detail=""):
    (passed if cond else failed).append(name)
    print(f"  {'✅' if cond else '❌'} {name}" + (f"  {detail}" if detail and not cond else ""))


def main():
    for f in FILES:
        p = os.path.join(A, "aidl_gen", "src", f + ".cpp")
        s = open(p, encoding="utf-8").read()
        clazz = f"_g_aidl_android_system_keystore2_{f}_clazz"
        print(f"[{f}]")
        chk("含 #include <pthread.h>", "#include <pthread.h>" in s[:200])
        chk(f"{clazz} 初始化为 nullptr（不在文件级 defineClass）",
            f"static AIBinder_Class* {clazz} = nullptr;" in s
            and f"static AIBinder_Class* {clazz} = ::ndk::ICInterface::defineClass" not in s)
        chk("fromBinder 用互斥锁 + 非空缓存（无 pthread_once）",
            "PTHREAD_MUTEX_INITIALIZER" in s
            and "pthread_mutex_lock(&clazz_mu)" in s
            and not re.search(r"pthread_once\s*\(", s)
            and "pthread_once_t" not in s
            and f"if ({clazz} == nullptr)" in s)
        chk("associateClass 失败返回 nullptr",
            "if (!AIBinder_associateClass(binder.get(), clazz)) {" in s
            and "return nullptr;" in s)
        chk("readFromParcel 对 wire null 返回 STATUS_OK 且 *instance = nullptr",
            "if (binder.get() == nullptr) {" in s
            and s.count("*instance = nullptr;") >= 1
            and "return STATUS_OK;" in s)

    print("[README 补丁清单留档]")
    rd = open(os.path.join(A, "README.md"), encoding="utf-8").read()
    chk("README 有手工补丁清单章节",
        "aidl_gen 手工补丁清单" in rd and "重新生成" in rd)
    chk("README 列出三个接口文件",
        all(f in rd for f in FILES))
    chk("README 警告 pthread_once 首次失败固化",
        "pthread_once" in rd and "首次失败" in rd)
    chk("README 写明 wire null 返回 STATUS_OK",
        "@nullable" in rd or "wire null" in rd)

    print(f"=== 结果: {len(passed)} 通过, {len(failed)} 失败 ===")
    if failed:
        print("❌ 失败项: " + ", ".join(failed), file=sys.stderr)
        return 1
    print("✅ test-aidl-manual-patches.py 全部通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
