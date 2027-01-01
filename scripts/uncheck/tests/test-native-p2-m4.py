#!/usr/bin/env python3
"""test-native-p2-m4.py — native P2 修复回归（M4）

覆盖：
  ① memfd 用 MFD_CLOEXEC 创建；memfd 模式下 exec 参数/环境不再改写为
     /proc/self/fd/N（fd 不再被 exec 子进程继承，避免死路径）。
  ② RWX 硬化策略：只硬化本 libusign 静态链入 shadowhook 自己 mmap 的
     trampoline 页 + libc.so/linker 文件页；不碰 App 自带另一份 shadowhook
     的同名页，也不按 /system/、/apex/ 大范围去 W。
  ③ sh_trampo.c 记录并导出自家 mmap 页；已提交 libusign 产物含该符号。
  ④ 宿主可执行策略测试 + --self-mutation 变异必须变红。

用法: python3 scripts/uncheck/tests/test-native-p2-m4.py
"""
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
C_DIR = os.path.join(ROOT, "scripts", "uncheck", "payload", "c")
SH_DIR = os.path.join(ROOT, "scripts", "uncheck", "payload", "third_party", "shadowhook")
LIB_DIR = os.path.join(ROOT, "scripts", "uncheck", "payload", "lib")

HARNESS_C = r"""
#include <stdio.h>
#include "rwx_policy.h"

static int fail;
static void ck(int got, int want, const char *msg) {
    if (got != want) { fprintf(stderr, "FAIL %s: got=%d want=%d\n", msg, got, want); fail++; }
}

int main(void) {
    uintptr_t os[2] = { 0x7000000000ULL, 0x7000004000ULL };
    uintptr_t oe[2] = { 0x7000001000ULL, 0x7000005000ULL };

    ck(usign_rwx_should_harden(0x7000000000ULL, 0x7000001000ULL,
        "[anon:shadowhook-enter]", os, oe, 2), 1, "own trampoline hardened");
    ck(usign_rwx_should_harden(0x7000000000ULL, 0x7000001000ULL,
        "[anon:shadowhook-island]", os, oe, 2), 1, "own island hardened");
    ck(usign_rwx_should_harden(0x7000000000ULL, 0x7000001000ULL,
        "  [anon:shadowhook-hub-trampo]", os, oe, 2), 1, "own hub hardened (leading spaces)");
    /* 另一份 shadowhook（非自家地址）即使同名也不碰 */
    ck(usign_rwx_should_harden(0x7100000000ULL, 0x7100001000ULL,
        "[anon:shadowhook-enter]", os, oe, 2), 0, "foreign shadowhook page untouched");
    ck(usign_rwx_should_harden(0x7000002000ULL, 0x7000003000ULL,
        "[anon:shadowhook-enter]", os, oe, 2), 0, "same-name page inside gap untouched");
    /* 其它匿名 RWX 页（JIT 等）不碰 */
    ck(usign_rwx_should_harden(0x7200000000ULL, 0x7200001000ULL,
        "[anon:jit-cache]", os, oe, 2), 0, "other anon untouched");
    /* libc / linker 文件页硬化 */
    ck(usign_rwx_should_harden(0x7300000000ULL, 0x7300001000ULL,
        "/apex/com.android.runtime/lib64/bionic/libc.so", os, oe, 2), 1, "libc under apex hardened");
    ck(usign_rwx_should_harden(0x7300000000ULL, 0x7300001000ULL,
        "/apex/com.android.runtime/bin/linker64", os, oe, 2), 1, "linker hardened");
    ck(usign_rwx_should_harden(0x7300000000ULL, 0x7300001000ULL,
        "/system/lib64/libc.so", os, oe, 2), 1, "libc under system hardened");
    /* 不再按 /system/、/apex/ 大范围误伤数据 RWX 页 */
    ck(usign_rwx_should_harden(0x7300000000ULL, 0x7300001000ULL,
        "/system/lib64/libvendor-data.so", os, oe, 2), 0, "system data rwx untouched");
    ck(usign_rwx_should_harden(0x7300000000ULL, 0x7300001000ULL,
        "/apex/com.vendor/lib64/libfoo.so", os, oe, 2), 0, "apex other lib untouched");
    ck(usign_rwx_should_harden(0x7300000000ULL, 0x7300001000ULL,
        "", os, oe, 2), 0, "empty name untouched");
    ck(usign_rwx_should_harden(0x7300000000ULL, 0x7300001000ULL,
        NULL, os, oe, 2), 0, "null name untouched");
    if (fail) return 1;
    printf("rwx policy checks OK\n");
    return 0;
}
"""


def pick_host_cc():
    if os.environ.get("NC_TEST_HOST_CC"):
        return os.environ["NC_TEST_HOST_CC"]
    r = subprocess.run(["bash", "-c",
                        f'source "{os.path.join(ROOT, "scripts", "lib", "host-cc.sh")}" && nc_pick_host_cc'],
                       capture_output=True, text=True)
    cc = r.stdout.strip().splitlines()[-1] if r.stdout.strip() else ""
    if not cc or not shutil.which(cc):
        raise RuntimeError("nc_pick_host_cc 未找到可用 host 编译器: " + r.stderr)
    return cc


def run_policy(policy_override=None):
    with tempfile.TemporaryDirectory(prefix="m4-policy-") as w:
        src = policy_override or os.path.join(C_DIR, "rwx_policy.h")
        shutil.copy(src, os.path.join(w, "rwx_policy.h"))
        open(os.path.join(w, "harness.c"), "w").write(HARNESS_C)
        out = os.path.join(w, "harness")
        cc = pick_host_cc()
        r = subprocess.run([cc, "-O1", "-Wall", "-Werror", f"-I{w}",
                            os.path.join(w, "harness.c"), "-o", out],
                           capture_output=True, text=True)
        if r.returncode != 0:
            return False, "compile failed: " + r.stderr
        p = subprocess.run([out], capture_output=True, text=True, timeout=10)
        return p.returncode == 0, p.stdout + p.stderr


def main():
    if "--self-mutation" in sys.argv:
        print("=== 反向验证：策略变异必须让测试变红 ===")
        src = open(os.path.join(C_DIR, "rwx_policy.h"), encoding="utf-8").read()
        muts = [
            ("匿名页不再校验自家范围（误伤另一份 shadowhook）",
             src.replace("if (start < own_end[i] && end > own_start[i]) return 1;",
                         "return 1;")),
            ("恢复按 /apex/ 大范围硬化",
             src.replace('if (strstr(name, "linker") != NULL) return 1;',
                         'if (strstr(name, "linker") != NULL) return 1;\n    if (strstr(name, "/apex/") != NULL) return 1;')),
            ("恢复按 /system/ 大范围硬化",
             src.replace('if (strstr(name, "linker") != NULL) return 1;',
                         'if (strstr(name, "linker") != NULL) return 1;\n    if (strstr(name, "/system/") != NULL) return 1;')),
        ]
        all_ok = True
        for label, code in muts:
            if code == src:
                print(f"  ❌ 变异未命中: {label}")
                all_ok = False
                continue
            with tempfile.TemporaryDirectory(prefix="m4-mut-") as mw:
                mp = os.path.join(mw, "rwx_policy.h")
                open(mp, "w").write(code)
                ok, detail = run_policy(mp)
                red = not ok
                print(f"  {'✅' if red else '❌'} 变异[{label}] → {'变红' if red else '假绿！'}")
                if not red:
                    all_ok = False
        if not all_ok:
            sys.exit(1)
        print("✅ 策略反向验证通过：全部变异均被测试抓红")
        return

    print("[① 宿主策略行为测试]")
    ok, detail = run_policy()
    print(("  ✅ " if ok else "  ❌ ") + detail.strip().replace("\n", " | "))
    if not ok:
        sys.exit(1)

    print("[② 源码/产物断言]")
    us = open(os.path.join(C_DIR, "usign_hook.c"), encoding="utf-8").read()
    sh_c = open(os.path.join(SH_DIR, "common", "sh_trampo.c"), encoding="utf-8").read()
    sh_h = open(os.path.join(SH_DIR, "common", "sh_trampo.h"), encoding="utf-8").read()
    checks = [
        ("usign_hook.c 引入 rwx_policy.h", '#include "rwx_policy.h"' in us),
        ("memfd_create 使用 MFD_CLOEXEC（不是 0）",
         'syscall(__NR_memfd_create, "sigfix-origin.apk", MFD_CLOEXEC)' in us
         and "MFD_CLOEXEC 0x0001U" in us
         and 'syscall(__NR_memfd_create, "sigfix-origin.apk", 0)' not in us),
        ("memfd 模式下 exec argv/envp 不改写为死路径",
         "if (s_rep_is_memfd) return NULL;" in us
         and us.count("if (s_rep_is_memfd) return NULL;") >= 2),
        ("harden 使用自家页范围 + 统一策略函数",
         "sh_trampo_get_own_pages(own_start, own_end, 64)" in us
         and "usign_rwx_should_harden(start, end, path," in us),
        ("harden 不再按 /system//apex/ 或通用 shadowhook 字符串扫",
         'strstr(name, "/apex/")' not in us
         and 'strstr(name, "/system/")' not in us
         and 'strstr(name, "shadowhook")' not in us),
        ("sh_trampo.c 记录自家 mmap 页并导出查询函数",
         "sh_trampo_own_record(new_ptr_prctl, trampo_page_size);" in sh_c
         and "size_t sh_trampo_get_own_pages(" in sh_c
         and "sh_trampo_get_own_pages(uintptr_t *starts" in sh_h),
    ]
    failed = 0
    for name, cond in checks:
        print(f"  {'✅' if cond else '❌'} {name}")
        if not cond:
            failed += 1
    for abi in ("arm64", "armv7"):
        p = os.path.join(LIB_DIR, f"libusign_{abi}.so")
        exists = os.path.isfile(p) and os.path.getsize(p) > 100000
        print(f"  {'✅' if exists else '❌'} 已提交 libusign_{abi}.so 存在且非空")
        if not exists:
            failed += 1
        else:
            r = subprocess.run(["nm", p], capture_output=True, text=True)
            has = "sh_trampo_get_own_pages" in r.stdout
            print(f"  {'✅' if has else '❌'} libusign_{abi}.so 含 sh_trampo_get_own_pages 符号")
            if not has:
                failed += 1
    if failed:
        sys.exit(1)
    print("✅ test-native-p2-m4.py 全部通过")


if __name__ == "__main__":
    main()
