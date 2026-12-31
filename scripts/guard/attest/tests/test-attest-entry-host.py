#!/usr/bin/env python3
"""test-attest-entry-host.py — attest_entry.c 编排与杀进程判据宿主测试

链接生产 `src/attest_entry.c` 临时副本（`-DNC_ATTEST_HOST_TEST`），mock
keystore2 生成与 verify_chain 返回值，在**独立子进程**中跑（子进程被杀不影响测试器），
断言「被杀（SIGABRT 或退出码 139）」与「存活并返回 NA/ERR/OK 对应码」精确对应。

覆盖：
  - gr<0（keystore2 服务错误）→ 存活返回 ERR，不杀
  - gr>0（平台无 keystore2）→ 存活返回 NA，不杀
  - gr=0 且 verify=TAMPER → **必杀**（承重反向用例，防「恒不杀假存活」）
  - gr=0 且 verify=ERR/NA → 不杀
  - 多 hash 交叉：hash0 NA（签名匹配包名未中）+ 其余 hash TAMPER → 整体 NA 不杀（saw_na 优先）
  - 多包名候选（真实 maps + cmdline 双候选）：候选 1 TAMPER、候选 2 OK → 继续试到 OK 放行

`--self-mutation`：在临时副本注入变异（gr<0 改回 kill、TAMPER 不 kill、saw_tamper 优先于 saw_na），
断言本测试**必变红**。
"""
import os
import shutil
import signal
import subprocess
import sys
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", ".."))
HERE = os.path.join(ROOT, "scripts", "guard", "attest")
SRC = os.path.join(HERE, "src")
NOX_INC = os.path.join(ROOT, "tools", "nox", "so-guard")

HARNESS_C = """
int nc_attest_run_once(void);
int main(void) { return nc_attest_run_once(); }
"""

MOCK_C = r"""
#include <stdlib.h>
#include <string.h>
#include "attest_keystore2.h"
#include "attest_verify.h"

int nc_attest_keystore2_generate(const char *package_name, uint32_t uid,
                                 const uint8_t *challenge, size_t challenge_len,
                                 nc_attest_chain_t *out, char *reason, size_t reason_len) {
    (void)package_name; (void)uid; (void)challenge; (void)challenge_len;
    (void)reason; (void)reason_len;
    const char *g = getenv("MOCK_GR");
    int gr = g ? atoi(g) : 0;
    if (gr != 0) return gr;
    out->certs = (uint8_t **)malloc(sizeof(uint8_t *));
    out->cert_lens = (size_t *)malloc(sizeof(size_t));
    out->certs[0] = (uint8_t *)malloc(16);
    memset(out->certs[0], 0xAB, 16);
    out->cert_lens[0] = 16;
    out->cert_count = 1;
    return 0;
}

void nc_attest_chain_free(nc_attest_chain_t *c) {
    if (!c) return;
    for (size_t i = 0; i < c->cert_count; i++) free(c->certs[i]);
    free(c->certs); free(c->cert_lens);
    c->certs = NULL; c->cert_lens = NULL; c->cert_count = 0;
}

int nc_attest_verify_chain(const nc_attest_input *in, char *reason, size_t reason_len) {
    (void)reason; (void)reason_len;
    const char *mode = getenv("MOCK_VMODE");
    if (!mode) return atoi(getenv("MOCK_VR"));
    if (strcmp(mode, "hash_mix") == 0) {
        if (in->expected_cert_sha256[0] == 0x11)
            return atoi(getenv("MOCK_H0_VR"));
        return NC_ATTEST_TAMPER;   /* 其它 hash 不匹配原签名摘要 */
    }
    if (strcmp(mode, "pkg_map") == 0) {
        /* 包名为 com.real.pkg → OK；其它 → MOCK_OTHER_VR */
        if (in->package_name_len == 12
            && memcmp(in->package_name, "com.real.pkg", 12) == 0)
            return NC_ATTEST_OK;
        return atoi(getenv("MOCK_OTHER_VR"));
    }
    return NC_ATTEST_ERR;
}
"""


def pick_host_cc():
    """统一走仓库 scripts/lib/host-cc.sh 的 nc_pick_host_cc（避免选中 CI 的 NDK aarch64 转发 clang）。"""
    if os.environ.get("NC_TEST_HOST_CC"):
        return os.environ["NC_TEST_HOST_CC"]
    r = subprocess.run(["bash", "-c",
                        f'source "{os.path.join(ROOT, "scripts", "lib", "host-cc.sh")}" && nc_pick_host_cc'],
                       capture_output=True, text=True)
    cc = r.stdout.strip().splitlines()[-1] if r.stdout.strip() else ""
    if not cc or not shutil.which(cc):
        raise RuntimeError("nc_pick_host_cc 未找到可用 host 编译器: " + r.stderr)
    return cc

def run(cmd, env=None):
    return subprocess.run(cmd, capture_output=True, text=True, env=env)


def build_case(w, src_c, multi_hash=False):
    sub = os.path.join(w, "mh" if multi_hash else "sh")
    os.makedirs(sub, exist_ok=True)
    if multi_hash:
        hdr = """#pragma once
#define ATTEST_EXPECTED_CERT_COUNT 3
static const unsigned char ATTEST_EXPECTED_CERT_SHA256[3][32] = {
    { [0 ... 31] = 0x11 }, { [0 ... 31] = 0x22 }, { [0 ... 31] = 0x33 }
};
"""
    else:
        hdr = """#pragma once
static const unsigned char ATTEST_EXPECTED_CERT_SHA256[32] = { [0 ... 31] = 0x11 };
"""
    open(os.path.join(sub, "attest_expected.h"), "w").write(hdr)
    shutil.copy(src_c, os.path.join(sub, "attest_entry.c"))
    for h in ("attest_entry.h", "attest_keystore2.h", "attest_verify.h"):
        shutil.copy(os.path.join(SRC, h), os.path.join(sub, h))
    open(os.path.join(sub, "mock.c"), "w").write(MOCK_C)
    open(os.path.join(sub, "harness.c"), "w").write(HARNESS_C)
    # 把编译输出二进制放到「目录名为 <pkg>-<b64>/base.apk」的路径，供 maps 候选解析实测
    pkgdir = os.path.join(sub, "com.fake.pkg-abc123")
    os.makedirs(pkgdir, exist_ok=True)
    out_bin = os.path.join(pkgdir, "base.apk")

    cc = pick_host_cc()
    cmd = [cc, "-O1", "-Wall", "-Wno-unused-function", "-DNC_ATTEST_HOST_TEST",
           f"-I{sub}", f"-I{NOX_INC}",
           os.path.join(sub, "attest_entry.c"), os.path.join(sub, "mock.c"),
           os.path.join(sub, "harness.c"), "-o", out_bin, "-lpthread"]
    r = run(cmd)
    if r.returncode != 0:
        raise RuntimeError("build failed:\n" + r.stderr)
    os.chmod(out_bin, 0o755)
    return out_bin


def is_killed(rc):
    return rc == -signal.SIGABRT or rc == 139


def run_suite(src_override=None, verbose=True):
    with tempfile.TemporaryDirectory(prefix="attest-entry-") as w:
        bin_sh = build_case(w, src_override or os.path.join(SRC, "attest_entry.c"), False)
        bin_mh = build_case(w, src_override or os.path.join(SRC, "attest_entry.c"), True)
        base_env = {k: v for k, v in os.environ.items() if not k.startswith("MOCK_")}

        def exec_case(binary, argv0, env_kv):
            e = dict(base_env, **env_kv)
            # executable 用真实路径（maps 显示它），argv[0] 可自定义（cmdline 候选）
            p = subprocess.run([argv0], executable=binary, capture_output=True, env=e, timeout=15)
            return p.returncode

        # maps 里第一个 base.apk 来自测试二进制所在目录 → 解析出 "com.fake.pkg"，
        # cmdline 用 "com.real.pkg:remote" → 截 ':' 前得 "com.real.pkg"，形成双候选。
        cases = [
            # (name, binary, argv0, env, check_fn, expect_desc)
            ("gr=-2 服务错误 → 不杀(ERR)", bin_sh, "com.real.pkg:remote",
             {"MOCK_GR": "-2"}, lambda rc: rc == 254, "rc==254"),
            ("gr=-1 内部错误 → 不杀(ERR)", bin_sh, "com.real.pkg:remote",
             {"MOCK_GR": "-1"}, lambda rc: rc == 254, "rc==254"),
            ("gr=+1 平台不支持 → 不杀(NA)", bin_sh, "com.real.pkg:remote",
             {"MOCK_GR": "1"}, lambda rc: rc == 1, "rc==1"),
            ("verify=TAMPER → 必杀(防假存活)", bin_sh, "com.real.pkg:remote",
             {"MOCK_GR": "0", "MOCK_VR": "-1"}, is_killed, "killed"),
            ("verify=ERR → 不杀", bin_sh, "com.real.pkg:remote",
             {"MOCK_GR": "0", "MOCK_VR": "-2"}, lambda rc: rc == 254, "rc==254"),
            ("verify=NA → 不杀", bin_sh, "com.real.pkg:remote",
             {"MOCK_GR": "0", "MOCK_VR": "1"}, lambda rc: rc == 1, "rc==1"),
            ("多 hash：hash0 NA(签名匹配包名未中) + 其它 TAMPER → NA 不杀",
             bin_mh, "com.real.pkg:remote",
             {"MOCK_GR": "0", "MOCK_VMODE": "hash_mix", "MOCK_H0_VR": "1"},
             lambda rc: rc == 1, "rc==1"),
            ("多包名：候选1(fake.pkg) TAMPER、候选2(real.pkg) OK → 继续试到 OK 放行",
             bin_sh, "com.real.pkg:remote",
             {"MOCK_GR": "0", "MOCK_VMODE": "pkg_map", "MOCK_OTHER_VR": "-1"},
             lambda rc: rc == 0, "rc==0"),
            ("多包名+多 hash：候选1 hash0 NA/hash1 TAMPER，候选2 全部 OK → OK 放行",
             bin_mh, "com.real.pkg:remote",
             {"MOCK_GR": "0", "MOCK_VMODE": "hash_mix", "MOCK_H0_VR": "1"},
             lambda rc: rc == 1 or rc == 0, "见下"),  # 这条单独在下面写精确断言，不放这里
        ]
        # 去掉最后一条占位，写精确用例
        cases = cases[:-1]
        # 精确用例 9：hash_mix 模式下 real.pkg 第一次 hash 即返回 MOCK_H0_VR（设 0 = OK）
        cases.append(("多候选重试到 OK：候选1 非 OK、候选2 OK → OK",
                      bin_sh, "com.real.pkg:remote",
                      {"MOCK_GR": "0", "MOCK_VMODE": "pkg_map", "MOCK_OTHER_VR": "1"},
                      lambda rc: rc == 0, "rc==0"))

        passed, fails = 0, []
        for name, b, argv0, env, check_fn, desc in cases:
            rc = exec_case(b, argv0, env)
            ok = check_fn(rc)
            if ok:
                passed += 1
            else:
                fails.append(f"{name} (got rc={rc}, want {desc})")
            if verbose:
                print(f"  {'✅' if ok else '❌'} {name} [rc={rc}]")
        return passed, len(cases), fails


def main():
    if "--self-mutation" in sys.argv:
        print("=== 反向验证：注入变异必须让 entry 测试变红 ===")
        src = open(os.path.join(SRC, "attest_entry.c"), encoding="utf-8").read()
        muts = []
        m1 = src.replace("        if (gr > 0) return NC_ATTEST_NA;\n        return NC_ATTEST_ERR;",
                         "        if (gr > 0) return NC_ATTEST_NA;\n        nc_attest_kill();\n        return NC_ATTEST_ERR;")
        muts.append(("gr<0 改回 kill", m1))
        m2 = src.replace("    if (vr == NC_ATTEST_TAMPER) {\n        nc_dbg(\"TAMPER -> kill\");\n        nc_attest_kill();",
                         "    if (0) {\n        nc_dbg(\"TAMPER -> kill\");\n        nc_attest_kill();")
        muts.append(("TAMPER 不 kill（恒假存活）", m2))
        m3 = src.replace("        if (saw_na) vr = NC_ATTEST_NA;\n        else if (saw_err) vr = NC_ATTEST_ERR;\n        else if (saw_tamper) vr = NC_ATTEST_TAMPER;",
                         "        if (saw_tamper) vr = NC_ATTEST_TAMPER;\n        else if (saw_err) vr = NC_ATTEST_ERR;\n        else if (saw_na) vr = NC_ATTEST_NA;")
        muts.append(("saw_tamper 优先于 saw_na（多 hash 掩盖 NA）", m3))
        # M4: 把双包名循环改成一旦非 OK 就退出整个循环（模拟提前 break）
        m4 = src.replace("    for (size_t pi = 0; pi < pkg_count && !done; pi++) {",
                         "    for (size_t pi = 0; pi < (pkg_count ? 1 : 0) && !done; pi++) {")
        muts.append(("只试第一个包名候选就停", m4))

        all_ok = True
        for label, code in muts:
            if code == src:
                print(f"  ❌ 变异未命中生产代码: {label}")
                all_ok = False
                continue
            with tempfile.TemporaryDirectory(prefix="attest-emut-") as mw:
                mp = os.path.join(mw, "attest_entry.c")
                open(mp, "w").write(code)
                passed, total, fails = run_suite(src_override=mp, verbose=False)
                red = passed < total
                print(f"  {'✅' if red else '❌'} 变异[{label}] → {passed}/{total} 通过（{'变红' if red else '假绿！'}）")
                if not red:
                    all_ok = False
        if not all_ok:
            sys.exit(1)
        print("✅ entry 反向验证通过：全部变异均被测试抓红")
        return

    passed, total, fails = run_suite()
    print(f"\n{passed}/{total} 通过")
    if fails:
        print("失败项:", fails)
        sys.exit(1)
    print("✅ test-attest-entry-host.py 全部通过")


if __name__ == "__main__":
    main()
