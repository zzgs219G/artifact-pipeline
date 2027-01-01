#!/usr/bin/env python3
"""test-attest-retry-host.py — attest 可重试错误短退避策略宿主测试（M5）

链接生产 `src/attest_retry.c`，注入假时钟/假睡眠钩子（不真 sleep），断言：
  ① 可重试集合精确：ResponseCode 22/24/25/27；Binder DEAD_OBJECT/TIMED_OUT。
  ② 永久不可 provisioning 23/26 → permanent_na（调用方归 NA，不重试）。
  ③ 退避序列严格 200ms/500ms、最多 2 次重试（总尝试 3 次）、总睡眠 700ms < 1.5s。
  ④ 预算检查：已耗时 + 下次延迟 >= 1400ms 时拒绝再等（严格 <1.5s）。
  ⑤ 生产接线：keystore2 每次重试重新 checkService/fromBinder/getSecurityLevel；
     attest_entry 仍在 pthread 后台线程执行（不阻塞主线程）。
`--self-mutation`：注入变异（预算放大 / 多加重试码）测试必须变红。
"""
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", "..", ".."))
SRC = os.path.join(ROOT, "scripts", "guard", "attest", "src")

HARNESS_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include "attest_retry.h"

static long g_now;
static long g_sleep_total;
static long g_delays[8];
static int g_nsleep;
static int g_fail;

static long fake_now(void) { return g_now; }
static void fake_sleep(long ms) {
    if (g_nsleep < 8) g_delays[g_nsleep] = ms;
    g_nsleep++;
    g_now += ms;
    g_sleep_total += ms;
}
static void ck(int cond, const char *msg) {
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        g_fail++;
    }
}

int main(void) {
    /* ① 可重试集合 */
    ck(nc_attest_retry_is_retryable(-8, 0, 22) == 1, "22 OUT_OF_KEYS retryable");
    ck(nc_attest_retry_is_retryable(-8, 0, 24) == 1, "24 pending internet retryable");
    ck(nc_attest_retry_is_retryable(-8, 0, 25) == 1, "25 transient retryable");
    ck(nc_attest_retry_is_retryable(-8, 0, 27) == 1, "27 aaid failed retryable");
    ck(nc_attest_retry_is_retryable(-8, 0, 7) == 0, "KEY_NOT_FOUND not retryable");
    ck(nc_attest_retry_is_retryable(-8, 0, 20) == 0, "INVALID_ARGUMENT not retryable");
    ck(nc_attest_retry_is_retryable(-8, 0, 23) == 0, "23 permanent not retryable");
    ck(nc_attest_retry_is_retryable(-8, 0, 26) == 0, "26 permanent not retryable");
    ck(nc_attest_retry_is_retryable(-129, -32, 0) == 1, "EX_TRANSACTION_FAILED DEAD_OBJECT retryable");
    ck(nc_attest_retry_is_retryable(-129, -110, 0) == 1, "EX_TRANSACTION_FAILED TIMED_OUT retryable");
    ck(nc_attest_retry_is_retryable(-129, -22, 0) == 0, "other binder status not retryable");
    ck(nc_attest_retry_is_retryable(0, 0, 0) == 0, "OK not retryable");

    /* ② 永久 NA */
    ck(nc_attest_retry_is_permanent_na(-8, 23) == 1, "23 permanent_na");
    ck(nc_attest_retry_is_permanent_na(-8, 26) == 1, "26 permanent_na");
    ck(nc_attest_retry_is_permanent_na(-8, 22) == 0, "22 not permanent_na");
    ck(nc_attest_retry_is_permanent_na(-129, 23) == 0, "non-service-specific not permanent_na");

    /* ③ 正常退避序列 */
    g_now = 1000; g_nsleep = 0; g_sleep_total = 0;
    nc_attest_retry_t r;
    nc_attest_retry_init_with(&r, fake_now, fake_sleep);
    ck(r.start_ms == 1000, "start clock captured");
    ck(NC_ATTEST_RETRY_MAX_ATTEMPTS == 3, "max attempts 3");
    ck(NC_ATTEST_RETRY_BUDGET_MS < 1500, "budget < 1500ms");
    ck(nc_attest_retry_backoff(&r, 0) == 1, "retry 0 allowed");
    ck(g_nsleep == 1 && g_delays[0] == 200, "retry 0 delay 200ms");
    ck(nc_attest_retry_backoff(&r, 1) == 1, "retry 1 allowed");
    ck(g_nsleep == 2 && g_delays[1] == 500, "retry 1 delay 500ms");
    ck(nc_attest_retry_backoff(&r, 2) == 0, "retry 2 rejected (max attempts)");
    ck(g_sleep_total == 700 && g_sleep_total < 1500, "total sleep 700ms < 1500ms");

    /* ④ 预算检查：模拟两次重试之间 IPC 已耗时 1250ms，再等 200 就超预算 */
    g_now = 1000; g_nsleep = 0; g_sleep_total = 0;
    nc_attest_retry_init_with(&r, fake_now, fake_sleep);
    g_now += 1250;
    ck(nc_attest_retry_backoff(&r, 0) == 0, "budget guard rejects 1250+200 >= 1400");
    ck(g_nsleep == 0 && g_sleep_total == 0, "no sleep after budget guard");

    /* 预算边界：已耗时 800ms + 200 = 1000 < 1400 允许；之后 1000+500=1500 >=1400 拒绝 */
    g_now = 1000; g_nsleep = 0; g_sleep_total = 0;
    nc_attest_retry_init_with(&r, fake_now, fake_sleep);
    g_now += 800;
    ck(nc_attest_retry_backoff(&r, 0) == 1, "800+200 allowed");
    ck(g_now == 2000, "clock advanced by sleep");
    ck(nc_attest_retry_backoff(&r, 1) == 0, "1200+500 >= 1400 rejected");
    ck(g_sleep_total == 200, "only first sleep happened");

    /* ⑤ 空钩子防御 */
    nc_attest_retry_t bad;
    nc_attest_retry_init_with(&bad, NULL, NULL);
    ck(nc_attest_retry_backoff(&bad, 0) == 0, "null hooks rejected");

    if (g_fail) return 1;
    printf("retry host checks OK\n");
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


def run_suite(src_override=None):
    with tempfile.TemporaryDirectory(prefix="attest-retry-") as w:
        shutil.copy(src_override or os.path.join(SRC, "attest_retry.c"),
                    os.path.join(w, "attest_retry.c"))
        shutil.copy(os.path.join(SRC, "attest_retry.h"), os.path.join(w, "attest_retry.h"))
        open(os.path.join(w, "harness.c"), "w").write(HARNESS_C)
        out = os.path.join(w, "harness")
        cc = pick_host_cc()
        r = subprocess.run([cc, "-O1", "-Wall", "-Werror",
                            f"-I{w}", os.path.join(w, "attest_retry.c"),
                            os.path.join(w, "harness.c"), "-o", out],
                           capture_output=True, text=True)
        if r.returncode != 0:
            return False, "compile failed:\n" + r.stderr
        p = subprocess.run([out], capture_output=True, text=True, timeout=10)
        return p.returncode == 0, p.stdout + p.stderr


def main():
    if "--self-mutation" in sys.argv:
        print("=== 反向验证：注入变异必须让 retry 测试变红 ===")
        src = open(os.path.join(SRC, "attest_retry.c"), encoding="utf-8").read()
        muts = [
            ("预算放大到 5000ms",
             src.replace("#define NC_ATTEST_RETRY_BUDGET_MS 1400L", "#define NC_ATTEST_RETRY_BUDGET_MS 5000L")
             if "#define NC_ATTEST_RETRY_BUDGET_MS 1400L" in src else
             src.replace("r->budget_ms = NC_ATTEST_RETRY_BUDGET_MS;", "r->budget_ms = 5000L;")),
            ("多加重试码 23", src.replace("case NC_RESP_OUT_OF_KEYS_TRANSIENT_ERROR:",
                                         "case NC_RESP_OUT_OF_KEYS_REQUIRES_SYSTEM_UPGRADE:\n            case NC_RESP_OUT_OF_KEYS_TRANSIENT_ERROR:")),
            ("去掉 DEAD_OBJECT 重试",
             src.replace("return status == NC_STATUS_DEAD_OBJECT || status == NC_STATUS_TIMED_OUT;",
                         "return status == NC_STATUS_TIMED_OUT;")),
            ("去掉预算检查",
             src.replace("if (now - r->start_ms + delay >= r->budget_ms) return 0;",
                         "if (0) return 0;")),
        ]
        all_ok = True
        for label, code in muts:
            if code == src:
                print(f"  ❌ 变异未命中生产代码: {label}")
                all_ok = False
                continue
            with tempfile.TemporaryDirectory(prefix="attest-rmut-") as mw:
                mp = os.path.join(mw, "attest_retry.c")
                open(mp, "w").write(code)
                ok, detail = run_suite(src_override=mp)
                red = not ok
                print(f"  {'✅' if red else '❌'} 变异[{label}] → {'变红' if red else '假绿！'}")
                if not red:
                    all_ok = False
        if not all_ok:
            sys.exit(1)
        print("✅ retry 反向验证通过：全部变异均被测试抓红")
        return

    print("[宿主行为测试：attest_retry.c + 注入时钟]")
    ok, detail = run_suite()
    print(("  ✅ " if ok else "  ❌ ") + detail.strip().replace("\n", " | "))
    if not ok:
        sys.exit(1)

    print("[生产接线断言]")
    k2 = open(os.path.join(SRC, "attest_keystore2.cpp"), encoding="utf-8").read()
    entry = open(os.path.join(SRC, "attest_entry.c"), encoding="utf-8").read()
    checks = [
        ("attest_keystore2.cpp 引入 attest_retry.h", '#include "attest_retry.h"' in k2),
        ("重试循环上限用 NC_ATTEST_RETRY_MAX_ATTEMPTS",
         "attempt < NC_ATTEST_RETRY_MAX_ATTEMPTS" in k2),
        ("每次尝试重新 checkService/fromBinder/getSecurityLevel",
         k2.count("waitForService(\"android.system.keystore2.IKeystoreService/default\")") >= 1
         and k2.count("IKeystoreService::fromBinder(binder)") == 1
         and k2.count("getSecurityLevel(km::SecurityLevel::TRUSTED_ENVIRONMENT, &sec)") == 1
         and k2.find("for (int attempt") < k2.find("waitForService(\"android.system.keystore2.IKeystoreService/default\")")),
        ("service 为空时按预算退避，用尽返回 kUnsupported",
         'snprintf(reason, reason_len, "keystore2 service unavailable");' in k2
         and "nc_attest_retry_backoff(&retry, attempt)" in k2
         and "return kUnsupported;" in k2),
        ("getSecurityLevel/generateKey 可重试错误走 backoff+continue",
         k2.count("if (status_retryable(st)") >= 2
         and k2.count("&& nc_attest_retry_backoff(&retry, attempt)) {\n                continue;") >= 2),
        ("generateKey 失败先删 key 再决定重试",
         'fmt_status(st, "generateKey", reason, reason_len);' in k2
         and "(void) ks->deleteKey(key);" in k2),
        ("23/26 永久不可 provisioning 归 kUnsupported(NA)",
         "if (status_permanent_na(st)) return kUnsupported;" in k2
         and k2.count("if (status_permanent_na(st)) return kUnsupported;") >= 2),
        ("attest_entry.c 仍在后台 pthread 执行（不阻塞主线程）",
         "pthread_create(&th, NULL, nc_attest_thread_fn, NULL)" in entry
         and "pthread_detach(th);" in entry),
    ]
    failed = 0
    for name, cond in checks:
        print(f"  {'✅' if cond else '❌'} {name}")
        if not cond:
            failed += 1
    if failed:
        sys.exit(1)
    print("✅ test-attest-retry-host.py 全部通过")


if __name__ == "__main__":
    main()
