#include "attest_entry.h"
#include "attest_keystore2.h"
#include "attest_verify.h"

#include <dlfcn.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#ifdef NC_ATTEST_DEBUG
#include <android/log.h>

static void nc_dbg(const char *fmt, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n <= 0) return;
    if (n > (int) sizeof(buf) - 1) n = (int) sizeof(buf) - 1;
    __android_log_write(ANDROID_LOG_INFO, "NCATTEST", buf);
    const char *dir = "/storage/emulated/0/Android/media/com.nc.probe";
    mkdir(dir, 0771);
    char path[256];
    snprintf(path, sizeof(path), "%s/ncattest.log", dir);
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (fd >= 0) {
        (void) write(fd, buf, (size_t) n);
        (void) write(fd, "\n", 1);
        close(fd);
    }
}
#else
#define nc_dbg(...) ((void)0)
#endif

#include "attest_expected.h"
#include "nc_guard_layout.h"

#if defined(__aarch64__) || defined(__arm__)
static long nc_raw_syscall6(long n, long a0, long a1, long a2,
                           long a3, long a4, long a5) {
#if defined(__aarch64__)
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    register long x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory", "cc");
    return x0;
#else
    /* r0-r5 必须通过 register asm 固定到物理寄存器：普通 "+r" 约束会让
     * 编译器把 sysno 放进 r0、把参数分散到其它寄存器（armv7 -Oz 实测），
     * 导致 getrandom/tgkill 参数错位。r7 是 Thumb 保留寄存器，不能用
     * register asm 声明，由内联汇编 push/pop 保护。 */
    register long r0 __asm__("r0") = a0;
    register long r1 __asm__("r1") = a1;
    register long r2 __asm__("r2") = a2;
    register long r3 __asm__("r3") = a3;
    register long r4 __asm__("r4") = a4;
    register long r5 __asm__("r5") = a5;
    register long nr __asm__("r6") = n;
    __asm__ volatile(
        "push {r7}\n\t"
        "mov  r7, %[nr]\n\t"
        "svc  #0\n\t"
        "pop  {r7}"
        : "+r"(r0), "+r"(r1), "+r"(r2), "+r"(r3), "+r"(r4), "+r"(r5)
        : [nr] "r"(nr)
        : "memory", "cc");
    return r0;
#endif
}

static int nc_fill_random(uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        long r = nc_raw_syscall6(__NR_getrandom, (long)(buf + off),
                                 (long)(len - off), 0, 0, 0, 0);
        if (r <= 0) return -1;
        off += (size_t)r;
    }
    return 0;
}

#if defined(NC_GUARD_SECTIONED) && !defined(NC_ATTEST_HOST_TEST)
#  define ATTEST_KILL_SEC \
     __attribute__((section(NC_SEC_CODE), used, retain, noinline, noreturn))
#else
#  define ATTEST_KILL_SEC __attribute__((noinline, noreturn))
#endif

ATTEST_KILL_SEC
static void nc_attest_kill(void) {
    long pid = nc_raw_syscall6(__NR_getpid, 0, 0, 0, 0, 0, 0);
    long tid = nc_raw_syscall6(__NR_gettid, 0, 0, 0, 0, 0, 0);
    (void)nc_raw_syscall6(__NR_tgkill, pid, tid, SIGABRT, 0, 0, 0);
    (void)nc_raw_syscall6(__NR_exit_group, 139, 0, 0, 0, 0, 0);
    /* tgkill/exit_group 均失败（信号被屏蔽/seccomp 拦截）时用非法指令兜底，
     * 同样无 PLT 依赖且产生 tombstone。 */
    __builtin_trap();
    for (;;) {}
}
#else
static int nc_fill_random(uint8_t *buf, size_t len) {
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) return -1;
    size_t off = 0;
    while (off < len) {
        ssize_t r = read(fd, buf + off, len - off);
        if (r <= 0) break;
        off += (size_t)r;
    }
    close(fd);
    return off == len ? 0 : -1;
}
__attribute__((noinline, noreturn)) static void nc_attest_kill(void) { _exit(139); }
#endif

static int nc_expected_is_set(void) {
    int any = 0;
    for (int n = 0; n < ATTEST_EXPECTED_CERT_COUNT; n++)
        for (int i = 0; i < 32; i++) any |= ATTEST_EXPECTED_CERT_SHA256[n][i];
    return any != 0;
}

/* 从本 so 路径反推包名：/data/app/~~x/<pkg>-<b64>/lib/<abi>/libnc.so。
 * 不能用 /proc/self/cmdline：android:process="com.example.remote" 的进程名
 * 不是 manifest 包名，会被 keystore2 写进 attestationApplicationId 的
 * packageInfos 与这里不匹配 → 误杀。 */
static int nc_pkg_from_so_path(char *out, size_t out_len) {
    Dl_info info;
    if (dladdr((void *)&nc_pkg_from_so_path, &info) == 0 || !info.dli_fname)
        return -1;
    const char *p = strstr(info.dli_fname, "/lib/");
    if (!p || p == info.dli_fname) return -1;
    const char *begin = p;
    while (begin > info.dli_fname && begin[-1] != '/') begin--;
    if (begin == p) return -1;
    const char *dash = NULL;
    for (const char *t = begin; t < p; t++) {
        if (*t == '-') { dash = t; break; }
    }
    if (!dash || dash == begin) return -1;
    size_t l = (size_t)(dash - begin);
    if (l == 0 || l >= out_len) return -1;
    memcpy(out, begin, l);
    out[l] = '\0';
    return 0;
}

/* 收集候选包名：so 路径反推 + /proc/self/cmdline 首段（截掉 :suffix）。
 * appId 的 packageInfos 里是 manifest 包名；remote 进程（cmdline 为
 * com.example.remote）时 so 路径反推的才是正解；若包被改过/自定义 so
 * 路径，cmdline 首段（strip 后）是另一个候选。verify 时任一匹配即可。
 */
#define NC_ATTEST_MAX_PKGS 2
#define NC_ATTEST_PKG_LEN  256
static int nc_collect_package_names(char out[NC_ATTEST_MAX_PKGS][NC_ATTEST_PKG_LEN],
                                    size_t *count) {
    *count = 0;
    if (nc_pkg_from_so_path(out[*count], NC_ATTEST_PKG_LEN) == 0) (*count)++;

    int fd = (int)nc_raw_syscall6(__NR_openat, AT_FDCWD,
                                  (long)"/proc/self/cmdline", O_RDONLY, 0, 0, 0);
    if (fd >= 0) {
        char buf[256];
        long n = nc_raw_syscall6(__NR_read, fd, (long)buf, sizeof(buf) - 1, 0, 0, 0);
        (void)nc_raw_syscall6(__NR_close, fd, 0, 0, 0, 0, 0);
        if (n > 0) {
            buf[n] = '\0';
            char tmp[NC_ATTEST_PKG_LEN];
            size_t i = 0;
            while (i < (size_t)n && buf[i] && buf[i] != ':' && i + 1 < NC_ATTEST_PKG_LEN) {
                tmp[i] = buf[i];
                i++;
            }
            tmp[i] = '\0';
            if (i > 0) {
                int dup = 0;
                for (size_t k = 0; k < *count; k++) {
                    if (strcmp(out[k], tmp) == 0) dup = 1;
                }
                if (!dup && *count < NC_ATTEST_MAX_PKGS) {
                    memcpy(out[*count], tmp, i + 1);
                    (*count)++;
                }
            }
        }
    }
    return *count > 0 ? 0 : -1;
}

#if defined(NC_GUARD_SECTIONED) && !defined(NC_ATTEST_HOST_TEST)
#  if defined(NC_AMICE_VMP)
#    define ATTEST_SEC_MARK \
       __attribute__((section(NC_SEC_CODE), used, retain, noinline, \
                      annotate("+vm_virtualize")))
#  else
#    define ATTEST_SEC_MARK \
       __attribute__((section(NC_SEC_CODE), used, retain, noinline))
#  endif
#else
#  define ATTEST_SEC_MARK
#endif

ATTEST_SEC_MARK
int nc_attest_run_once(void) {
    nc_dbg("ctor run start");
    if (!nc_expected_is_set()) {
        nc_dbg("skip: expected unset");
        return NC_ATTEST_NA;
    }

    /* getuid 走 libc 可被 hook 成普通 uid 绕过 isolated 判定，改用 raw svc */
    uint32_t uid = (uint32_t)nc_raw_syscall6(__NR_getuid, 0, 0, 0, 0, 0, 0);
    uint32_t app_uid = uid % 100000u;
    if (app_uid >= 99000u) {
        nc_dbg("skip: isolated uid=%u", uid);
        return NC_ATTEST_NA;
    }

    char pkgs[NC_ATTEST_MAX_PKGS][NC_ATTEST_PKG_LEN];
    size_t pkg_count = 0;
    if (nc_collect_package_names(pkgs, &pkg_count) != 0) {
        nc_dbg("no package name");
        nc_attest_kill();
        return NC_ATTEST_ERR;
    }
    char *pkg = pkgs[0];

    uint8_t challenge[32];
    if (nc_fill_random(challenge, sizeof(challenge)) != 0) {
        nc_dbg("getrandom failed");
        /* 随机数失败不能降级放行（攻击者可让 getrandom 失败跳过校验） */
        nc_attest_kill();
        return NC_ATTEST_ERR;
    }

    nc_attest_chain_t chain;
    memset(&chain, 0, sizeof(chain));
    char reason[256] = {0};
    int gr = nc_attest_keystore2_generate(pkg, uid, challenge, sizeof(challenge),
                                          &chain, reason, sizeof(reason));
    if (gr != 0) {
        nc_dbg("keystore2 gr=%d reason=%s", gr, reason);
        /* gr > 0：平台不支持（无 libbinder_ndk / 无 keystore2 服务）→ NA 降级；
         * gr < 0：keystore2 存在但调用/解析失败 → 立即终止（有服务时不允许
         * 静默降级；否则攻击者让一次 binder 调用失败即可跳过校验）。
         * 另外：generate 内部有 8s 超时，超时同样不降级（直接终止）。 */
        if (gr > 0) return NC_ATTEST_NA;
        nc_attest_kill();
        return NC_ATTEST_ERR;
    }
    nc_dbg("keystore2 ok: certs=%zu pkg=%s", chain.cert_count, pkg);

    nc_attest_input in;
    memset(&in, 0, sizeof(in));
    in.certs = (const uint8_t *const *) chain.certs;
    in.cert_lens = chain.cert_lens;
    in.cert_count = chain.cert_count;
    in.challenge = challenge;
    in.challenge_len = sizeof(challenge);
    /* 候选包名逐个试：任一与 appId packageInfos 匹配即可（remote 进程 /
     * 自定义进程名时 cmdline 与 manifest 包名不同）。 */
    int vr = NC_ATTEST_TAMPER;
    for (int hi = 0; hi < ATTEST_EXPECTED_CERT_COUNT && vr != NC_ATTEST_OK; hi++) {
        for (size_t pi = 0; pi < pkg_count; pi++) {
            in.package_name = pkgs[pi];
            in.package_name_len = strlen(pkgs[pi]);
            memcpy(in.expected_cert_sha256, ATTEST_EXPECTED_CERT_SHA256[hi], 32);
            vr = nc_attest_verify_chain(&in, reason, sizeof(reason));
            if (vr == NC_ATTEST_OK) break;
            if (vr == NC_ATTEST_ERR || vr == NC_ATTEST_NA) break; /* 链/解析级，换包名/摘要无意义 */
        }
    }
    nc_attest_chain_free(&chain);
    nc_dbg("verify vr=%d reason=%s", vr, reason);
    if (vr == NC_ATTEST_TAMPER) {
        nc_dbg("TAMPER -> kill");
        nc_attest_kill();
        return vr;
    }
    /* NC_ATTEST_ERR（链验失败：未知根/不支持算法/时间错误/解析失败）与
     * NC_ATTEST_NA（无 attestation 扩展）均不杀：避免未知根、PQC 链、设备
     * 时间错误误杀合法设备。fail-open 的风险已在 gr<0 的 keystore2 调用
     * 失败路径上改为不做认证放行（见上）。 */
    return vr;
}

#if !defined(NC_ATTEST_HOST_TEST)
__attribute__((constructor))
static void nc_attest_entry(void) {
    (void)nc_attest_run_once();
}
#endif
