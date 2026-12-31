#include "attest_entry.h"
#include "attest_keystore2.h"
#include "attest_verify.h"

#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>
#include <pthread.h>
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
    /* 真机排障：/storage/emulated/0/Android/media/<pkg>/ 应用可写，Termux 可读 */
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
#ifdef ATTEST_EXPECTED_CERT_COUNT
    for (int n = 0; n < ATTEST_EXPECTED_CERT_COUNT; n++)
        for (int i = 0; i < 32; i++) any |= ATTEST_EXPECTED_CERT_SHA256[n][i];
#else
    for (int i = 0; i < 32; i++) any |= ATTEST_EXPECTED_CERT_SHA256[i];
#endif
    return any != 0;
}

static int nc_read_package_name(char *out, size_t out_len) {
    int fd = open("/proc/self/cmdline", O_RDONLY);
    if (fd < 0) return -1;
    char buf[256];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return -1;
    buf[n] = '\0';
    size_t i = 0;
    while (i < (size_t)n && buf[i] && buf[i] != ':' && i + 1 < out_len) {
        out[i] = buf[i];
        i++;
    }
    out[i] = '\0';
    return i > 0 ? 0 : -1;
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

    uint32_t uid = (uint32_t)getuid();
    uint32_t app_uid = uid % 100000u;
    if (app_uid >= 99000u) {
        nc_dbg("skip: isolated uid=%u", uid);
        return NC_ATTEST_NA;
    }

    char pkg[256];
    if (nc_read_package_name(pkg, sizeof(pkg)) != 0) {
        nc_dbg("skip: no package name");
        return NC_ATTEST_NA;
    }

    uint8_t challenge[32];
    if (nc_fill_random(challenge, sizeof(challenge)) != 0) {
        nc_dbg("skip: getrandom failed");
        return NC_ATTEST_NA;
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
         * 静默降级；否则攻击者让一次 binder 调用失败即可跳过校验）。 */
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
    in.package_name = pkg;
    in.package_name_len = strlen(pkg);
    int vr = NC_ATTEST_TAMPER;
#ifdef ATTEST_EXPECTED_CERT_COUNT
    for (int hi = 0; hi < ATTEST_EXPECTED_CERT_COUNT && vr != NC_ATTEST_OK; hi++) {
        memcpy(in.expected_cert_sha256, ATTEST_EXPECTED_CERT_SHA256[hi], 32);
        vr = nc_attest_verify_chain(&in, reason, sizeof(reason));
        if (vr == NC_ATTEST_ERR || vr == NC_ATTEST_NA) break;
    }
#else
    memcpy(in.expected_cert_sha256, ATTEST_EXPECTED_CERT_SHA256, 32);
    vr = nc_attest_verify_chain(&in, reason, sizeof(reason));
#endif
    nc_attest_chain_free(&chain);
    nc_dbg("verify vr=%d reason=%s", vr, reason);
    if (vr == NC_ATTEST_TAMPER) {
        nc_dbg("TAMPER -> kill");
        nc_attest_kill();
        return vr;
    }
    return vr;
}

#if !defined(NC_ATTEST_HOST_TEST)
/* 异步执行：constructor 只拉起线程、立即返回（System.load 不阻塞；keystore2
 * 生成/验链走 binder，可能几十 ms~数秒，同步做会把 App 启动主线程堵住——
 * 真机实测可触发 APP_SCOUT_HANG/ANR）。线程内跑完整 nc_attest_run_once()，
 * 判定 TAMPER 时由线程自己 nc_attest_kill()（tgkill SIGABRT，进程级终止）。 */
static void *nc_attest_thread_fn(void *arg) {
    (void) arg;
    (void) nc_attest_run_once();
    return NULL;
}

__attribute__((constructor))
static void nc_attest_entry(void) {
    pthread_t th;
    if (pthread_create(&th, NULL, nc_attest_thread_fn, NULL) == 0) {
        pthread_detach(th);
        return;
    }
    /* 线程创建失败（罕见 OOM）：退回同步，保证判定不被静默跳过。 */
    (void) nc_attest_run_once();
}
#endif
