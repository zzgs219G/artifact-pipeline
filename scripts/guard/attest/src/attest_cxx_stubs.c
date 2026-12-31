// Hidden overrides for libc++/libc++abi references that would otherwise show
// up as `abort@plt` / `syscall@plt` undefined symbols (test-so-lock T9).
// Kept hidden: not exported from libnc.so, just satisfies internal references
// with raw-svc implementations (no PLT soft target).
#include <stdarg.h>
#include <stddef.h>
#include <signal.h>
#include <errno.h>
#include <sys/syscall.h>

#if defined(__aarch64__) || defined(__arm__)
static long nc_stub_raw6(long n, long a0, long a1, long a2,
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
    /* r0-r5 固定物理寄存器；r7 保留寄存器由 push/pop 保护（同 env_check.c） */
    register long r0 __asm__("r0") = a0;
    register long r1 __asm__("r1") = a1;
    register long r2 __asm__("r2") = a2;
    register long r3 __asm__("r3") = a3;
    register long r4 __asm__("r4") = a4;
    register long r5 __asm__("r5") = a5;
    register long nr __asm__("r6") = n;
    __asm__ volatile(
        "push {r6, r7}\n\t"
        "mov  r7, %[nr]\n\t"
        "svc  #0\n\t"
        "pop  {r6, r7}"
        : "+r"(r0), "+r"(r1), "+r"(r2), "+r"(r3), "+r"(r4), "+r"(r5)
        : [nr] "r"(nr)
        : "memory", "cc");
    return r0;
#endif
}

__attribute__((visibility("hidden"), noreturn))
void abort(void) {
    long pid = nc_stub_raw6(__NR_getpid, 0, 0, 0, 0, 0, 0);
    long tid = nc_stub_raw6(__NR_gettid, 0, 0, 0, 0, 0, 0);
    (void) nc_stub_raw6(__NR_tgkill, pid, tid, SIGABRT, 0, 0, 0);
    (void) nc_stub_raw6(__NR_exit_group, 134, 0, 0, 0, 0, 0);
    __builtin_trap();
    for (;;) {}
}

__attribute__((visibility("hidden")))
long syscall(long number, ...) {
    va_list ap;
    va_start(ap, number);
    long a0 = va_arg(ap, long);
    long a1 = va_arg(ap, long);
    long a2 = va_arg(ap, long);
    long a3 = va_arg(ap, long);
    long a4 = va_arg(ap, long);
    long a5 = va_arg(ap, long);
    va_end(ap);
    /* 必须遵循 libc syscall() 的 errno 契约（raw -errno 对调用方是不可见的）：
     * 静态链接的 libunwind 在 UnwindCursor 里调 syscall 后读取 errno==EFAULT
     * 判断目标地址是否可读；原实现直接返回 raw -14 且不写 errno，会导致
     * libunwind 把不可读 IP 误判为可读而二次 SIGSEGV（arm64 实测绑定）。 */
    long r = nc_stub_raw6(number, a0, a1, a2, a3, a4, a5);
    if (r < 0 && r >= -4095) {
        errno = (int)(-r);
        return -1;
    }
    return r;
}
#endif
