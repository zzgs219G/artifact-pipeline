// Hidden overrides for libc++/libc++abi references that would otherwise show
// up as `abort@plt` / `syscall@plt` undefined symbols (test-so-lock T9).
// Kept hidden: not exported from libnc.so, just satisfies internal references
// with raw-svc implementations (no PLT soft target).
#include <stdarg.h>
#include <stddef.h>
#include <signal.h>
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
    long r0 = a0, r1 = a1, r2 = a2, r3 = a3, r4 = a4, r5 = a5, r7 = n;
    __asm__ volatile("push {r7}\n\t"
                     "mov r7, %[nr]\n\t"
                     "svc #0\n\t"
                     "pop {r7}"
                     : "+r"(r0), "+r"(r1), "+r"(r2), "+r"(r3), "+r"(r4), "+r"(r5)
                     : [nr] "r"(r7)
                     : "memory", "cc");
    return r0;
#endif
}

__attribute__((visibility("hidden"), noreturn))
void abort(void) {
    long pid = nc_stub_raw6(__NR_getpid, 0, 0, 0, 0, 0, 0);
    long tid = nc_stub_raw6(__NR_gettid, 0, 0, 0, 0, 0, 0);
    (void) nc_stub_raw6(__NR_tgkill, pid, tid, SIGABRT, 0, 0, 0);
    (void) nc_stub_raw6(__NR_exit_group, 131, 0, 0, 0, 0, 0);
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
    return nc_stub_raw6(number, a0, a1, a2, a3, a4, a5);
}
#endif
