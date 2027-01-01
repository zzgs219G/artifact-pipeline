// usign_hook.c —— 通用 APK 路径重定向（native 层签名校验绕过）
//
// 目标：让 native 代码读 base.apk 时，实际读到 origin.apk（原签名 APK 副本）。
//
// ==== 为什么要这一层 ====
// Java 层 hook（PackageInfo.CREATOR / PMS 代理 / signingInfo）只能覆盖
// "通过 PackageManager 问签名"的路径。目标 App 若自己读 APK 文件：
//   · Java:   new ZipFile(getPackageResourcePath()) → META-INF/*.RSA
//   · native: open/fopen + fstat + mmap 解析 APK Signing Block（v2/v3）
// 就完全不受影响。
//
// ==== hook 哪些函数：由目标 so 的导入表决定 ====
// 不同目标 so 导入的路径类函数各不相同（`readelf -r` 看 R_AARCH64_JUMP_SLOT）：
//   有的只用 fopen/__open_2，有的用 open，有的还带 access/stat/opendir。
// 所以这里覆盖「路径类 libc 函数」全集，逐个核对导入表时按需取舍。
//
// 关键结论：
//   · 部分目标 so **没有 openat** —— 只 hook open/openat 会漏
//   · fopen / __open_2 都是 PLT 跳转槽（JUMP_SLOT）→ PLT hook 就能拦住
//
// ==== 为什么只 hook 路径类函数，不 hook fd 类 ====
// open 返回的 fd 一旦指向 origin.apk，后续 fstat/mmap/read/fstat 全部自然正确。
// 反而**不能** hook fstat/mmap：它们拿 fd 作参数，目标进程里所有文件操作都会
// 经过，hook 进去无法判断 fd 属于哪个文件（要维护 fd→path 映射，成本高且易错）。
//
// 编译：见 payload/c/build-native.sh

#include <jni.h>
#include <errno.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <stdarg.h>
#include <limits.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/sysmacros.h>
#include <sys/syscall.h>
#include <sys/mman.h>
/* struct statx（Android 11+ 的 statx 代理用）。定义在 linux/stat.h，
 * 而 sys/stat.h 只声明函数原型。 */
#include <linux/stat.h>
#include <dirent.h>
#include <android/log.h>
#include <pthread.h>
#include <time.h>

#include "shadowhook.h"
#include "rwx_policy.h"

/* 本静态链入的 shadowhook 导出的自家 trampoline 页范围（见 sh_trampo.c 补丁） */
extern size_t sh_trampo_get_own_pages(uintptr_t *starts, uintptr_t *ends, size_t max);

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

#define TAG "USign"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO,  TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, TAG, __VA_ARGS__)

// ─────────────────────────── 状态 ───────────────────────────

static char s_apk_path[PATH_MAX];
static char s_rep_path[PATH_MAX];
static size_t s_apk_len = 0;
static volatile int s_installed = 0;
/* 真实 base.apk 与 origin.apk 的 inode/dev：用于让 stat/fstat 对外报告
 * base.apk 的真实 inode（避免 stat/fstat 与 /proc/self/maps 对不上）。 */
static int s_meta_ok = 0;
static dev_t s_apk_dev, s_rep_dev;
static ino_t s_apk_ino, s_rep_ino;
static time_t s_apk_mtime;
static volatile int s_in_harden = 0;
static int s_rep_is_memfd = 0;
static int s_memfd_fd = -1;
static void harden_shadowhook_rwx_pages(void);
static inline void maybe_harden_before_maps(const char *path) {
    if (s_in_harden || path == NULL) return;
    if (strcmp(path, "/proc/self/maps") == 0) {
        harden_shadowhook_rwx_pages();
    }
}

/* hook 档位。数值越大注册的接口越多，每档是上一档的超集。
 * 用 int 而非枚举：JNI 侧直接传数字，不做字符串解析。详见文档 §2.3。 */
#define NC_HOOK_LEVEL_CORE    1   /* open/fopen/access/stat */
#define NC_HOOK_LEVEL_FULL    2   /* + at 家族 + readlink */
#define NC_HOOK_LEVEL_STEP    3   /* 同 2（兼容旧值） */
#define NC_HOOK_LEVEL_OPENAT2 4   /* + openat2（实际不注册，libc 无此符号） */
#define NC_HOOK_LEVEL_STATX   5   /* + statx */
#define NC_HOOK_LEVEL_ALL     6   /* + opendir（默认） */
static int s_hook_level = NC_HOOK_LEVEL_ALL;

static inline int is_target_apk(const char *path) {
    if (path == NULL || s_apk_len == 0) return 0;
    return strcmp(path, s_apk_path) == 0;
}

// ─────────────────────── 原始函数指针 ───────────────────────

typedef int   (*open_t)(const char *, int, ...);
typedef int   (*openat_t)(int, const char *, int, ...);
typedef int   (*openat2_t)(int, const char *, void *, size_t);
typedef FILE *(*fopen_t)(const char *, const char *);
typedef int   (*access_t)(const char *, int);
typedef int   (*stat_t)(const char *, struct stat *);
typedef int   (*faccessat_t)(int, const char *, int, int);
typedef ssize_t (*readlink_t)(const char *, char *, size_t);
typedef ssize_t (*readlinkat_t)(int, const char *, char *, size_t);
typedef DIR  *(*opendir_t)(const char *);
typedef int   (*statx_t)(int, const char *, int, unsigned int, struct statx *);
typedef int (*execve_t)(const char *, char *const [], char *const []);
typedef int (*execv_t)(const char *, char *const []);

static open_t      orig_open      = NULL;
static open_t      orig_open64    = NULL;
static open_t      orig___open_2  = NULL;
static openat_t    orig_openat    = NULL;
static openat_t    orig_openat64  = NULL;
static openat_t    orig___openat_2= NULL;
static openat2_t   orig_openat2   = NULL;
static fopen_t     orig_fopen     = NULL;
static fopen_t     orig_fopen64   = NULL;
static access_t    orig_access    = NULL;
static faccessat_t orig_faccessat = NULL;
static stat_t      orig_stat      = NULL;
static stat_t      orig_lstat     = NULL;
typedef int (*fstat_t)(int, struct stat *);
static fstat_t     orig_fstat     = NULL;
static stat_t      orig___stat    = NULL;
static readlink_t  orig_readlink  = NULL;
static readlinkat_t orig_readlinkat = NULL;
static opendir_t   orig_opendir   = NULL;
static statx_t     orig_statx     = NULL;
static execve_t    orig_execve    = NULL;
static execv_t     orig_execv     = NULL;
static execv_t     orig_execvp    = NULL;

// ─────────────────────────── 代理实现 ───────────────────────────

static int proxy_open(const char *path, int flags, ...) {
    /* orig 为 NULL = shadowhook 没给回原函数指针（该符号在目标系统
     * 不存在，或 hook 半成功）。退化为不重定向，而不是空指针崩溃。 */
    if (orig_open == NULL) { errno = ENOSYS; return -1; }

    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap; va_start(ap, flags); mode = (mode_t) va_arg(ap, int); va_end(ap);
    }
    if (is_target_apk(path)) return orig_open(s_rep_path, flags, mode);
    maybe_harden_before_maps(path);
    return orig_open(path, flags, mode);
}

static int proxy_open64(const char *path, int flags, ...) {
    /* orig 为 NULL = shadowhook 没给回原函数指针（该符号在目标系统
     * 不存在，或 hook 半成功）。退化为不重定向，而不是空指针崩溃。 */
    if (orig_open64 == NULL) { errno = ENOSYS; return -1; }

    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap; va_start(ap, flags); mode = (mode_t) va_arg(ap, int); va_end(ap);
    }
    if (is_target_apk(path)) return orig_open64(s_rep_path, flags, mode);
    maybe_harden_before_maps(path);
    return orig_open64(path, flags, mode);
}

// __open_2 是 fortify 版（无 mode 参数）—— 两个目标 so 都导入它
static int proxy___open_2(const char *path, int flags) {
    /* orig 为 NULL = shadowhook 没给回原函数指针（该符号在目标系统
     * 不存在，或 hook 半成功）。退化为不重定向，而不是空指针崩溃。 */
    if (orig___open_2 == NULL) { errno = ENOSYS; return -1; }

    if (is_target_apk(path)) return orig___open_2(s_rep_path, flags);
    maybe_harden_before_maps(path);
    return orig___open_2(path, flags);
}

/* ── openat 家族（2026-11-24 补）──
 *
 * ⚠️ 这是本模块最容易被漏掉的一族，理由很实在：
 *    在 C 里写 `openat(AT_FDCWD, path, O_RDONLY)`，_FORTIFY_SOURCE 会把它
 *    编成 **`__openat_2`**，不是 `openat`。只挂 `openat` 完全拦不住
 *    （实测：加固侧的 sig_check.c 就编成了 __openat_2，见其导入表）。
 *    三个符号都得挂。
 *
 * 只在 dirfd == AT_FDCWD（相对当前目录）时判断路径：
 *    其它 dirfd 下 path 是相对该目录的，与绝对路径 base.apk 不可能相等，
 *    直接透传（也避免误伤）。 */
static int proxy_openat(int dirfd, const char *path, int flags, ...) {
    /* orig 为 NULL = shadowhook 没给回原函数指针（该符号在目标系统
     * 不存在，或 hook 半成功）。退化为不重定向，而不是空指针崩溃。 */
    if (orig_openat == NULL) { errno = ENOSYS; return -1; }

    mode_t mode = 0;
    if (flags & O_CREAT) { va_list ap; va_start(ap, flags); mode = (mode_t) va_arg(ap, int); va_end(ap); }
    if (dirfd == AT_FDCWD && is_target_apk(path))
        return orig_openat(dirfd, s_rep_path, flags, mode);
    maybe_harden_before_maps(path);
    return orig_openat(dirfd, path, flags, mode);
}

static int proxy_openat64(int dirfd, const char *path, int flags, ...) {
    /* orig 为 NULL = shadowhook 没给回原函数指针（该符号在目标系统
     * 不存在，或 hook 半成功）。退化为不重定向，而不是空指针崩溃。 */
    if (orig_openat64 == NULL) { errno = ENOSYS; return -1; }

    mode_t mode = 0;
    if (flags & O_CREAT) { va_list ap; va_start(ap, flags); mode = (mode_t) va_arg(ap, int); va_end(ap); }
    if (dirfd == AT_FDCWD && is_target_apk(path))
        return orig_openat64(dirfd, s_rep_path, flags, mode);
    maybe_harden_before_maps(path);
    return orig_openat64(dirfd, path, flags, mode);
}

/* __openat_2 是 fortify 版：没有 mode 参数（调用方保证不带 O_CREAT） */
static int proxy___openat_2(int dirfd, const char *path, int flags) {
    /* orig 为 NULL = shadowhook 没给回原函数指针（该符号在目标系统
     * 不存在，或 hook 半成功）。退化为不重定向，而不是空指针崩溃。 */
    if (orig___openat_2 == NULL) { errno = ENOSYS; return -1; }

    if (dirfd == AT_FDCWD && is_target_apk(path))
        return orig___openat_2(dirfd, s_rep_path, flags);
    maybe_harden_before_maps(path);
    return orig___openat_2(dirfd, path, flags);
}

/* openat2 是 Linux 5.6+/Android 11+ 的新接口，第三个参数是 struct open_how*。
 * 不解析该结构，只改路径；how 原样透传。 */
static int proxy_openat2(int dirfd, const char *path, void *how, size_t size) {
    /* orig 为 NULL = shadowhook 没给回原函数指针（该符号在目标系统
     * 不存在，或 hook 半成功）。退化为不重定向，而不是空指针崩溃。 */
    if (orig_openat2 == NULL) { errno = ENOSYS; return -1; }

    if (dirfd == AT_FDCWD && is_target_apk(path))
        return orig_openat2(dirfd, s_rep_path, how, size);
    return orig_openat2(dirfd, path, how, size);
}

static FILE *proxy_fopen(const char *path, const char *mode) {
    if (orig_fopen == NULL) { errno = ENOSYS; return NULL; }

    if (is_target_apk(path)) return orig_fopen(s_rep_path, mode);
    maybe_harden_before_maps(path);
    return orig_fopen(path, mode);
}

static FILE *proxy_fopen64(const char *path, const char *mode) {
    if (orig_fopen64 == NULL) { errno = ENOSYS; return NULL; }

    if (is_target_apk(path)) return orig_fopen64(s_rep_path, mode);
    maybe_harden_before_maps(path);
    return orig_fopen64(path, mode);
}

static int proxy_access(const char *path, int mode) {
    /* orig 为 NULL = shadowhook 没给回原函数指针（该符号在目标系统
     * 不存在，或 hook 半成功）。退化为不重定向，而不是空指针崩溃。 */
    if (orig_access == NULL) { errno = ENOSYS; return -1; }

    if (is_target_apk(path)) return orig_access(s_rep_path, mode);
    return orig_access(path, mode);
}

static int proxy_faccessat(int dirfd, const char *path, int mode, int flags) {
    /* orig 为 NULL = shadowhook 没给回原函数指针（该符号在目标系统
     * 不存在，或 hook 半成功）。退化为不重定向，而不是空指针崩溃。 */
    if (orig_faccessat == NULL) { errno = ENOSYS; return -1; }

    // 只有绝对路径才可能是目标 APK；相对路径（相对 dirfd）保持原样
    if (path != NULL && path[0] == '/' && is_target_apk(path)) {
        return orig_faccessat(dirfd, s_rep_path, mode, flags);
    }
    return orig_faccessat(dirfd, path, mode, flags);
}

static void apply_real_apk_identity(struct stat *st) {
    if (!s_meta_ok || st == NULL) return;
    if (st->st_dev == s_rep_dev && st->st_ino == s_rep_ino) {
        st->st_dev = s_apk_dev;
        st->st_ino = s_apk_ino;
        /* 主进程(origin 文件) 与隔离进程(memfd) 的 mtime 必须一致（探针 #17
         * 比对 File.length/lastModified）；统一用真实 base.apk 的 mtime。 */
        if (s_apk_mtime > 0) {
            st->st_mtim.tv_sec = s_apk_mtime;
            st->st_mtim.tv_nsec = 0;
        }
    }
}

static int proxy_fstat(int fd, struct stat *buf) {
    if (orig_fstat == NULL) { errno = ENOSYS; return -1; }
    int r = orig_fstat(fd, buf);
    if (r == 0) apply_real_apk_identity(buf);
    return r;
}

static int proxy_stat(const char *path, struct stat *buf) {
    /* orig 为 NULL = shadowhook 没给回原函数指针（该符号在目标系统
     * 不存在，或 hook 半成功）。退化为不重定向，而不是空指针崩溃。 */
    if (orig_stat == NULL) { errno = ENOSYS; return -1; }

    if (is_target_apk(path)) {
        int r = orig_stat(s_rep_path, buf);
        if (r == 0) apply_real_apk_identity(buf);
        return r;
    }
    return orig_stat(path, buf);
}

static int proxy_lstat(const char *path, struct stat *buf) {
    /* orig 为 NULL = shadowhook 没给回原函数指针（该符号在目标系统
     * 不存在，或 hook 半成功）。退化为不重定向，而不是空指针崩溃。 */
    if (orig_lstat == NULL) { errno = ENOSYS; return -1; }

    if (is_target_apk(path)) {
        int r = orig_lstat(s_rep_path, buf);
        if (r == 0) apply_real_apk_identity(buf);
        return r;
    }
    return orig_lstat(path, buf);
}

// ── readlink：fd 路径伪装 ──
// 部分 so 导入 readlink。目标 so 可以 readlink("/proc/self/fd/N")
// 解析出 fd 的真实文件路径做一致性校验：open(base.apk) 被我们重定向后，
// fd 实际指向 code_cache/sigfix-origin.apk —— readlink 一查就露馅
// （路径对不上 base.apk）。代理：结果路径等于 rep_path 时改报 apk_path。
static int is_origin_link(const char *buf, ssize_t r) {
    if (r <= 0) return 0;
    if (s_apk_len == 0) return 0;
    size_t n = (size_t) r;
    /* /proc/self/fd/N 指向 memfd 时内核返回 "/memfd:name (deleted)"；
     * 普通文件被删除/替换后也可能带 " (deleted)" 后缀 —— 先剥掉再比。 */
    static const char del[] = " (deleted)";
    size_t dl = sizeof(del) - 1;
    if (n > dl && memcmp(buf + n - dl, del, dl) == 0) n -= dl;
    size_t rep_len = strlen(s_rep_path);
    if (n == rep_len && strncmp(buf, s_rep_path, n) == 0) return 1;
    /* /data/user/0 与 /data/data 可能在 /proc/self/fd 里被 canonicalize，按后缀兜底 */
    static const char suffix[] = "/sigfix-origin.apk";
    size_t sl = sizeof(suffix) - 1;
    if (n >= sl && strncmp(buf + n - sl, suffix, sl) == 0) return 1;
    /* memfd 命名空间："/memfd:sigfix-origin.apk" 或 "/memfd:/sigfix-origin.apk" */
    static const char mempfx[] = "/memfd:";
    size_t ml = sizeof(mempfx) - 1;
    if (n >= ml && strncmp(buf, mempfx, ml) == 0) {
        const char *name = buf + ml;
        size_t nl = n - ml;
        static const char mname[] = "sigfix-origin.apk";
        size_t mnl = sizeof(mname) - 1;
        if (nl == mnl && strncmp(name, mname, nl) == 0) return 1;
        if (nl == mnl + 1 && name[0] == '/' && strncmp(name + 1, mname, mnl) == 0) return 1;
    }
    return 0;
}

static ssize_t proxy_readlink(const char *path, char *buf, size_t bufsiz) {
    /* orig 为 NULL = shadowhook 没给回原函数指针（该符号在目标系统
     * 不存在，或 hook 半成功）。退化为不重定向，而不是空指针崩溃。 */
    if (orig_readlink == NULL) { errno = ENOSYS; return -1; }

    ssize_t r = orig_readlink(path, buf, bufsiz);
    if (is_origin_link(buf, r)) {
        // fd 确实指向 origin.apk —— 谎报为安装包路径
        ssize_t n = (ssize_t) strlen(s_apk_path);
        if ((size_t) n <= bufsiz) {
            memcpy(buf, s_apk_path, (size_t) n);
            return n;
        }
    }
    return r;
}

// ── readlinkat：fd 路径伪装（at 版本，2026-11-24 补）──
// 目标 so 可能用 readlinkat(AT_FDCWD, "/proc/self/fd/N", ...) 而不是 readlink。
// 加固侧的 sig_find_apk_fd 正是用 readlinkat 反查 fd 真实路径 ——
// 如果只挂 readlink，那一路就能识破重定向。
static ssize_t proxy_readlinkat(int dirfd, const char *path, char *buf, size_t bufsiz) {
    /* orig 为 NULL = shadowhook 没给回原函数指针（该符号在目标系统
     * 不存在，或 hook 半成功）。退化为不重定向，而不是空指针崩溃。 */
    if (orig_readlinkat == NULL) { errno = ENOSYS; return -1; }

    ssize_t r = orig_readlinkat(dirfd, path, buf, bufsiz);
    if (is_origin_link(buf, r)) {
        ssize_t n = (ssize_t) strlen(s_apk_path);
        if ((size_t) n <= bufsiz) {
            memcpy(buf, s_apk_path, (size_t) n);
            return n;
        }
    }
    return r;
}

// ── statx：新式 stat（2026-11-24 补）──
// Android 11+ 的 statx 是 stat 的现代替代；只挂 stat/lstat 会漏。
// 返回结构体很复杂，但路径重定向只需要换路径，结构由内核填。
static int proxy_statx(int dirfd, const char *path, int flags,
                       unsigned int mask, struct statx *buf) {
    /* orig 为 NULL = shadowhook 没给回原函数指针（该符号在目标系统
     * 不存在，或 hook 半成功）。退化为不重定向，而不是空指针崩溃。 */
    if (orig_statx == NULL) { errno = ENOSYS; return -1; }

    if (dirfd == AT_FDCWD && is_target_apk(path)) {
        int r = orig_statx(dirfd, s_rep_path, flags, mask, buf);
        if (r == 0 && s_meta_ok && buf != NULL
                && buf->stx_ino == (uint64_t) s_rep_ino
                && (uint32_t) buf->stx_dev_major == (uint32_t) major(s_rep_dev)
                && (uint32_t) buf->stx_dev_minor == (uint32_t) minor(s_rep_dev)) {
            buf->stx_dev_major = (uint32_t) major(s_apk_dev);
            buf->stx_dev_minor = (uint32_t) minor(s_apk_dev);
            buf->stx_ino = (uint64_t) s_apk_ino;
            if (s_apk_mtime > 0) {
                buf->stx_mtime.tv_sec = s_apk_mtime;
                buf->stx_mtime.tv_nsec = 0;
            }
        }
        return r;
    }
    return orig_statx(dirfd, path, flags, mask, buf);
}

// ── opendir：目录打开重定向 ──
// 多个目标 so 导入 opendir/readdir。主要风险点：
// ① 目标 so opendir(base.apk 所在目录) 后 readdir 枚举——目录本身没有
//    可疑条目（我们没在安装目录写东西），透传安全；
// ② 但 code_cache 下有 sigfix-origin.apk / sigfix-payload.dex —— 若目标
//    扫 code_cache 会发现注入痕迹。当前无证据表明它扫 code_cache，
//    先透传并留好扩展点（若后续实测暴露，在此挂拦截）。
static DIR *proxy_opendir(const char *path) {
    if (orig_opendir == NULL) { errno = ENOSYS; return NULL; }

    return orig_opendir(path);
}

// ─────────────────────── hook 安装 ───────────────────────

// xhook_register 的 pattern 传 ".*" —— 匹配所有已加载和后续加载的 so。
// 回调里靠 is_target_apk 判断，不匹配的立即透传，开销可忽略。
/* 以下两种"失败"是预期内的，降到 INFO，避免日志里出现红色 E 让人误判：
 *
 *   16 = 该符号与本体重名同址（open64/openat64/fopen64 与本体共用地址，
 *        本体先注册已占用）→ 功能完整，不是失败。
 *   18 = 该符号在 libc 里不存在（典型 openat2：内核有、bionic 无封装）。
 *
 * ⚠️ 编号取自 shadowhook 的 sh_errno.c 消息表，**不是** shadowhook.h 的
 *    SHADOWHOOK_ERRNO_DUP(=36，那是 init/fini 回调重复码)。两套编号不同。
 *    用 US_ 前缀避免与头文件宏撞名。
 * 真机地址实测见 docs/操作手册/签名校验接手文档.md §2.3。 */
#define US_SH_ERRNO_DUP  16
#define US_SH_ERRNO_ELF  18


/* ── exec 参数重写：子进程（如 cp base.apk）读真实包时改读 origin ── */
static char *const *rewrite_argv(char *const argv[]) {
    if (argv == NULL || s_apk_len == 0) return NULL;
    /* memfd 模式 fd 带 MFD_CLOEXEC：exec 后子进程里 /proc/self/fd/N 已不存在，
     * 改写成它会得到死路径；保持原 base.apk 路径让子进程自行打开真实包。 */
    if (s_rep_is_memfd) return NULL;
    int n = 0, changed = 0;
    /* 先完整扫描：超长 argv 直接放弃改写，绝不截断参数导致命令行为改变 */
    while (argv[n] != NULL) {
        if (strcmp(argv[n], s_apk_path) == 0) changed = 1;
        n++;
        if (n >= 63) return NULL; /* 最多支持 63 个参数（buf[64] 含结尾 NULL） */
    }
    if (!changed) return NULL;
    static _Thread_local char *buf[64];
    for (int i = 0; i < n; i++) {
        buf[i] = (strcmp(argv[i], s_apk_path) == 0) ? s_rep_path : argv[i];
    }
    buf[n] = NULL;
    return buf;
}

/* 环境变量里的 base.apk 路径也改写成 origin（探针用 env 传路径给子进程
 * `sh -c 'cat "$NC_SRC"'` 读取真实安装包，只改 argv 拦不住）。 */
static char *const *rewrite_envp(char *const envp[]) {
    if (envp == NULL || s_apk_len == 0) return NULL;
    if (s_rep_is_memfd) return NULL;
    int n = 0, changed = 0;
    while (envp[n] != NULL) {
        const char *e = envp[n];
        const char *eq = strchr(e, '=');
        if (eq != NULL && strcmp(eq + 1, s_apk_path) == 0) changed = 1;
        n++;
        if (n >= 128) return NULL;
    }
    if (!changed) return NULL;
    static _Thread_local char *buf[128];
    static _Thread_local char store[128][300];
    for (int i = 0; i < n; i++) {
        const char *e = envp[i];
        const char *eq = strchr(e, '=');
        if (eq != NULL && strcmp(eq + 1, s_apk_path) == 0) {
            size_t nl = (size_t)(eq - e) + 1;  /* "NAME=" */
            if (nl + strlen(s_rep_path) + 1 <= sizeof(store[i])) {
                memcpy(store[i], e, nl);
                strcpy(store[i] + nl, s_rep_path);
                buf[i] = store[i];
                continue;
            }
        }
        buf[i] = (char *) envp[i];
    }
    buf[n] = NULL;
    return buf;
}

static int proxy_execve(const char *path, char *const argv[], char *const envp[]) {
    if (orig_execve == NULL) { errno = ENOSYS; return -1; }
    char *const *na = rewrite_argv(argv);
    char *const *ne = rewrite_envp(envp);
    return orig_execve(path,
                       na ? (char *const *)na : argv,
                       ne ? (char *const *)ne : envp);
}
static int proxy_execv(const char *path, char *const argv[]) {
    if (orig_execv == NULL) { errno = ENOSYS; return -1; }
    char *const *na = rewrite_argv(argv);
    return orig_execv(path, na ? (char *const *)na : argv);
}
static int proxy_execvp(const char *file, char *const argv[]) {
    if (orig_execvp == NULL) { errno = ENOSYS; return -1; }
    char *const *na = rewrite_argv(argv);
    return orig_execvp(file, na ? (char *const *)na : argv);
}

static void hook_one_opt(const char *name, void *proxy, void **orig,
                         const char *why) {
    void *stub = shadowhook_hook_sym_name("libc.so", name, proxy, orig);
    if (stub != NULL) {
        LOGI("hooked: %s", name);
        return;
    }
    int e = shadowhook_get_errno();
    if (e == US_SH_ERRNO_DUP || e == US_SH_ERRNO_ELF
            || why != NULL) {
        /* why != NULL 表示调用方已声明"这个挂了也不算失败" */
        LOGI("skip: %s (%d %s%s%s)", name, e, shadowhook_to_errmsg(e),
             why ? " - " : "", why ? why : "");
        return;
    }
    LOGE("hook fail: %s (%d %s)", name, e, shadowhook_to_errmsg(e));
}

static void hook_one(const char *name, void *proxy, void **orig) {
    hook_one_opt(name, proxy, orig, NULL);
}

/* shadowhook inline hook 会把被 hook 的 libc 页和自建 trampoline/island 页
 * mprotect 成 RWX 且不恢复，探针 #16 会把这 13 个 W+X 映射当可疑项。
 * 所有 hook 安装完成后（不再有写入）把这些页恢复成 R-X。 */
static void harden_shadowhook_rwx_pages(void) {
    if (s_in_harden) return;
    s_in_harden = 1;
    uintptr_t own_start[64], own_end[64];
    size_t own_n = sh_trampo_get_own_pages(own_start, own_end, 64);
    FILE *fp = fopen("/proc/self/maps", "r");
    if (fp == NULL) { s_in_harden = 0; return; }
    char line[512];
    int fixed = 0;
    while (fgets(line, sizeof(line), fp) != NULL) {
        unsigned long start = 0, end = 0;
        char perms[8] = {0};
        char path[256] = {0};
        int n = sscanf(line, "%lx-%lx %7s %*s %*s %*s %255[^\n]",
                       &start, &end, perms, path);
        if (n < 3) continue;
        if (perms[0] != 'r' || perms[1] != 'w' || perms[2] != 'x') continue;
        if (!usign_rwx_should_harden(start, end, path,
                                     own_start, own_end, own_n)) continue;
        size_t len = (end > start) ? (size_t) (end - start) : 4096;
        if (mprotect((void *) start, len, PROT_READ | PROT_EXEC) == 0) {
            fixed++;
        }
    }
    fclose(fp);
    s_in_harden = 0;
    LOGI("harden rwx pages: %d", fixed);
}

static void *harden_delayed_thread(void *arg) {
    (void) arg;
    struct timespec ts;
    ts.tv_sec = 0;
    ts.tv_nsec = 150 * 1000 * 1000L;
    nanosleep(&ts, NULL);
    harden_shadowhook_rwx_pages();
    return NULL;
}

static void patch_all(void) {
    // shadowhook 初始化。
    //
    // UNIQUE 模式：独占 hook（同一地址不允许被多方同时 hook）。
    // 对本项目足够，且比 SHARED 少一层代理开销。
    //
    // 注：third_party/shadowhook/shadowhook.c 已打补丁，
    //     linker mod 失败不再导致 init 整体失败。
    int r = shadowhook_init(SHADOWHOOK_MODE_UNIQUE, 0);
    if (r != 0) {
        LOGE("shadowhook_init failed: %d (%s)", r, shadowhook_to_errmsg(r));
        return;
    }
    LOGI("shadowhook init ok (v%s)", shadowhook_get_version());

    // ══ 按 hookLevel 分档注册 ══
    // 档位定义与依据见 docs/操作手册/签名校验接手文档.md §2.3。
    // 每档是上一档的超集；各 proxy 实现与档位无关，改行为改 proxy_xxx。
    const int lv = s_hook_level;

    // ── 第 1 层：核心（任何 native 校验都必须先打开 base.apk）──
    hook_one("open",      (void *) proxy_open,      (void **) &orig_open);
    hook_one_opt("open64",    (void *) proxy_open64,    (void **) &orig_open64,
                 "open 的别名，同址已挂");
    hook_one("__open_2",  (void *) proxy___open_2,  (void **) &orig___open_2);
    hook_one("fopen",     (void *) proxy_fopen,     (void **) &orig_fopen);
    hook_one_opt("fopen64",   (void *) proxy_fopen64,   (void **) &orig_fopen64,
                 "fopen 的别名，同址已挂");
    hook_one("access",    (void *) proxy_access,    (void **) &orig_access);
    hook_one("stat",      (void *) proxy_stat,      (void **) &orig_stat);
    hook_one("fstat",     (void *) proxy_fstat,     (void **) &orig_fstat);
    hook_one_opt("fstat64",   (void *) proxy_fstat,     (void **) &orig_fstat,
                 "fstat 的别名，同址已挂");

    if (lv < NC_HOOK_LEVEL_FULL) {
        // 第 2 层以下是"边缘路径"。选 C 档时到此为止 —— WebView /
        // Capacitor / Flutter 这类自带 IO 栈的 App 用这一档。
        LOGI("hook level = core（%d 个），跳过边缘路径", lv);
    } else {
        // ── 第 2 层：at 家族 + fd 反查（防 sig_find_apk_fd 那类取证）──
        hook_one("faccessat",  (void *) proxy_faccessat,  (void **) &orig_faccessat);
        hook_one("lstat",      (void *) proxy_lstat,      (void **) &orig_lstat);
        hook_one("openat",     (void *) proxy_openat,     (void **) &orig_openat);
        hook_one_opt("openat64",   (void *) proxy_openat64,   (void **) &orig_openat64,
                     "openat 的别名，同址已挂");
        hook_one("__openat_2", (void *) proxy___openat_2, (void **) &orig___openat_2);
        // readlink / readlinkat：目标 so 可能 readlink("/proc/self/fd/N")
        // 反查 fd 真实路径。加固侧 sig_check.c 正是用 readlinkat 这么做的。
        // 代价：只要目标 App 自己也有代码 readlink 到 origin.apk 的 fd，
        // 拿到的是伪造路径（实测未见此情况，但保留开关以便排除）。
        hook_one("readlink",   (void *) proxy_readlink,   (void **) &orig_readlink);
        hook_one("readlinkat", (void *) proxy_readlinkat, (void **) &orig_readlinkat);

        // ── 第 4~6 层：openat2 / statx / opendir，一档一个（便于定位）──
        if (lv >= 4) {
            /* openat2 不注册：bionic 从未封装它（内核 Linux 5.6+ 有，
             * NDK API 23/29/30/35 的 libc 全无此符号）。应用只能自己写
             * syscall(__NR_openat2,...)，不经 libc → 挂不上。
             * 注册只会多一次 dlsym 失败 + 一条日志。
             * proxy_openat2 实现保留：若将来 bionic 加了封装，取消下一行注释。 */
            /* hook_one("openat2", (void *) proxy_openat2, (void **) &orig_openat2); */
        }
        if (lv >= 5) {
            hook_one("statx",   (void *) proxy_statx,   (void **) &orig_statx);
        }
        if (lv >= 6) {
            // opendir 目前是纯透传（proxy_opendir 直接 return orig_opendir），
            // 挂上去只是占位，留位置给将来"拦扫 code_cache 找注入痕迹"。
            hook_one("opendir", (void *) proxy_opendir, (void **) &orig_opendir);
            hook_one_opt("execve", (void *) proxy_execve, (void **) &orig_execve, "exec 参数重写");
            hook_one_opt("execv",  (void *) proxy_execv,  (void **) &orig_execv,  "exec 参数重写");
            hook_one_opt("execvp", (void *) proxy_execvp, (void **) &orig_execvp, "exec 参数重写");
        }
    }

    // 统计关键函数是否挂上：open / __open_2 / fopen 是目标 so 的主力，
    // 加上 access / stat 共 5 个。至少 3 个成功才算可用。
    int ok = 0;
    if (orig_open)     ok++;
    if (orig___open_2) ok++;
    if (orig_fopen)    ok++;
    if (orig_access)   ok++;
    if (orig_stat)     ok++;
    LOGI("hook 汇总: %d/5 关键函数挂上", ok);

    s_installed = (ok >= 3) ? 1 : 0;
    harden_shadowhook_rwx_pages();
    /* 有些系统页/链接器页会在 hook 完成后由框架线程再变成 rwxp，延迟再扫一次 */
    pthread_t th;
    if (pthread_create(&th, NULL, harden_delayed_thread, NULL) == 0) {
        pthread_detach(th);
    }
}

// ─────────────────────── JNI 入口 ───────────────────────

JNIEXPORT jboolean JNICALL
Java_com_nc_uncheck_SigFix_nativeHookApkPathMemfd(JNIEnv *env, jclass clazz,
                                                  jstring apkPath, jbyteArray origin,
                                                  jint level) {
    if (s_installed) return JNI_TRUE;
    if (level < NC_HOOK_LEVEL_CORE) level = NC_HOOK_LEVEL_CORE;
    if (level > NC_HOOK_LEVEL_ALL)  level = NC_HOOK_LEVEL_ALL;
    s_hook_level = (int) level;

    const char *a = (*env)->GetStringUTFChars(env, apkPath, NULL);
    if (!a) return JNI_FALSE;
    strncpy(s_apk_path, a, sizeof(s_apk_path) - 1);
    s_apk_len = strlen(s_apk_path);
    (*env)->ReleaseStringUTFChars(env, apkPath, a);

    /* MFD_CLOEXEC：exec 后子进程不再继承 origin memfd（避免 fd 泄漏与
     * /proc/<child>/fd/N 暴露）；memfd 模式下 exec 参数也不再改写为
     * /proc/self/fd/N（见 rewrite_argv/envp）。 */
    int fd = (int) syscall(__NR_memfd_create, "sigfix-origin.apk", MFD_CLOEXEC);
    if (fd < 0) {
        LOGE("memfd_create failed: %d", errno);
        return JNI_FALSE;
    }
    jsize len = (*env)->GetArrayLength(env, origin);
    jbyte *buf = (*env)->GetByteArrayElements(env, origin, NULL);
    if (!buf) { close(fd); return JNI_FALSE; }
    jsize off = 0;
    while (off < len) {
        ssize_t w = write(fd, buf + off, (size_t) (len - off));
        if (w <= 0) { (*env)->ReleaseByteArrayElements(env, origin, buf, JNI_ABORT); close(fd); return JNI_FALSE; }
        off += (jsize) w;
    }
    (*env)->ReleaseByteArrayElements(env, origin, buf, JNI_ABORT);
    lseek(fd, 0, SEEK_SET);
    s_memfd_fd = fd;
    s_rep_is_memfd = 1;
    snprintf(s_rep_path, sizeof(s_rep_path), "/proc/self/fd/%d", fd);
    {
        struct stat sa, sr;
        if (stat(s_apk_path, &sa) == 0 && stat(s_rep_path, &sr) == 0) {
            s_apk_dev = sa.st_dev; s_apk_ino = sa.st_ino;
            s_apk_mtime = sa.st_mtime;
            s_rep_dev = sr.st_dev; s_rep_ino = sr.st_ino;
            s_meta_ok = 1;
        }
    }

    LOGI("hookApkPath(memfd): apk=%s rep=%s size=%d", s_apk_path, s_rep_path, (int) len);
    patch_all();
    LOGI("native hook(memfd) install %s", s_installed ? "OK" : "FAILED");
    return s_installed ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL
Java_com_nc_uncheck_SigFix_nativeHookApkPath(JNIEnv *env, jclass clazz,
                                             jstring apkPath, jstring repPath,
                                             jint level) {
    if (s_installed) return JNI_TRUE;

    /* 档位由 Java 侧传入（同一个 so 复用于不同 App），越界钳到 [CORE, ALL]，
     * 不报错 —— 尽力而为的降级，不是契约。 */
    if (level < NC_HOOK_LEVEL_CORE) level = NC_HOOK_LEVEL_CORE;
    if (level > NC_HOOK_LEVEL_ALL)  level = NC_HOOK_LEVEL_ALL;
    s_hook_level = (int) level;
    LOGI("hook level = %d（1=core 2=+at 3=all）", s_hook_level);

    const char *a = (*env)->GetStringUTFChars(env, apkPath, NULL);
    const char *b = (*env)->GetStringUTFChars(env, repPath, NULL);
    if (!a || !b) {
        if (a) (*env)->ReleaseStringUTFChars(env, apkPath, a);
        if (b) (*env)->ReleaseStringUTFChars(env, repPath, b);
        return JNI_FALSE;
    }
    strncpy(s_apk_path, a, sizeof(s_apk_path) - 1);
    strncpy(s_rep_path, b, sizeof(s_rep_path) - 1);
    s_apk_len = strlen(s_apk_path);
    (*env)->ReleaseStringUTFChars(env, apkPath, a);
    (*env)->ReleaseStringUTFChars(env, repPath, b);

    LOGI("hookApkPath: apk=%s", s_apk_path);
    LOGI("hookApkPath: rep=%s", s_rep_path);
    {
        struct stat sa, sr;
        if (stat(s_apk_path, &sa) == 0 && stat(s_rep_path, &sr) == 0) {
            s_apk_dev = sa.st_dev; s_apk_ino = sa.st_ino;
            s_apk_mtime = sa.st_mtime;
            s_rep_dev = sr.st_dev; s_rep_ino = sr.st_ino;
            s_meta_ok = 1;
        }
    }

    patch_all();

    LOGI("native hook install %s", s_installed ? "OK" : "FAILED");
    return s_installed ? JNI_TRUE : JNI_FALSE;
}
