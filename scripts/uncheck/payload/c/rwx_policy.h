#ifndef USIGN_RWX_POLICY_H
#define USIGN_RWX_POLICY_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* 决定一个 W+X maps 页是否应被硬化成 R-X（1=硬化，0=不碰）。
 *
 * 规则（M4，2027-01-01）：
 *   · 匿名页：只硬化本 libusign 静态链入的 shadowhook 自己 mmap 的 trampoline
 *     页（地址落在 sh_trampo_get_own_pages 记录的范围内）。App 自带的另一份
 *     shadowhook（如 LSPlant）即使页名同为 [anon:shadowhook-*] 也不碰，避免
 *     其回收槽位 memset 写 RX 页触发 SIGSEGV。
 *   · 文件页：只硬化 shadowhook 实际改写过的 libc.so / linker 页；不再按
 *     /system/、/apex/ 大范围扫，避免误去某库数据 RWX 页的 W。
 */
static inline int usign_rwx_should_harden(unsigned long start, unsigned long end,
                                          const char *name,
                                          const uintptr_t *own_start,
                                          const uintptr_t *own_end,
                                          size_t own_n) {
    if (name == NULL) return 0;
    while (*name == ' ' || *name == '\t') name++;
    if (*name == '\0') return 0;
    if (name[0] == '[') {
        for (size_t i = 0; i < own_n; i++) {
            if (start < own_end[i] && end > own_start[i]) return 1;
        }
        return 0;
    }
    if (strstr(name, "libc.so") != NULL) return 1;
    if (strstr(name, "linker") != NULL) return 1;
    return 0;
}

#endif /* USIGN_RWX_POLICY_H */
