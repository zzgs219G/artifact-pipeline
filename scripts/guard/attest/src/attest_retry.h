#ifndef NC_ATTEST_RETRY_H
#define NC_ATTEST_RETRY_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* 重试策略：最多 3 次尝试（首次 + 2 次重试），退避 200ms / 500ms。
 * 总预算 1400ms（< 1.5s），且每次退避前用单调时钟检查已耗时，绝不突破预算。
 * 只在后台 attest 线程内调用，不阻塞主线程。 */
#define NC_ATTEST_RETRY_MAX_ATTEMPTS 3
#define NC_ATTEST_RETRY_BUDGET_MS 1400L

/* AOSP binder_status.h 固定值（避免宿主测试依赖 Android 头文件）：
 *   EX_SERVICE_SPECIFIC = -8
 *   EX_TRANSACTION_FAILED = -129
 *   STATUS_DEAD_OBJECT = -EPIPE = -32
 *   STATUS_TIMED_OUT = -ETIMEDOUT = -110
 * ResponseCode（keystore2 ResponseCode.aidl）：
 *   22 OUT_OF_KEYS（API<34 的池耗尽，官方注释：client simply had to retry）
 *   24 OUT_OF_KEYS_PENDING_INTERNET_CONNECTIVITY
 *   25 OUT_OF_KEYS_TRANSIENT_ERROR
 *   27 GET_ATTESTATION_APPLICATION_ID_FAILED
 *   23 OUT_OF_KEYS_REQUIRES_SYSTEM_UPGRADE / 26 OUT_OF_KEYS_PERMANENT_ERROR
 *     属于永久不可 provisioning，明确归 NA（不重试）。 */

typedef long (*nc_attest_retry_now_fn)(void);
typedef void (*nc_attest_retry_sleep_fn)(long ms);

typedef struct {
    nc_attest_retry_now_fn now_ms;
    nc_attest_retry_sleep_fn sleep_ms;
    long start_ms;
    long budget_ms;
} nc_attest_retry_t;

/* 生产用：单调时钟 + nanosleep。 */
void nc_attest_retry_init(nc_attest_retry_t *r);

/* 宿主测试用：注入时钟/睡眠钩子。 */
void nc_attest_retry_init_with(nc_attest_retry_t *r,
                               nc_attest_retry_now_fn now_ms,
                               nc_attest_retry_sleep_fn sleep_ms);

/* 该 Binder 状态是否属于可重试的瞬态错误。 */
int nc_attest_retry_is_retryable(int exception_code, int status,
                                 int service_specific_error);

/* 该 Binder 状态是否属于永久不可 provisioning（23/26）→ 调用方归 NA。 */
int nc_attest_retry_is_permanent_na(int exception_code, int service_specific_error);

/* 第 retry_index 次重试（0→200ms，1→500ms）退避。
 * 返回 1 表示已等待可继续重试；0 表示次数用尽/预算不足，调用方应停止。 */
int nc_attest_retry_backoff(nc_attest_retry_t *r, int retry_index);

#ifdef __cplusplus
}
#endif

#endif /* NC_ATTEST_RETRY_H */
