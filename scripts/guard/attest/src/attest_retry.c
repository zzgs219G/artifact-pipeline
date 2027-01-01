#include "attest_retry.h"

#include <time.h>

/* 与 AOSP android/binder_status.h / keystore2 ResponseCode.aidl 对齐 */
#define NC_EX_SERVICE_SPECIFIC (-8)
#define NC_EX_TRANSACTION_FAILED (-129)
#define NC_STATUS_DEAD_OBJECT (-32)   /* -EPIPE */
#define NC_STATUS_TIMED_OUT (-110)    /* -ETIMEDOUT */
#define NC_RESP_OUT_OF_KEYS 22
#define NC_RESP_OUT_OF_KEYS_REQUIRES_SYSTEM_UPGRADE 23
#define NC_RESP_OUT_OF_KEYS_PENDING_INTERNET_CONNECTIVITY 24
#define NC_RESP_OUT_OF_KEYS_TRANSIENT_ERROR 25
#define NC_RESP_OUT_OF_KEYS_PERMANENT_ERROR 26
#define NC_RESP_GET_ATTESTATION_APPLICATION_ID_FAILED 27

static long nc_retry_real_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (long) ts.tv_sec * 1000L + (long) (ts.tv_nsec / 1000000L);
}

static void nc_retry_real_sleep_ms(long ms) {
    if (ms <= 0) return;
    struct timespec ts;
    ts.tv_sec = (time_t) (ms / 1000L);
    ts.tv_nsec = (long) ((ms % 1000L) * 1000000L);
    (void) nanosleep(&ts, NULL);
}

void nc_attest_retry_init(nc_attest_retry_t *r) {
    if (!r) return;
    r->now_ms = nc_retry_real_now_ms;
    r->sleep_ms = nc_retry_real_sleep_ms;
    r->start_ms = r->now_ms();
    r->budget_ms = NC_ATTEST_RETRY_BUDGET_MS;
}

void nc_attest_retry_init_with(nc_attest_retry_t *r,
                               nc_attest_retry_now_fn now_ms,
                               nc_attest_retry_sleep_fn sleep_ms) {
    if (!r) return;
    r->now_ms = now_ms;
    r->sleep_ms = sleep_ms;
    r->start_ms = now_ms ? now_ms() : 0;
    r->budget_ms = NC_ATTEST_RETRY_BUDGET_MS;
}

int nc_attest_retry_is_retryable(int exception_code, int status,
                                 int service_specific_error) {
    if (exception_code == NC_EX_SERVICE_SPECIFIC) {
        switch (service_specific_error) {
            case NC_RESP_OUT_OF_KEYS:
            case NC_RESP_OUT_OF_KEYS_PENDING_INTERNET_CONNECTIVITY:
            case NC_RESP_OUT_OF_KEYS_TRANSIENT_ERROR:
            case NC_RESP_GET_ATTESTATION_APPLICATION_ID_FAILED:
                return 1;
            default:
                return 0;
        }
    }
    if (exception_code == NC_EX_TRANSACTION_FAILED) {
        /* keystore2 崩溃重启窗口 → DEAD_OBJECT；偶发 IPC 超时 → TIMED_OUT */
        return status == NC_STATUS_DEAD_OBJECT || status == NC_STATUS_TIMED_OUT;
    }
    return 0;
}

int nc_attest_retry_is_permanent_na(int exception_code, int service_specific_error) {
    if (exception_code != NC_EX_SERVICE_SPECIFIC) return 0;
    return service_specific_error == NC_RESP_OUT_OF_KEYS_REQUIRES_SYSTEM_UPGRADE
        || service_specific_error == NC_RESP_OUT_OF_KEYS_PERMANENT_ERROR;
}

int nc_attest_retry_backoff(nc_attest_retry_t *r, int retry_index) {
    static const long delays_ms[NC_ATTEST_RETRY_MAX_ATTEMPTS - 1] = { 200L, 500L };
    if (!r || !r->now_ms || !r->sleep_ms) return 0;
    if (retry_index < 0 || retry_index >= NC_ATTEST_RETRY_MAX_ATTEMPTS - 1) return 0;
    long now = r->now_ms();
    long delay = delays_ms[retry_index];
    /* 严格小于预算：保证实际总耗时 < 1.5s（budget=1400ms）。 */
    if (now - r->start_ms + delay >= r->budget_ms) return 0;
    r->sleep_ms(delay);
    return 1;
}
