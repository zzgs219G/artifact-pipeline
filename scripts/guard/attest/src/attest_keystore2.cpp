#include "attest_keystore2.h"
#include "attest_retry.h"

#include <aidl/android/hardware/security/keymint/Algorithm.h>
#include <aidl/android/hardware/security/keymint/Digest.h>
#include <aidl/android/hardware/security/keymint/EcCurve.h>
#include <aidl/android/hardware/security/keymint/KeyParameter.h>
#include <aidl/android/hardware/security/keymint/KeyParameterValue.h>
#include <aidl/android/hardware/security/keymint/KeyPurpose.h>
#include <aidl/android/hardware/security/keymint/SecurityLevel.h>
#include <aidl/android/hardware/security/keymint/Tag.h>
#include <aidl/android/system/keystore2/Domain.h>
#include <aidl/android/system/keystore2/IKeystoreSecurityLevel.h>
#include <aidl/android/system/keystore2/IKeystoreService.h>
#include <aidl/android/system/keystore2/KeyDescriptor.h>
#include <aidl/android/system/keystore2/KeyEntryResponse.h>
#include <aidl/android/system/keystore2/KeyMetadata.h>
#include <android/binder_manager.h>
#include <dlfcn.h>
#include <pthread.h>
#include <unistd.h>

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace km = aidl::android::hardware::security::keymint;
namespace ks2 = aidl::android::system::keystore2;

namespace {

/* 返回值约定（见 attest_keystore2.h）：
 *   0  成功
 *   1  平台不支持（无 libbinder_ndk / 无 keystore2 服务）→ 调用方 NA 降级
 *  -1  参数/内存等内部错误
 *  -2  有 keystore2 服务但调用/解析失败 → 调用方 fail-closed */
constexpr int kOk = 0;
constexpr int kUnsupported = 1;
constexpr int kInternalError = -1;
constexpr int kServiceFailed = -2;
constexpr size_t kChallengeMin = 6;    /* alias 取前 6 字节 */
constexpr size_t kChallengeMax = 128;

}  // namespace

static km::KeyParameter make_param(km::Tag tag, km::KeyParameterValue value) {
    km::KeyParameter p;
    p.tag = tag;
    p.value = std::move(value);
    return p;
}

static void fmt_status(const ndk::ScopedAStatus& st, const char* what,
                       char* reason, size_t rlen) {
    if (rlen == 0) return;
    if (st.getExceptionCode() == EX_SERVICE_SPECIFIC) {
        snprintf(reason, rlen, "%s: service error %d", what, st.getServiceSpecificError());
    } else {
        snprintf(reason, rlen, "%s: binder error %d status %d", what,
                 static_cast<int>(st.getExceptionCode()),
                 static_cast<int>(st.getStatus()));
    }
}

static bool status_retryable(const ndk::ScopedAStatus& st) {
    return nc_attest_retry_is_retryable(
            static_cast<int>(st.getExceptionCode()),
            static_cast<int>(st.getStatus()),
            static_cast<int>(st.getServiceSpecificError())) != 0;
}

static bool status_permanent_na(const ndk::ScopedAStatus& st) {
    return nc_attest_retry_is_permanent_na(
            static_cast<int>(st.getExceptionCode()),
            static_cast<int>(st.getServiceSpecificError())) != 0;
}

static int der_cert_total(const uint8_t* p, size_t remain, size_t* total) {
    if (remain < 2 || p[0] != 0x30) return -1;
    size_t len = 0;
    size_t pos = 2;
    uint8_t b = p[1];
    if (b & 0x80) {
        size_t n = b & 0x7f;
        if (n == 0 || n > 4 || remain < 2 + n) return -1;
        for (size_t i = 0; i < n; i++) len = (len << 8) | p[2 + i];
        pos = 2 + n;
    } else {
        len = b;
    }
    if (len > remain - pos) return -1;
    *total = pos + len;
    return 0;
}

static int append_cert(const uint8_t* der, size_t len, nc_attest_chain_t* out) {
    if (!der || len == 0 || !out) return -1;
    uint8_t* copy = static_cast<uint8_t*>(malloc(len));
    if (!copy) return -1;
    memcpy(copy, der, len);

    const size_t n = out->cert_count + 1;
    /* 先把两个数组都 realloc 好再提交，避免一个成功一个失败留下
     * 「certs 已扩容、cert_lens 未扩容」的半成品状态。 */
    uint8_t** new_certs = static_cast<uint8_t**>(
            realloc(out->certs, n * sizeof(uint8_t*)));
    if (!new_certs) { free(copy); return -1; }
    out->certs = new_certs;

    size_t* new_lens = static_cast<size_t*>(
            realloc(out->cert_lens, n * sizeof(size_t)));
    if (!new_lens) {
        /* certs 已扩容但 cert_count 未变：旧条目仍有效，仅容量变大，
         * 释放时按 cert_count 遍历，不会泄漏/越界。 */
        free(copy);
        return -1;
    }
    out->cert_lens = new_lens;
    out->certs[out->cert_count] = copy;
    out->cert_lens[out->cert_count] = len;
    out->cert_count = n;
    return 0;
}

static int append_cert_concat(const std::vector<uint8_t>& buf, nc_attest_chain_t* out) {
    size_t off = 0;
    while (off < buf.size()) {
        size_t total = 0;
        if (der_cert_total(buf.data() + off, buf.size() - off, &total) != 0) return -1;
        if (append_cert(buf.data() + off, total, out) != 0) return -1;
        off += total;
    }
    return 0;
}

void nc_attest_chain_free(nc_attest_chain_t* c) {
    if (!c) return;
    for (size_t i = 0; i < c->cert_count; i++) free(c->certs[i]);
    free(c->certs);
    free(c->cert_lens);
    c->certs = nullptr;
    c->cert_lens = nullptr;
    c->cert_count = 0;
}

using WaitForServiceFn = AIBinder* (*)(const char*);

static WaitForServiceFn get_wait_for_service() {
    static std::atomic<WaitForServiceFn> fn{nullptr};
    WaitForServiceFn f = fn.load(std::memory_order_acquire);
    if (f) return f;
    /* 非阻塞：Android < 12 没有 keystore2，waitForService 会挂住启动；
     * checkService 不存在服务时立即返回 null → NA 降级。
     * 失败不缓存（下次重试），成功用 release 发布。 */
    static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_lock(&lock);
    f = fn.load(std::memory_order_relaxed);
    if (!f) {
        void* lib = dlopen("libbinder_ndk.so", RTLD_NOW | RTLD_LOCAL);
        if (lib) {
            f = reinterpret_cast<WaitForServiceFn>(
                    dlsym(lib, "AServiceManager_checkService"));
            if (f) {
                fn.store(f, std::memory_order_release);
            } else {
                dlclose(lib);  /* 符号缺失：释放句柄，避免重复 dlopen 泄漏 */
            }
        }
    }
    pthread_mutex_unlock(&lock);
    return f;
}

int nc_attest_keystore2_generate(const char* package_name,
                                 uint32_t uid,
                                 const uint8_t* challenge,
                                 size_t challenge_len,
                                 nc_attest_chain_t* out,
                                 char* reason, size_t reason_len) {
    if (reason && reason_len) reason[0] = '\0';
    if (!out) return kInternalError;
    memset(out, 0, sizeof(*out));
    /* alias 格式化读前 6 字节，短于 6 会越界读；调用方固定传 32 字节，
     * 这里保留最小长度校验，防止公共 API 被误用。 */
    if (!challenge || challenge_len < kChallengeMin
        || challenge_len > kChallengeMax) {
        snprintf(reason, reason_len, "invalid challenge");
        return kInternalError;
    }
    if (!package_name || package_name[0] == '\0') {
        snprintf(reason, reason_len, "empty package name");
        return kInternalError;
    }

    WaitForServiceFn waitForService = get_wait_for_service();
    if (!waitForService) {
        snprintf(reason, reason_len, "libbinder_ndk unavailable");
        return kUnsupported; /* 平台不支持 → NA */
    }

    /* 小池固定 alias（8 槽，按 pid 选槽）：原先按 challenge 随机 6 字节生成，
     * 进程若在 generateKey 后、deleteKey 前退出会持久残留孤儿 key（Domain::APP
     * 持久化）。改成小池 + 生成前先删同槽，残留名字有限且下次自动清掉。 */
    char alias[80];
    unsigned slot = (unsigned) (getpid() & 7);
    snprintf(alias, sizeof(alias), "nc_att_slot_%u", slot);

    ks2::KeyDescriptor key;
    key.domain = ks2::Domain::APP;
    key.nspace = static_cast<int64_t>(uid);
    key.alias = std::string(alias);
    key.blob = std::nullopt;

    std::vector<uint8_t> chal(challenge, challenge + challenge_len);
    std::vector<km::KeyParameter> params;
    params.push_back(make_param(km::Tag::ALGORITHM,
            km::KeyParameterValue::make<km::KeyParameterValue::algorithm>(km::Algorithm::EC)));
    params.push_back(make_param(km::Tag::KEY_SIZE,
            km::KeyParameterValue::make<km::KeyParameterValue::integer>(256)));
    params.push_back(make_param(km::Tag::PURPOSE,
            km::KeyParameterValue::make<km::KeyParameterValue::keyPurpose>(km::KeyPurpose::SIGN)));
    params.push_back(make_param(km::Tag::PURPOSE,
            km::KeyParameterValue::make<km::KeyParameterValue::keyPurpose>(km::KeyPurpose::VERIFY)));
    params.push_back(make_param(km::Tag::DIGEST,
            km::KeyParameterValue::make<km::KeyParameterValue::digest>(km::Digest::SHA_2_256)));
    params.push_back(make_param(km::Tag::EC_CURVE,
            km::KeyParameterValue::make<km::KeyParameterValue::ecCurve>(km::EcCurve::P_256)));
    params.push_back(make_param(km::Tag::NO_AUTH_REQUIRED,
            km::KeyParameterValue::make<km::KeyParameterValue::boolValue>(true)));
    params.push_back(make_param(km::Tag::ATTESTATION_CHALLENGE,
            km::KeyParameterValue::make<km::KeyParameterValue::blob>(chal)));

    /* 瞬态失败重试：keystore2 崩溃重启（DEAD_OBJECT）/ 偶发超时 / RKP 池
     * 临时空（22/24/25/27）时在**后台线程**内短退避重试（200ms/500ms，
     * 总预算 1400ms < 1.5s）。每次重试重新 checkService/fromBinder/
     * getSecurityLevel，DEAD_OBJECT 后旧 binder 代理已死，必须换新代理。 */
    nc_attest_retry_t retry;
    nc_attest_retry_init(&retry);

    for (int attempt = 0; attempt < NC_ATTEST_RETRY_MAX_ATTEMPTS; attempt++) {
        if (reason && reason_len) reason[0] = '\0';
        ndk::SpAIBinder binder(
                waitForService("android.system.keystore2.IKeystoreService/default"));
        if (binder.get() == nullptr) {
            snprintf(reason, reason_len, "keystore2 service unavailable");
            if (attempt + 1 < NC_ATTEST_RETRY_MAX_ATTEMPTS
                && nc_attest_retry_backoff(&retry, attempt)) {
                continue;
            }
            return kUnsupported; /* 服务始终不可用 → NA（旧系统/无 keystore2） */
        }
        std::shared_ptr<ks2::IKeystoreService> ks =
                ks2::IKeystoreService::fromBinder(binder);
        if (!ks) {
            snprintf(reason, reason_len, "keystore2 fromBinder failed");
            return kServiceFailed; /* 有服务但绑定失败：不允许降级 */
        }

        std::shared_ptr<ks2::IKeystoreSecurityLevel> sec;
        ndk::ScopedAStatus st =
                ks->getSecurityLevel(km::SecurityLevel::TRUSTED_ENVIRONMENT, &sec);
        if (!st.isOk() || !sec) {
            fmt_status(st, "getSecurityLevel", reason, reason_len);
            if (status_permanent_na(st)) return kUnsupported;
            if (status_retryable(st)
                && attempt + 1 < NC_ATTEST_RETRY_MAX_ATTEMPTS
                && nc_attest_retry_backoff(&retry, attempt)) {
                continue;
            }
            return kServiceFailed;
        }

        /* 先清同槽旧 key（上次异常退出残留 / 重试），失败忽略 */
        (void) ks->deleteKey(key);

        ks2::KeyMetadata md;
        st = sec->generateKey(key, std::nullopt, params, 0, {}, &md);
        if (!st.isOk()) {
            fmt_status(st, "generateKey", reason, reason_len);
            /* 可能残留半成品 alias，尽力删一次 */
            (void) ks->deleteKey(key);
            if (status_permanent_na(st)) return kUnsupported;
            if (status_retryable(st)
                && attempt + 1 < NC_ATTEST_RETRY_MAX_ATTEMPTS
                && nc_attest_retry_backoff(&retry, attempt)) {
                continue;
            }
            return kServiceFailed;
        }

        std::optional<std::vector<uint8_t>> leaf = md.certificate;
        std::optional<std::vector<uint8_t>> rest = md.certificateChain;
        /* 某些 OEM 的 generateKey 响应只带 leaf（或缺链），需 getKeyEntry 补全；
         * 只要 leaf 或 rest 任一缺失就回退一次。 */
        if (!leaf || leaf->empty() || !rest || rest->empty()) {
            ks2::KeyEntryResponse entry;
            ndk::ScopedAStatus est = ks->getKeyEntry(key, &entry);
            if (!est.isOk()) {
                fmt_status(est, "getKeyEntry", reason, reason_len);
                bool leaf_missing = (!leaf || leaf->empty());
                if (leaf_missing && status_retryable(est)
                    && attempt + 1 < NC_ATTEST_RETRY_MAX_ATTEMPTS
                    && nc_attest_retry_backoff(&retry, attempt)) {
                    (void) ks->deleteKey(key);
                    continue;
                }
            }
            if (est.isOk()) {
                /* 只补缺失字段，不用回退结果无条件覆盖 generateKey 已给的好链 */
                if ((!leaf || leaf->empty())
                    && entry.metadata.certificate && !entry.metadata.certificate->empty()) {
                    leaf = entry.metadata.certificate;
                }
                if ((!rest || rest->empty())
                    && entry.metadata.certificateChain && !entry.metadata.certificateChain->empty()) {
                    rest = entry.metadata.certificateChain;
                }
            }
        }

        int rc = kOk;
        if (!leaf || leaf->empty()) {
            snprintf(reason, reason_len, "keystore2 returned no certificate");
            rc = kInternalError;
        } else {
            if (append_cert(leaf->data(), leaf->size(), out) != 0) {
                snprintf(reason, reason_len, "oom cert leaf");
                rc = kInternalError;
            } else if (rest && !rest->empty()) {
                if (append_cert_concat(*rest, out) != 0) {
                    snprintf(reason, reason_len, "invalid certificateChain DER");
                    rc = kInternalError;
                }
            }
        }

        /* 用完即删临时 key alias */
        (void) ks->deleteKey(key);

        if (rc != 0) {
            nc_attest_chain_free(out);
        }
        return rc;
    }

    return kServiceFailed; /* 循环必然在内部 return；防御性兜底 */
}
