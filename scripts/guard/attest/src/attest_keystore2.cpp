#include "attest_keystore2.h"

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
#include <time.h>
#include <unistd.h>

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
    uint8_t* copy = (uint8_t*) malloc(len);
    if (!copy) return -1;
    memcpy(copy, der, len);
    uint8_t** nc = (uint8_t**) realloc(out->certs, (out->cert_count + 1) * sizeof(uint8_t*));
    if (!nc) { free(copy); return -1; }
    out->certs = nc;
    size_t* nl = (size_t*) realloc(out->cert_lens,
                                   (out->cert_count + 1) * sizeof(size_t));
    if (!nl) { free(copy); return -1; }
    out->cert_lens = nl;
    out->certs[out->cert_count] = copy;
    out->cert_lens[out->cert_count] = len;
    out->cert_count++;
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
    static WaitForServiceFn fn = nullptr;
    if (!fn) {
        void* lib = dlopen("libbinder_ndk.so", RTLD_NOW | RTLD_LOCAL);
        if (lib) {
            /* 非阻塞：Android < 12 没有 keystore2，waitForService 会挂住启动；
             * checkService 不存在服务时立即返回 null → NA 降级。 */
            fn = reinterpret_cast<WaitForServiceFn>(
                    dlsym(lib, "AServiceManager_checkService"));
        }
    }
    return fn;
}

static int nc_attest_keystore2_generate_impl(const char* package_name,
                                             uint32_t uid,
                                             const uint8_t* challenge,
                                             size_t challenge_len,
                                             nc_attest_chain_t* out,
                                             char* reason, size_t reason_len) {
    (void) package_name;
    if (reason && reason_len) reason[0] = '\0';
    if (!out) return -1;
    memset(out, 0, sizeof(*out));
    /* alias 格式化读前 6 字节，短于 6 会越界读；调用方固定传 32 字节，
     * 这里保留最小长度校验，防止公共 API 被误用。 */
    if (!challenge || challenge_len < 6 || challenge_len > 128) {
        snprintf(reason, reason_len, "invalid challenge");
        return -1;
    }

    WaitForServiceFn waitForService = get_wait_for_service();
    if (!waitForService) {
        snprintf(reason, reason_len, "libbinder_ndk unavailable");
        return 1; /* 平台不支持 → NA */
    }
    ndk::SpAIBinder binder(
            waitForService("android.system.keystore2.IKeystoreService/default"));
    if (binder.get() == nullptr) {
        snprintf(reason, reason_len, "keystore2 service unavailable");
        return 1;
    }
    std::shared_ptr<ks2::IKeystoreService> ks =
            ks2::IKeystoreService::fromBinder(binder);
    if (!ks) {
        snprintf(reason, reason_len, "keystore2 fromBinder failed");
        return -2; /* 有服务但绑定失败：不允许降级 */
    }

    std::shared_ptr<ks2::IKeystoreSecurityLevel> sec;
    ndk::ScopedAStatus st =
            ks->getSecurityLevel(km::SecurityLevel::TRUSTED_ENVIRONMENT, &sec);
    if (!st.isOk() || !sec) {
        fmt_status(st, "getSecurityLevel", reason, reason_len);
        return -2;
    }

    char alias[80];
    snprintf(alias, sizeof(alias), "nc_att_%02x%02x%02x%02x%02x%02x",
             challenge[0], challenge[1], challenge[2],
             challenge[3], challenge[4], challenge[5]);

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

    ks2::KeyMetadata md;
    st = sec->generateKey(key, std::nullopt, params, 0, {}, &md);
    bool generated = st.isOk();
    if (!generated) {
        fmt_status(st, "generateKey", reason, reason_len);
        /* 可能残留半成品 alias，尽力删一次 */
        (void) ks->deleteKey(key);
        return -2;
    }

    std::optional<std::vector<uint8_t>> leaf = md.certificate;
    std::optional<std::vector<uint8_t>> rest = md.certificateChain;
    if (!leaf || leaf->empty()) {
        ks2::KeyEntryResponse entry;
        ndk::ScopedAStatus est = ks->getKeyEntry(key, &entry);
        if (!est.isOk()) fmt_status(est, "getKeyEntry", reason, reason_len);
        if (est.isOk()) {
            leaf = entry.metadata.certificate;
            rest = entry.metadata.certificateChain;
        }
    }

    int rc = 0;
    if (!leaf || leaf->empty()) {
        snprintf(reason, reason_len, "keystore2 returned no certificate");
        rc = -1;
    } else {
        if (append_cert(leaf->data(), leaf->size(), out) != 0) {
            snprintf(reason, reason_len, "oom cert leaf");
            rc = -1;
        } else if (rest && !rest->empty()) {
            if (append_cert_concat(*rest, out) != 0) {
                snprintf(reason, reason_len, "invalid certificateChain DER");
                rc = -1;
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

/*
 * 后台线程 + 超时保护：generateKey / binder IPC 可能阻塞（keystore2 忙、TEE
 * 慢、被 seccomp 拦截），不能卡在 app 启动主线程。工作线程跑完后由调用方
 * 读取结果；超时返回 -2（有服务但未按时完成），不杀也不无限等待。
 * 超时后线程 detach：进程退出/后续重启即清理；不会重复生成。
 */
struct nc_gen_thread_arg {
    uint32_t uid;
    uint8_t challenge[128];
    size_t challenge_len;
    nc_attest_chain_t out;     /* 工作线程私有；调用方拷贝后才释放 */
    char reason[256];
    size_t reason_len;
    int rc;
    volatile int done;
};

static void* nc_gen_thread_fn(void* p) {
    struct nc_gen_thread_arg* a = (struct nc_gen_thread_arg*) p;
    a->rc = nc_attest_keystore2_generate_impl(nullptr, a->uid,
                                             a->challenge, a->challenge_len,
                                             &a->out, a->reason, sizeof(a->reason));
    __atomic_store_n(&a->done, 1, __ATOMIC_RELEASE);
    return nullptr;
}

int nc_attest_keystore2_generate(const char* package_name,
                                 uint32_t uid,
                                 const uint8_t* challenge,
                                 size_t challenge_len,
                                 nc_attest_chain_t* out,
                                 char* reason, size_t reason_len) {
    if (reason && reason_len) reason[0] = '\0';
    if (!out) return -1;
    memset(out, 0, sizeof(*out));
    if (!challenge || challenge_len < 6 || challenge_len > 128) {
        snprintf(reason, reason_len, "invalid challenge");
        return -2;
    }

    /* 平台探测（同步、非阻塞、开销极小）：无 libbinder_ndk.so 或无
     * keystore2 服务（Android<12）直接返回 1=NA，不启动后台线程。
     * checkService 只做一次 binder 查询，不会像 waitForService 那样挂起。 */
    WaitForServiceFn waitForService = get_wait_for_service();
    if (!waitForService) {
        snprintf(reason, reason_len, "libbinder_ndk unavailable");
        return 1;
    }
    ndk::SpAIBinder probe(
            waitForService("android.system.keystore2.IKeystoreService/default"));
    if (probe.get() == nullptr) {
        snprintf(reason, reason_len, "keystore2 service unavailable");
        return 1;
    }
    if (!package_name || !package_name[0]) {
        snprintf(reason, reason_len, "empty package name");
        return -2;
    }

    struct nc_gen_thread_arg* arg =
            (struct nc_gen_thread_arg*) calloc(1, sizeof(*arg));
    if (!arg) {
        snprintf(reason, reason_len, "oom thread arg");
        return -2;
    }
    (void) package_name;
    arg->uid = uid;
    memcpy(arg->challenge, challenge, challenge_len);
    arg->challenge_len = challenge_len;
    arg->done = 0;

    pthread_t th;
    if (pthread_create(&th, nullptr, nc_gen_thread_fn, arg) != 0) {
        /* 线程创建失败：退回同步执行（保守，不因 OOM 直接放行） */
        arg->rc = nc_attest_keystore2_generate_impl(package_name, uid, challenge,
                                                    challenge_len, out, reason,
                                                    reason_len);
        int rc = arg->rc;
        free(arg);
        return rc;
    }

    /* 最多等 8 秒；正常路径 ~100ms。超时 detach 并返回 -2。
     * 用 nanosleep 轮询 done（不用 clock_nanosleep 的相对时间，避免
     * bionic 下 API 差异）。 */
    const int max_wait_ms = 8000;
    const int step_ms = 50;
    int waited = 0;
    while (waited < max_wait_ms) {
        if (__atomic_load_n(&arg->done, __ATOMIC_ACQUIRE)) break;
        struct timespec ts;
        ts.tv_sec = 0;
        ts.tv_nsec = (long) step_ms * 1000000L;
        nanosleep(&ts, nullptr);
        waited += step_ms;
    }

    if (!__atomic_load_n(&arg->done, __ATOMIC_ACQUIRE)) {
        /* 超时：工作线程 detach 后继续持有 arg 直到写完（其私有缓冲，不碰
         * 调用方内存）；调用方拿到 -2 即丢弃，不读 out/reason 里的半成品。 */
        pthread_detach(th);
        snprintf(reason, reason_len, "keystore2 generate timeout");
        return -2;
    }
    int rc = arg->rc;
    if (reason && reason_len) {
        snprintf(reason, reason_len, "%s", arg->reason);
    }
    if (rc == 0) {
        *out = arg->out;   /* 所有权转移给调用方 */
        arg->out.certs = nullptr;
        arg->out.cert_lens = nullptr;
        arg->out.cert_count = 0;
    }
    nc_attest_chain_free(&arg->out);
    free(arg);
    return rc;
}
