// Runtime-forwarding shims for libbinder_ndk.
//
// libnc.so is built with APP_PLATFORM=android-21 and must load on old
// Android devices where libbinder_ndk.so does not exist. Linking it directly
// would add DT_NEEDED and break loading on Android < 10. Instead we resolve
// each needed C API via dlopen/dlsym at call time; if libbinder_ndk.so is
// absent, wrappers fail cleanly and the attestation module degrades to NA.
#include <android/binder_ibinder.h>
#include <android/binder_parcel.h>
#include <android/binder_status.h>
#include <dlfcn.h>

#include <cstddef>
#include <mutex>

/* 不用 std::mutex：bionic 的 pthread_mutex_t 静态初始化在 API21 下没有
 * __cxa_guard 依赖问题；这里用 pthread_mutex_t 静态初始化避免额外
 * libc++ 符号（也方便无异常构建）。 */
static pthread_mutex_t nc_binder_lock = PTHREAD_MUTEX_INITIALIZER;

static void *nc_binder_sym(const char *name) {
    /* 每次查找都重新 dlopen/dlsym（不缓存失败结果）：静态初始化阶段
     * dlopen 失败（如 Android<10 无 libbinder_ndk.so）后，运行期加载
     * 顺序变化或后续调用仍能重试成功。 */
    void *lib = dlopen("libbinder_ndk.so", RTLD_NOW | RTLD_LOCAL);
    if (!lib) return nullptr;
    return dlsym(lib, name);
}

#define NC_WRAP(ret, name, args, call, fail)                              \
    extern "C" ret name args {                                           \
        using Fn = ret (*) args;                                         \
        static Fn fn = nullptr;                                          \
        if (!fn) {                                                       \
            pthread_mutex_lock(&nc_binder_lock);                         \
            if (!fn) fn = reinterpret_cast<Fn>(nc_binder_sym(#name));    \
            pthread_mutex_unlock(&nc_binder_lock);                       \
        }                                                                \
        if (!fn) return fail;                                            \
        return fn call;                                                  \
    }

NC_WRAP(AIBinder_Class *, AIBinder_Class_define,
        (const char *d, AIBinder_Class_onCreate c, AIBinder_Class_onDestroy x,
         AIBinder_Class_onTransact t),
        (d, c, x, t), nullptr)
NC_WRAP(void, AIBinder_Class_setOnDump, (AIBinder_Class *clazz, AIBinder_onDump onDump),
        (clazz, onDump), )
NC_WRAP(void, AIBinder_Weak_delete, (AIBinder_Weak *w), (w), )
NC_WRAP(AIBinder_Weak *, AIBinder_Weak_new, (AIBinder *b), (b), nullptr)
NC_WRAP(AIBinder *, AIBinder_Weak_promote, (AIBinder_Weak *w), (w), nullptr)
NC_WRAP(bool, AIBinder_associateClass, (AIBinder *b, const AIBinder_Class *c), (b, c), false)
NC_WRAP(binder_status_t, AIBinder_dump,
        (AIBinder *b, int fd, const char **args, uint32_t n), (b, fd, args, n),
        STATUS_UNKNOWN_ERROR)
NC_WRAP(void *, AIBinder_getUserData, (AIBinder *b), (b), nullptr)
NC_WRAP(void, AIBinder_incStrong, (AIBinder *b), (b), )
NC_WRAP(void, AIBinder_decStrong, (AIBinder *b), (b), )
NC_WRAP(bool, AIBinder_isRemote, (const AIBinder *b), (b), false)
NC_WRAP(AIBinder *, AIBinder_new, (const AIBinder_Class *c, void *args), (c, args), nullptr)
NC_WRAP(const AIBinder_Class *, AIBinder_getClass, (AIBinder *b), (b), nullptr)
NC_WRAP(const char *, AIBinder_Class_getDescriptor, (const AIBinder_Class *c), (c), nullptr)
NC_WRAP(binder_status_t, AIBinder_prepareTransaction, (AIBinder *b, AParcel **in), (b, in),
        STATUS_UNKNOWN_ERROR)
NC_WRAP(binder_status_t, AIBinder_transact,
        (AIBinder *b, transaction_code_t code, AParcel **in, AParcel **out,
         binder_flags_t flags),
        (b, code, in, out, flags), STATUS_UNKNOWN_ERROR)

NC_WRAP(void, AParcel_delete, (AParcel *p), (p), )
NC_WRAP(int32_t, AParcel_getDataPosition, (const AParcel *p), (p), -1)
NC_WRAP(binder_status_t, AParcel_setDataPosition, (const AParcel *p, int32_t pos), (p, pos),
        STATUS_UNKNOWN_ERROR)
NC_WRAP(binder_status_t, AParcel_readBool, (const AParcel *p, bool *v), (p, v),
        STATUS_UNKNOWN_ERROR)
NC_WRAP(binder_status_t, AParcel_readByteArray,
        (const AParcel *p, void *data, AParcel_byteArrayAllocator a), (p, data, a),
        STATUS_UNKNOWN_ERROR)
NC_WRAP(binder_status_t, AParcel_readInt32, (const AParcel *p, int32_t *v), (p, v),
        STATUS_UNKNOWN_ERROR)
NC_WRAP(binder_status_t, AParcel_readInt64, (const AParcel *p, int64_t *v), (p, v),
        STATUS_UNKNOWN_ERROR)
NC_WRAP(binder_status_t, AParcel_readParcelableArray,
        (const AParcel *p, void *data, AParcel_parcelableArrayAllocator a,
         AParcel_readParcelableElement r),
        (p, data, a, r), STATUS_UNKNOWN_ERROR)
NC_WRAP(binder_status_t, AParcel_readStatusHeader, (const AParcel *p, AStatus **s), (p, s),
        STATUS_UNKNOWN_ERROR)
NC_WRAP(binder_status_t, AParcel_readString,
        (const AParcel *p, void *data, AParcel_stringAllocator a), (p, data, a),
        STATUS_UNKNOWN_ERROR)
NC_WRAP(binder_status_t, AParcel_readStrongBinder, (const AParcel *p, AIBinder **b), (p, b),
        STATUS_UNKNOWN_ERROR)
NC_WRAP(binder_status_t, AParcel_writeBool, (AParcel *p, bool v), (p, v),
        STATUS_UNKNOWN_ERROR)
NC_WRAP(binder_status_t, AParcel_writeByteArray,
        (AParcel *p, const int8_t *data, int32_t len), (p, data, len),
        STATUS_UNKNOWN_ERROR)
NC_WRAP(binder_status_t, AParcel_writeInt32, (AParcel *p, int32_t v), (p, v),
        STATUS_UNKNOWN_ERROR)
NC_WRAP(binder_status_t, AParcel_writeInt64, (AParcel *p, int64_t v), (p, v),
        STATUS_UNKNOWN_ERROR)
NC_WRAP(binder_status_t, AParcel_writeParcelableArray,
        (AParcel *p, const void *data, int32_t len, AParcel_writeParcelableElement w),
        (p, data, len, w), STATUS_UNKNOWN_ERROR)
NC_WRAP(binder_status_t, AParcel_writeStatusHeader, (AParcel *p, const AStatus *s), (p, s),
        STATUS_UNKNOWN_ERROR)
NC_WRAP(binder_status_t, AParcel_writeString, (AParcel *p, const char *s, int32_t len),
        (p, s, len), STATUS_UNKNOWN_ERROR)
NC_WRAP(binder_status_t, AParcel_writeStrongBinder, (AParcel *p, AIBinder *b), (p, b),
        STATUS_UNKNOWN_ERROR)

NC_WRAP(void, AStatus_delete, (AStatus *s), (s), )
NC_WRAP(AStatus *, AStatus_fromStatus, (binder_status_t st), (st), nullptr)
NC_WRAP(bool, AStatus_isOk, (const AStatus *s), (s), false)
NC_WRAP(binder_exception_t, AStatus_getExceptionCode, (const AStatus *s), (s),
        EX_NONE)
NC_WRAP(int32_t, AStatus_getServiceSpecificError, (const AStatus *s), (s), 0)
NC_WRAP(binder_status_t, AStatus_getStatus, (const AStatus *s), (s),
        STATUS_UNKNOWN_ERROR)
NC_WRAP(const char *, AStatus_getMessage, (const AStatus *s), (s), nullptr)
