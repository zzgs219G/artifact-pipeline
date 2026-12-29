// javahook_jni.cpp — JNI bridge for LSPlant (independent module, does NOT touch uncheck payload)
//
// 职责：
//   1. JNI_OnLoad 中初始化 LSPlant：
//        - inline hook 后端 = ShadowHook（inline hook）
//        - libart.so 符号解析 = xDL（dynsym + symtab）
//   2. 暴露少量 JNI 方法给 HookEngine.java：
//        nativeIsReady()
//        nativeHook(target_method, hooker_object, callback_method) → backup Method or null
//
// 编译/链接见 ../build-native.sh；liblsplant.so 独立动态库（LGPL-3.0），本库动态链接它。

// 不引入 libc++ 的 __libcpp_verbose_abort（由 liblsplant.so 内部自带/本库 -nostdlib++ 不链接共享库）
#define _LIBCPP_VERBOSE_ABORT(...) __builtin_abort()

#include <jni.h>
#include <android/log.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <string_view>

#include "lsplant.hpp"
#include "shadowhook.h"
#include "xdl.h"

#define TAG "JavaHook"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, TAG, __VA_ARGS__)

// liblsplant.so 已隐藏内部 C++ 符号（只导出 LSPlant 公共 API），这里自带最小 new/delete，
// 避免 libjavahook.so 运行时出现未定义的 operator new/delete。
void* operator new(size_t size) {
    void* p = malloc(size ? size : 1);
    if (p == nullptr) abort();
    return p;
}
void operator delete(void* p) noexcept { free(p); }
void operator delete(void* p, size_t) noexcept { free(p); }
void* operator new[](size_t size) { return operator new(size); }
void operator delete[](void* p) noexcept { free(p); }
void operator delete[](void* p, size_t) noexcept { free(p); }

namespace {

volatile bool g_lsplant_ready = false;
void* g_art_handle = nullptr;

struct HookPair {
    void* target;
    void* stub;
};
HookPair g_hooks[64] = {};
int g_hook_count = 0;

// native/dex2c 方法 JNI 函数指针替换记录（用于去重 / unhook）
struct NativeHook {
    void* orig;
    void* stub;
    void* replacement;
};
NativeHook g_native_hooks[64] = {};
int g_native_count = 0;
pthread_mutex_t g_hook_lock = PTHREAD_MUTEX_INITIALIZER;

void* inline_hooker(void* target, void* hooker) {
    if (target == nullptr || hooker == nullptr) return nullptr;
    void* backup = nullptr;
    void* stub = shadowhook_hook_func_addr(target, hooker, &backup);
    if (stub == nullptr) {
        LOGE("shadowhook_hook_func_addr failed errno=%d", shadowhook_get_errno());
        return nullptr;
    }
    pthread_mutex_lock(&g_hook_lock);
    if (g_hook_count < (int) (sizeof(g_hooks) / sizeof(g_hooks[0]))) {
        g_hooks[g_hook_count].target = target;
        g_hooks[g_hook_count].stub = stub;
        g_hook_count++;
    }
    pthread_mutex_unlock(&g_hook_lock);
    return backup;
}

bool inline_unhooker(void* target) {
    if (target == nullptr) return false;
    void* stub = nullptr;
    pthread_mutex_lock(&g_hook_lock);
    for (int i = 0; i < g_hook_count; i++) {
        if (g_hooks[i].target == target) {
            stub = g_hooks[i].stub;
            g_hooks[i] = g_hooks[--g_hook_count];
            break;
        }
    }
    pthread_mutex_unlock(&g_hook_lock);
    if (stub == nullptr) return false;
    return shadowhook_unhook(stub) == 0;
}

bool copy_symbol_name(std::string_view symbol, char* out, size_t out_size) {
    if (symbol.empty() || out_size == 0) return false;
    size_t len = symbol.size();
    if (len >= out_size) return false;
    memcpy(out, symbol.data(), len);
    out[len] = '\0';
    return true;
}

void* resolve_art_symbol(std::string_view symbol) {
    if (g_art_handle == nullptr) return nullptr;
    char name[256];
    if (!copy_symbol_name(symbol, name, sizeof(name))) return nullptr;
    void* p = xdl_sym(g_art_handle, name, nullptr);
    if (p != nullptr) return p;
    return xdl_dsym(g_art_handle, name, nullptr);
}

void* resolve_art_symbol_prefix(std::string_view symbol) {
    if (g_art_handle == nullptr) return nullptr;
    char name[256];
    if (!copy_symbol_name(symbol, name, sizeof(name))) return nullptr;
    // xdl_dsym 支持 canonical name + ".llvm.<hash>" / "$..." 后缀匹配
    void* p = xdl_dsym(g_art_handle, name, nullptr);
    if (p != nullptr) return p;
    return xdl_sym(g_art_handle, name, nullptr);
}

}  // namespace

extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void* /*reserved*/) {
    JNIEnv* env = nullptr;
    if (vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK || env == nullptr) {
        LOGE("GetEnv failed");
        return JNI_ERR;
    }

    int sh = shadowhook_init(SHADOWHOOK_MODE_UNIQUE, false);
    if (sh != 0) {
        LOGE("shadowhook_init failed: %d (%s)", sh, shadowhook_to_errmsg(sh));
        return JNI_VERSION_1_6;  // 仍然返回版本号，避免拖垮目标 App 启动
    }

    g_art_handle = xdl_open("libart.so", XDL_DEFAULT);
    if (g_art_handle == nullptr) {
        LOGE("xdl_open(libart.so) failed");
        return JNI_VERSION_1_6;
    }

    lsplant::InitInfo info{};
    info.inline_hooker = [](void* target, void* hooker) -> void* {
        return inline_hooker(target, hooker);
    };
    info.inline_unhooker = [](void* target) -> bool {
        return inline_unhooker(target);
    };
    info.art_symbol_resolver = [](std::string_view symbol) -> void* {
        return resolve_art_symbol(symbol);
    };
    info.art_symbol_prefix_resolver = [](std::string_view symbol) -> void* {
        return resolve_art_symbol_prefix(symbol);
    };

    bool ok = lsplant::Init(env, info);
    g_lsplant_ready = ok;
    LOGI("LSPlant init %s", ok ? "OK" : "FAILED");
    return JNI_VERSION_1_6;
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_nc_javahook_HookEngine_nativeIsReady(JNIEnv* /*env*/, jclass /*clazz*/) {
    return g_lsplant_ready ? JNI_TRUE : JNI_FALSE;
}

extern "C" JNIEXPORT jobject JNICALL
Java_com_nc_javahook_HookEngine_nativeHook(JNIEnv* env, jclass /*clazz*/,
                                           jobject targetMethod, jobject hookerObject,
                                           jobject callbackMethod) {
    if (!g_lsplant_ready) return nullptr;
    if (targetMethod == nullptr || hookerObject == nullptr || callbackMethod == nullptr) {
        return nullptr;
    }
    return lsplant::Hook(env, targetMethod, hookerObject, callbackMethod);
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_nc_javahook_HookEngine_nativeUnHook(JNIEnv* env, jclass /*clazz*/, jobject targetMethod) {
    if (!g_lsplant_ready || targetMethod == nullptr) return JNI_FALSE;
    return lsplant::UnHook(env, targetMethod) ? JNI_TRUE : JNI_FALSE;
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_nc_javahook_HookEngine_nativeIsHooked(JNIEnv* env, jclass /*clazz*/, jobject targetMethod) {
    if (!g_lsplant_ready || targetMethod == nullptr) return JNI_FALSE;
    return lsplant::IsHooked(env, targetMethod) ? JNI_TRUE : JNI_FALSE;
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_nc_javahook_HookEngine_nativeDeoptimize(JNIEnv* env, jclass /*clazz*/, jobject targetMethod) {
    if (!g_lsplant_ready || targetMethod == nullptr) return JNI_FALSE;
    return lsplant::Deoptimize(env, targetMethod) ? JNI_TRUE : JNI_FALSE;
}

// ── dex2c / native 方法（JNI 函数指针）替换 ─────────────────────────────
// 这些桩函数返回类型不同；参数只声明 JNIEnv* + jobject/jclass，
// 目标方法其余参数按 JNI ABI 传入但我们可以不读（只做固定返回值/拦截）。
namespace {
jboolean fake_bool_true(JNIEnv*, jobject) { return JNI_TRUE; }
jboolean fake_bool_false(JNIEnv*, jobject) { return JNI_FALSE; }
void fake_void(JNIEnv*, jobject) {}
jint fake_int(JNIEnv*, jobject) { return 0; }
jlong fake_long(JNIEnv*, jobject) { return 0; }
jfloat fake_float(JNIEnv*, jobject) { return 0.0f; }
jdouble fake_double(JNIEnv*, jobject) { return 0.0; }
jobject fake_obj(JNIEnv*, jobject) { return nullptr; }
}  // namespace

extern "C" JNIEXPORT jboolean JNICALL
Java_com_nc_javahook_HookEngine_nativeHookNative(JNIEnv* env, jclass /*clazz*/,
                                                  jobject targetMethod, jint kind,
                                                  jboolean boolValue) {
    if (!g_lsplant_ready || targetMethod == nullptr) return JNI_FALSE;
    void* orig = lsplant::GetNativeFunction(env, targetMethod);
    if (orig == nullptr) {
        LOGE("GetNativeFunction returned null (method not native or not registered yet)");
        return JNI_FALSE;
    }
    void* replacement = nullptr;
    switch (kind) {
        case 0: replacement = reinterpret_cast<void*>(&fake_void); break;
        case 1: replacement = reinterpret_cast<void*>(boolValue ? &fake_bool_true : &fake_bool_false); break;
        case 2: replacement = reinterpret_cast<void*>(&fake_int); break;
        case 3: replacement = reinterpret_cast<void*>(&fake_long); break;
        case 4: replacement = reinterpret_cast<void*>(&fake_float); break;
        case 5: replacement = reinterpret_cast<void*>(&fake_double); break;
        case 6: replacement = reinterpret_cast<void*>(&fake_obj); break;
        default: replacement = nullptr; break;
    }
    if (replacement == nullptr) return JNI_FALSE;

    pthread_mutex_lock(&g_hook_lock);
    for (int i = 0; i < g_native_count; i++) {
        if (g_native_hooks[i].orig == orig) {
            bool same = g_native_hooks[i].replacement == replacement;
            pthread_mutex_unlock(&g_hook_lock);
            if (same) return JNI_TRUE;
            LOGE("native method already hooked with a different return spec");
            return JNI_FALSE;
        }
    }
    pthread_mutex_unlock(&g_hook_lock);

    void* backup = nullptr;
    void* stub = shadowhook_hook_func_addr(orig, replacement, &backup);
    if (stub == nullptr) {
        LOGE("shadowhook_hook_func_addr(native method) failed errno=%d", shadowhook_get_errno());
        return JNI_FALSE;
    }
    pthread_mutex_lock(&g_hook_lock);
    if (g_native_count < (int) (sizeof(g_native_hooks) / sizeof(g_native_hooks[0]))) {
        g_native_hooks[g_native_count] = {orig, stub, replacement};
        g_native_count++;
    } else {
        pthread_mutex_unlock(&g_hook_lock);
        shadowhook_unhook(stub);
        LOGE("native hook table full");
        return JNI_FALSE;
    }
    pthread_mutex_unlock(&g_hook_lock);
    LOGI("native method pointer hooked: %p -> %p", orig, replacement);
    return JNI_TRUE;
}

extern "C" JNIEXPORT jboolean JNICALL
Java_com_nc_javahook_HookEngine_nativeUnhookNative(JNIEnv* env, jclass /*clazz*/, jobject targetMethod) {
    if (!g_lsplant_ready || targetMethod == nullptr) return JNI_FALSE;
    void* orig = lsplant::GetNativeFunction(env, targetMethod);
    if (orig == nullptr) return JNI_FALSE;
    void* stub = nullptr;
    pthread_mutex_lock(&g_hook_lock);
    for (int i = 0; i < g_native_count; i++) {
        if (g_native_hooks[i].orig == orig) {
            stub = g_native_hooks[i].stub;
            g_native_hooks[i] = g_native_hooks[--g_native_count];
            break;
        }
    }
    pthread_mutex_unlock(&g_hook_lock);
    if (stub == nullptr) return JNI_FALSE;
    return shadowhook_unhook(stub) == 0 ? JNI_TRUE : JNI_FALSE;
}
