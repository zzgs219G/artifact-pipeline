// Links against the public NDK libbinder_ndk.so stub, which omits LLNDK/systemapi
// symbols such as AParcel_markSensitive. AIDL NDK output calls AParcel_markSensitive
// for @SensitiveData interfaces (IKeystoreSecurityLevel / IKeystoreOperation).
// Forward to the real symbol in the device's libbinder_ndk.so via dlsym.
#include <android/binder_parcel.h>
#include <dlfcn.h>

extern "C" __attribute__((visibility("hidden"))) void AParcel_markSensitive(const AParcel* parcel) {
    if (!parcel) return;  /* prepareTransaction 失败时生成的 AIDL 仍会传 null */
    using Fn = void (*)(const AParcel*);
    static Fn real = []() -> Fn {
        void* lib = dlopen("libbinder_ndk.so", RTLD_NOW | RTLD_LOCAL);
        if (!lib) return nullptr;
        return reinterpret_cast<Fn>(dlsym(lib, "AParcel_markSensitive"));
    }();
    if (real) real(parcel);
}
