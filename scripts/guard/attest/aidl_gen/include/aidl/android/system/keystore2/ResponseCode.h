/*
 * This file is auto-generated.  DO NOT MODIFY.
 * Using: /data/data/com.termux/files/home/android-sdk/build-tools/35.0.0/aidl --lang=ndk --structured --stability=vintf -I aidl -o out_min/src -h out_min/include aidl/android/hardware/security/keymint/Algorithm.aidl aidl/android/hardware/security/keymint/BlockMode.aidl aidl/android/hardware/security/keymint/Digest.aidl aidl/android/hardware/security/keymint/EcCurve.aidl aidl/android/hardware/security/keymint/HardwareAuthenticatorType.aidl aidl/android/hardware/security/keymint/KeyOrigin.aidl aidl/android/hardware/security/keymint/KeyParameter.aidl aidl/android/hardware/security/keymint/KeyParameterValue.aidl aidl/android/hardware/security/keymint/KeyPurpose.aidl aidl/android/hardware/security/keymint/PaddingMode.aidl aidl/android/hardware/security/keymint/SecurityLevel.aidl aidl/android/hardware/security/keymint/Tag.aidl aidl/android/hardware/security/keymint/TagType.aidl aidl/android/system/keystore2/AuthenticatorSpec.aidl aidl/android/system/keystore2/Authorization.aidl aidl/android/system/keystore2/CreateOperationResponse.aidl aidl/android/system/keystore2/Domain.aidl aidl/android/system/keystore2/EphemeralStorageKeyResponse.aidl aidl/android/system/keystore2/IKeystoreOperation.aidl aidl/android/system/keystore2/IKeystoreSecurityLevel.aidl aidl/android/system/keystore2/IKeystoreService.aidl aidl/android/system/keystore2/KeyDescriptor.aidl aidl/android/system/keystore2/KeyEntryResponse.aidl aidl/android/system/keystore2/KeyMetadata.aidl aidl/android/system/keystore2/KeyParameters.aidl aidl/android/system/keystore2/OperationChallenge.aidl aidl/android/system/keystore2/ResponseCode.aidl
 */
#pragma once

#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>
#include <android/binder_enums.h>
#ifdef BINDER_STABILITY_SUPPORT
#include <android/binder_stability.h>
#endif  // BINDER_STABILITY_SUPPORT

namespace aidl {
namespace android {
namespace system {
namespace keystore2 {
enum class ResponseCode : int32_t {
  LOCKED = 2,
  UNINITIALIZED = 3,
  SYSTEM_ERROR = 4,
  PERMISSION_DENIED = 6,
  KEY_NOT_FOUND = 7,
  VALUE_CORRUPTED = 8,
  KEY_PERMANENTLY_INVALIDATED = 17,
  BACKEND_BUSY = 18,
  OPERATION_BUSY = 19,
  INVALID_ARGUMENT = 20,
  TOO_MUCH_DATA = 21,
  OUT_OF_KEYS __attribute__((deprecated("replaced by other OUT_OF_KEYS_* errors below"))) = 22,
  OUT_OF_KEYS_REQUIRES_SYSTEM_UPGRADE = 23,
  OUT_OF_KEYS_PENDING_INTERNET_CONNECTIVITY = 24,
  OUT_OF_KEYS_TRANSIENT_ERROR = 25,
  OUT_OF_KEYS_PERMANENT_ERROR = 26,
  GET_ATTESTATION_APPLICATION_ID_FAILED = 27,
  INFO_NOT_AVAILABLE = 28,
};

}  // namespace keystore2
}  // namespace system
}  // namespace android
}  // namespace aidl
namespace aidl {
namespace android {
namespace system {
namespace keystore2 {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
[[nodiscard]] static inline std::string toString(ResponseCode val) {
  switch(val) {
  case ResponseCode::LOCKED:
    return "LOCKED";
  case ResponseCode::UNINITIALIZED:
    return "UNINITIALIZED";
  case ResponseCode::SYSTEM_ERROR:
    return "SYSTEM_ERROR";
  case ResponseCode::PERMISSION_DENIED:
    return "PERMISSION_DENIED";
  case ResponseCode::KEY_NOT_FOUND:
    return "KEY_NOT_FOUND";
  case ResponseCode::VALUE_CORRUPTED:
    return "VALUE_CORRUPTED";
  case ResponseCode::KEY_PERMANENTLY_INVALIDATED:
    return "KEY_PERMANENTLY_INVALIDATED";
  case ResponseCode::BACKEND_BUSY:
    return "BACKEND_BUSY";
  case ResponseCode::OPERATION_BUSY:
    return "OPERATION_BUSY";
  case ResponseCode::INVALID_ARGUMENT:
    return "INVALID_ARGUMENT";
  case ResponseCode::TOO_MUCH_DATA:
    return "TOO_MUCH_DATA";
  case ResponseCode::OUT_OF_KEYS:
    return "OUT_OF_KEYS";
  case ResponseCode::OUT_OF_KEYS_REQUIRES_SYSTEM_UPGRADE:
    return "OUT_OF_KEYS_REQUIRES_SYSTEM_UPGRADE";
  case ResponseCode::OUT_OF_KEYS_PENDING_INTERNET_CONNECTIVITY:
    return "OUT_OF_KEYS_PENDING_INTERNET_CONNECTIVITY";
  case ResponseCode::OUT_OF_KEYS_TRANSIENT_ERROR:
    return "OUT_OF_KEYS_TRANSIENT_ERROR";
  case ResponseCode::OUT_OF_KEYS_PERMANENT_ERROR:
    return "OUT_OF_KEYS_PERMANENT_ERROR";
  case ResponseCode::GET_ATTESTATION_APPLICATION_ID_FAILED:
    return "GET_ATTESTATION_APPLICATION_ID_FAILED";
  case ResponseCode::INFO_NOT_AVAILABLE:
    return "INFO_NOT_AVAILABLE";
  default:
    return std::to_string(static_cast<int32_t>(val));
  }
}
#pragma clang diagnostic pop
}  // namespace keystore2
}  // namespace system
}  // namespace android
}  // namespace aidl
namespace ndk {
namespace internal {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wc++17-extensions"
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
template <>
constexpr inline std::array<aidl::android::system::keystore2::ResponseCode, 18> enum_values<aidl::android::system::keystore2::ResponseCode> = {
  aidl::android::system::keystore2::ResponseCode::LOCKED,
  aidl::android::system::keystore2::ResponseCode::UNINITIALIZED,
  aidl::android::system::keystore2::ResponseCode::SYSTEM_ERROR,
  aidl::android::system::keystore2::ResponseCode::PERMISSION_DENIED,
  aidl::android::system::keystore2::ResponseCode::KEY_NOT_FOUND,
  aidl::android::system::keystore2::ResponseCode::VALUE_CORRUPTED,
  aidl::android::system::keystore2::ResponseCode::KEY_PERMANENTLY_INVALIDATED,
  aidl::android::system::keystore2::ResponseCode::BACKEND_BUSY,
  aidl::android::system::keystore2::ResponseCode::OPERATION_BUSY,
  aidl::android::system::keystore2::ResponseCode::INVALID_ARGUMENT,
  aidl::android::system::keystore2::ResponseCode::TOO_MUCH_DATA,
  aidl::android::system::keystore2::ResponseCode::OUT_OF_KEYS,
  aidl::android::system::keystore2::ResponseCode::OUT_OF_KEYS_REQUIRES_SYSTEM_UPGRADE,
  aidl::android::system::keystore2::ResponseCode::OUT_OF_KEYS_PENDING_INTERNET_CONNECTIVITY,
  aidl::android::system::keystore2::ResponseCode::OUT_OF_KEYS_TRANSIENT_ERROR,
  aidl::android::system::keystore2::ResponseCode::OUT_OF_KEYS_PERMANENT_ERROR,
  aidl::android::system::keystore2::ResponseCode::GET_ATTESTATION_APPLICATION_ID_FAILED,
  aidl::android::system::keystore2::ResponseCode::INFO_NOT_AVAILABLE,
};
#pragma clang diagnostic pop
}  // namespace internal
}  // namespace ndk
