/*
 * This file is auto-generated.  DO NOT MODIFY.
 * Using: /data/data/com.termux/files/home/android-sdk/build-tools/35.0.0/aidl --lang=ndk --structured --stability=vintf -I aidl -o out_min/src -h out_min/include aidl/android/hardware/security/keymint/Algorithm.aidl aidl/android/hardware/security/keymint/BlockMode.aidl aidl/android/hardware/security/keymint/Digest.aidl aidl/android/hardware/security/keymint/EcCurve.aidl aidl/android/hardware/security/keymint/HardwareAuthenticatorType.aidl aidl/android/hardware/security/keymint/KeyOrigin.aidl aidl/android/hardware/security/keymint/KeyParameter.aidl aidl/android/hardware/security/keymint/KeyParameterValue.aidl aidl/android/hardware/security/keymint/KeyPurpose.aidl aidl/android/hardware/security/keymint/PaddingMode.aidl aidl/android/hardware/security/keymint/SecurityLevel.aidl aidl/android/hardware/security/keymint/Tag.aidl aidl/android/hardware/security/keymint/TagType.aidl aidl/android/system/keystore2/AuthenticatorSpec.aidl aidl/android/system/keystore2/Authorization.aidl aidl/android/system/keystore2/CreateOperationResponse.aidl aidl/android/system/keystore2/Domain.aidl aidl/android/system/keystore2/EphemeralStorageKeyResponse.aidl aidl/android/system/keystore2/IKeystoreOperation.aidl aidl/android/system/keystore2/IKeystoreSecurityLevel.aidl aidl/android/system/keystore2/IKeystoreService.aidl aidl/android/system/keystore2/KeyDescriptor.aidl aidl/android/system/keystore2/KeyEntryResponse.aidl aidl/android/system/keystore2/KeyMetadata.aidl aidl/android/system/keystore2/KeyParameters.aidl aidl/android/system/keystore2/OperationChallenge.aidl aidl/android/system/keystore2/ResponseCode.aidl
 */
#pragma once

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>
#include <android/binder_interface_utils.h>
#include <android/binder_parcelable_utils.h>
#include <android/binder_to_string.h>
#include <aidl/android/hardware/security/keymint/HardwareAuthenticatorType.h>
#ifdef BINDER_STABILITY_SUPPORT
#include <android/binder_stability.h>
#endif  // BINDER_STABILITY_SUPPORT

namespace aidl {
namespace android {
namespace system {
namespace keystore2 {
class AuthenticatorSpec {
public:
  typedef std::false_type fixed_size;
  static const char* descriptor;

  ::aidl::android::hardware::security::keymint::HardwareAuthenticatorType authenticatorType = ::aidl::android::hardware::security::keymint::HardwareAuthenticatorType::NONE;
  int64_t authenticatorId = 0L;

  binder_status_t readFromParcel(const AParcel* parcel);
  binder_status_t writeToParcel(AParcel* parcel) const;

  inline bool operator==(const AuthenticatorSpec& _rhs) const {
    return std::tie(authenticatorType, authenticatorId) == std::tie(_rhs.authenticatorType, _rhs.authenticatorId);
  }
  inline bool operator<(const AuthenticatorSpec& _rhs) const {
    return std::tie(authenticatorType, authenticatorId) < std::tie(_rhs.authenticatorType, _rhs.authenticatorId);
  }
  inline bool operator!=(const AuthenticatorSpec& _rhs) const {
    return !(*this == _rhs);
  }
  inline bool operator>(const AuthenticatorSpec& _rhs) const {
    return _rhs < *this;
  }
  inline bool operator>=(const AuthenticatorSpec& _rhs) const {
    return !(*this < _rhs);
  }
  inline bool operator<=(const AuthenticatorSpec& _rhs) const {
    return !(_rhs < *this);
  }

  static const ::ndk::parcelable_stability_t _aidl_stability = ::ndk::STABILITY_VINTF;
  inline std::string toString() const {
    std::ostringstream _aidl_os;
    _aidl_os << "AuthenticatorSpec{";
    _aidl_os << "authenticatorType: " << ::android::internal::ToString(authenticatorType);
    _aidl_os << ", authenticatorId: " << ::android::internal::ToString(authenticatorId);
    _aidl_os << "}";
    return _aidl_os.str();
  }
};
}  // namespace keystore2
}  // namespace system
}  // namespace android
}  // namespace aidl
