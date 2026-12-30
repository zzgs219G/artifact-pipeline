/*
 * This file is auto-generated.  DO NOT MODIFY.
 * Using: /data/data/com.termux/files/home/android-sdk/build-tools/35.0.0/aidl --lang=ndk --structured --stability=vintf -I aidl -o out_min/src -h out_min/include aidl/android/hardware/security/keymint/Algorithm.aidl aidl/android/hardware/security/keymint/BlockMode.aidl aidl/android/hardware/security/keymint/Digest.aidl aidl/android/hardware/security/keymint/EcCurve.aidl aidl/android/hardware/security/keymint/HardwareAuthenticatorType.aidl aidl/android/hardware/security/keymint/KeyOrigin.aidl aidl/android/hardware/security/keymint/KeyParameter.aidl aidl/android/hardware/security/keymint/KeyParameterValue.aidl aidl/android/hardware/security/keymint/KeyPurpose.aidl aidl/android/hardware/security/keymint/PaddingMode.aidl aidl/android/hardware/security/keymint/SecurityLevel.aidl aidl/android/hardware/security/keymint/Tag.aidl aidl/android/hardware/security/keymint/TagType.aidl aidl/android/system/keystore2/AuthenticatorSpec.aidl aidl/android/system/keystore2/Authorization.aidl aidl/android/system/keystore2/CreateOperationResponse.aidl aidl/android/system/keystore2/Domain.aidl aidl/android/system/keystore2/EphemeralStorageKeyResponse.aidl aidl/android/system/keystore2/IKeystoreOperation.aidl aidl/android/system/keystore2/IKeystoreSecurityLevel.aidl aidl/android/system/keystore2/IKeystoreService.aidl aidl/android/system/keystore2/KeyDescriptor.aidl aidl/android/system/keystore2/KeyEntryResponse.aidl aidl/android/system/keystore2/KeyMetadata.aidl aidl/android/system/keystore2/KeyParameters.aidl aidl/android/system/keystore2/OperationChallenge.aidl aidl/android/system/keystore2/ResponseCode.aidl
 */
#pragma once

#include "aidl/android/system/keystore2/IKeystoreService.h"

#include <android/binder_ibinder.h>

namespace aidl {
namespace android {
namespace system {
namespace keystore2 {
class BpKeystoreService : public ::ndk::BpCInterface<IKeystoreService> {
public:
  explicit BpKeystoreService(const ::ndk::SpAIBinder& binder);
  virtual ~BpKeystoreService();

  ::ndk::ScopedAStatus getSecurityLevel(::aidl::android::hardware::security::keymint::SecurityLevel in_securityLevel, std::shared_ptr<::aidl::android::system::keystore2::IKeystoreSecurityLevel>* _aidl_return) override;
  ::ndk::ScopedAStatus getKeyEntry(const ::aidl::android::system::keystore2::KeyDescriptor& in_key, ::aidl::android::system::keystore2::KeyEntryResponse* _aidl_return) override;
  ::ndk::ScopedAStatus updateSubcomponent(const ::aidl::android::system::keystore2::KeyDescriptor& in_key, const std::optional<std::vector<uint8_t>>& in_publicCert, const std::optional<std::vector<uint8_t>>& in_certificateChain) override;
  ::ndk::ScopedAStatus listEntries(::aidl::android::system::keystore2::Domain in_domain, int64_t in_nspace, std::vector<::aidl::android::system::keystore2::KeyDescriptor>* _aidl_return) override __attribute__((deprecated("use listEntriesBatched instead.")));
  ::ndk::ScopedAStatus deleteKey(const ::aidl::android::system::keystore2::KeyDescriptor& in_key) override;
  ::ndk::ScopedAStatus grant(const ::aidl::android::system::keystore2::KeyDescriptor& in_key, int32_t in_granteeUid, int32_t in_accessVector, ::aidl::android::system::keystore2::KeyDescriptor* _aidl_return) override;
  ::ndk::ScopedAStatus ungrant(const ::aidl::android::system::keystore2::KeyDescriptor& in_key, int32_t in_granteeUid) override;
  ::ndk::ScopedAStatus getNumberOfEntries(::aidl::android::system::keystore2::Domain in_domain, int64_t in_nspace, int32_t* _aidl_return) override;
  ::ndk::ScopedAStatus listEntriesBatched(::aidl::android::system::keystore2::Domain in_domain, int64_t in_nspace, const std::optional<std::string>& in_startingPastAlias, std::vector<::aidl::android::system::keystore2::KeyDescriptor>* _aidl_return) override;
  ::ndk::ScopedAStatus getSupplementaryAttestationInfo(::aidl::android::hardware::security::keymint::Tag in_tag, std::vector<uint8_t>* _aidl_return) override;
};
}  // namespace keystore2
}  // namespace system
}  // namespace android
}  // namespace aidl
