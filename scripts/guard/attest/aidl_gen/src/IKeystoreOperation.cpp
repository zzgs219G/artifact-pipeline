#include <pthread.h>
/*
 * This file is auto-generated.  DO NOT MODIFY.
 * Using: /data/data/com.termux/files/home/android-sdk/build-tools/35.0.0/aidl --lang=ndk --structured --stability=vintf -I aidl -o out_min/src -h out_min/include aidl/android/hardware/security/keymint/Algorithm.aidl aidl/android/hardware/security/keymint/BlockMode.aidl aidl/android/hardware/security/keymint/Digest.aidl aidl/android/hardware/security/keymint/EcCurve.aidl aidl/android/hardware/security/keymint/HardwareAuthenticatorType.aidl aidl/android/hardware/security/keymint/KeyOrigin.aidl aidl/android/hardware/security/keymint/KeyParameter.aidl aidl/android/hardware/security/keymint/KeyParameterValue.aidl aidl/android/hardware/security/keymint/KeyPurpose.aidl aidl/android/hardware/security/keymint/PaddingMode.aidl aidl/android/hardware/security/keymint/SecurityLevel.aidl aidl/android/hardware/security/keymint/Tag.aidl aidl/android/hardware/security/keymint/TagType.aidl aidl/android/system/keystore2/AuthenticatorSpec.aidl aidl/android/system/keystore2/Authorization.aidl aidl/android/system/keystore2/CreateOperationResponse.aidl aidl/android/system/keystore2/Domain.aidl aidl/android/system/keystore2/EphemeralStorageKeyResponse.aidl aidl/android/system/keystore2/IKeystoreOperation.aidl aidl/android/system/keystore2/IKeystoreSecurityLevel.aidl aidl/android/system/keystore2/IKeystoreService.aidl aidl/android/system/keystore2/KeyDescriptor.aidl aidl/android/system/keystore2/KeyEntryResponse.aidl aidl/android/system/keystore2/KeyMetadata.aidl aidl/android/system/keystore2/KeyParameters.aidl aidl/android/system/keystore2/OperationChallenge.aidl aidl/android/system/keystore2/ResponseCode.aidl
 */
#include "aidl/android/system/keystore2/IKeystoreOperation.h"

#include <android/binder_parcel_utils.h>
#include <aidl/android/system/keystore2/BnKeystoreOperation.h>
#include <aidl/android/system/keystore2/BpKeystoreOperation.h>

namespace aidl {
namespace android {
namespace system {
namespace keystore2 {
static binder_status_t _aidl_android_system_keystore2_IKeystoreOperation_onTransact(AIBinder* _aidl_binder, transaction_code_t _aidl_code, const AParcel* _aidl_in, AParcel* _aidl_out) {
  (void)_aidl_in;
  (void)_aidl_out;
  binder_status_t _aidl_ret_status = STATUS_UNKNOWN_TRANSACTION;
  std::shared_ptr<BnKeystoreOperation> _aidl_impl = std::static_pointer_cast<BnKeystoreOperation>(::ndk::ICInterface::asInterface(_aidl_binder));
  switch (_aidl_code) {
    case (FIRST_CALL_TRANSACTION + 0 /*updateAad*/): {
      std::vector<uint8_t> in_aadInput;

      _aidl_ret_status = ::ndk::AParcel_readData(_aidl_in, &in_aadInput);
      if (_aidl_ret_status != STATUS_OK) break;

      ::ndk::ScopedAStatus _aidl_status = _aidl_impl->updateAad(in_aadInput);
      _aidl_ret_status = AParcel_writeStatusHeader(_aidl_out, _aidl_status.get());
      if (_aidl_ret_status != STATUS_OK) break;

      if (!AStatus_isOk(_aidl_status.get())) break;

      break;
    }
    case (FIRST_CALL_TRANSACTION + 1 /*update*/): {
      std::vector<uint8_t> in_input;
      std::optional<std::vector<uint8_t>> _aidl_return;

      _aidl_ret_status = ::ndk::AParcel_readData(_aidl_in, &in_input);
      if (_aidl_ret_status != STATUS_OK) break;

      ::ndk::ScopedAStatus _aidl_status = _aidl_impl->update(in_input, &_aidl_return);
      _aidl_ret_status = AParcel_writeStatusHeader(_aidl_out, _aidl_status.get());
      if (_aidl_ret_status != STATUS_OK) break;

      if (!AStatus_isOk(_aidl_status.get())) break;

      _aidl_ret_status = ::ndk::AParcel_writeNullableData(_aidl_out, _aidl_return);
      if (_aidl_ret_status != STATUS_OK) break;

      break;
    }
    case (FIRST_CALL_TRANSACTION + 2 /*finish*/): {
      std::optional<std::vector<uint8_t>> in_input;
      std::optional<std::vector<uint8_t>> in_signature;
      std::optional<std::vector<uint8_t>> _aidl_return;

      _aidl_ret_status = ::ndk::AParcel_readNullableData(_aidl_in, &in_input);
      if (_aidl_ret_status != STATUS_OK) break;

      _aidl_ret_status = ::ndk::AParcel_readNullableData(_aidl_in, &in_signature);
      if (_aidl_ret_status != STATUS_OK) break;

      ::ndk::ScopedAStatus _aidl_status = _aidl_impl->finish(in_input, in_signature, &_aidl_return);
      _aidl_ret_status = AParcel_writeStatusHeader(_aidl_out, _aidl_status.get());
      if (_aidl_ret_status != STATUS_OK) break;

      if (!AStatus_isOk(_aidl_status.get())) break;

      _aidl_ret_status = ::ndk::AParcel_writeNullableData(_aidl_out, _aidl_return);
      if (_aidl_ret_status != STATUS_OK) break;

      break;
    }
    case (FIRST_CALL_TRANSACTION + 3 /*abort*/): {

      ::ndk::ScopedAStatus _aidl_status = _aidl_impl->abort();
      _aidl_ret_status = AParcel_writeStatusHeader(_aidl_out, _aidl_status.get());
      if (_aidl_ret_status != STATUS_OK) break;

      if (!AStatus_isOk(_aidl_status.get())) break;

      break;
    }
  }
  return _aidl_ret_status;
}

static AIBinder_Class* _g_aidl_android_system_keystore2_IKeystoreOperation_clazz = nullptr;

BpKeystoreOperation::BpKeystoreOperation(const ::ndk::SpAIBinder& binder) : BpCInterface(binder) {}
BpKeystoreOperation::~BpKeystoreOperation() {}

::ndk::ScopedAStatus BpKeystoreOperation::updateAad(const std::vector<uint8_t>& in_aadInput) {
  binder_status_t _aidl_ret_status = STATUS_OK;
  ::ndk::ScopedAStatus _aidl_status;
  ::ndk::ScopedAParcel _aidl_in;
  ::ndk::ScopedAParcel _aidl_out;

  _aidl_ret_status = AIBinder_prepareTransaction(asBinder().get(), _aidl_in.getR());
  AParcel_markSensitive(_aidl_in.get());
  if (_aidl_ret_status != STATUS_OK) goto _aidl_error;

  _aidl_ret_status = ::ndk::AParcel_writeData(_aidl_in.get(), in_aadInput);
  if (_aidl_ret_status != STATUS_OK) goto _aidl_error;

  _aidl_ret_status = AIBinder_transact(
    asBinder().get(),
    (FIRST_CALL_TRANSACTION + 0 /*updateAad*/),
    _aidl_in.getR(),
    _aidl_out.getR(),
    FLAG_CLEAR_BUF
    #ifdef BINDER_STABILITY_SUPPORT
    | FLAG_PRIVATE_LOCAL
    #endif  // BINDER_STABILITY_SUPPORT
    );
  if (_aidl_ret_status == STATUS_UNKNOWN_TRANSACTION && IKeystoreOperation::getDefaultImpl()) {
    _aidl_status = IKeystoreOperation::getDefaultImpl()->updateAad(in_aadInput);
    goto _aidl_status_return;
  }
  if (_aidl_ret_status != STATUS_OK) goto _aidl_error;

  _aidl_ret_status = AParcel_readStatusHeader(_aidl_out.get(), _aidl_status.getR());
  if (_aidl_ret_status != STATUS_OK) goto _aidl_error;

  if (!AStatus_isOk(_aidl_status.get())) goto _aidl_status_return;
  _aidl_error:
  _aidl_status.set(AStatus_fromStatus(_aidl_ret_status));
  _aidl_status_return:
  return _aidl_status;
}
::ndk::ScopedAStatus BpKeystoreOperation::update(const std::vector<uint8_t>& in_input, std::optional<std::vector<uint8_t>>* _aidl_return) {
  binder_status_t _aidl_ret_status = STATUS_OK;
  ::ndk::ScopedAStatus _aidl_status;
  ::ndk::ScopedAParcel _aidl_in;
  ::ndk::ScopedAParcel _aidl_out;

  _aidl_ret_status = AIBinder_prepareTransaction(asBinder().get(), _aidl_in.getR());
  AParcel_markSensitive(_aidl_in.get());
  if (_aidl_ret_status != STATUS_OK) goto _aidl_error;

  _aidl_ret_status = ::ndk::AParcel_writeData(_aidl_in.get(), in_input);
  if (_aidl_ret_status != STATUS_OK) goto _aidl_error;

  _aidl_ret_status = AIBinder_transact(
    asBinder().get(),
    (FIRST_CALL_TRANSACTION + 1 /*update*/),
    _aidl_in.getR(),
    _aidl_out.getR(),
    FLAG_CLEAR_BUF
    #ifdef BINDER_STABILITY_SUPPORT
    | FLAG_PRIVATE_LOCAL
    #endif  // BINDER_STABILITY_SUPPORT
    );
  if (_aidl_ret_status == STATUS_UNKNOWN_TRANSACTION && IKeystoreOperation::getDefaultImpl()) {
    _aidl_status = IKeystoreOperation::getDefaultImpl()->update(in_input, _aidl_return);
    goto _aidl_status_return;
  }
  if (_aidl_ret_status != STATUS_OK) goto _aidl_error;

  _aidl_ret_status = AParcel_readStatusHeader(_aidl_out.get(), _aidl_status.getR());
  if (_aidl_ret_status != STATUS_OK) goto _aidl_error;

  if (!AStatus_isOk(_aidl_status.get())) goto _aidl_status_return;
  _aidl_ret_status = ::ndk::AParcel_readNullableData(_aidl_out.get(), _aidl_return);
  if (_aidl_ret_status != STATUS_OK) goto _aidl_error;

  _aidl_error:
  _aidl_status.set(AStatus_fromStatus(_aidl_ret_status));
  _aidl_status_return:
  return _aidl_status;
}
::ndk::ScopedAStatus BpKeystoreOperation::finish(const std::optional<std::vector<uint8_t>>& in_input, const std::optional<std::vector<uint8_t>>& in_signature, std::optional<std::vector<uint8_t>>* _aidl_return) {
  binder_status_t _aidl_ret_status = STATUS_OK;
  ::ndk::ScopedAStatus _aidl_status;
  ::ndk::ScopedAParcel _aidl_in;
  ::ndk::ScopedAParcel _aidl_out;

  _aidl_ret_status = AIBinder_prepareTransaction(asBinder().get(), _aidl_in.getR());
  AParcel_markSensitive(_aidl_in.get());
  if (_aidl_ret_status != STATUS_OK) goto _aidl_error;

  _aidl_ret_status = ::ndk::AParcel_writeNullableData(_aidl_in.get(), in_input);
  if (_aidl_ret_status != STATUS_OK) goto _aidl_error;

  _aidl_ret_status = ::ndk::AParcel_writeNullableData(_aidl_in.get(), in_signature);
  if (_aidl_ret_status != STATUS_OK) goto _aidl_error;

  _aidl_ret_status = AIBinder_transact(
    asBinder().get(),
    (FIRST_CALL_TRANSACTION + 2 /*finish*/),
    _aidl_in.getR(),
    _aidl_out.getR(),
    FLAG_CLEAR_BUF
    #ifdef BINDER_STABILITY_SUPPORT
    | FLAG_PRIVATE_LOCAL
    #endif  // BINDER_STABILITY_SUPPORT
    );
  if (_aidl_ret_status == STATUS_UNKNOWN_TRANSACTION && IKeystoreOperation::getDefaultImpl()) {
    _aidl_status = IKeystoreOperation::getDefaultImpl()->finish(in_input, in_signature, _aidl_return);
    goto _aidl_status_return;
  }
  if (_aidl_ret_status != STATUS_OK) goto _aidl_error;

  _aidl_ret_status = AParcel_readStatusHeader(_aidl_out.get(), _aidl_status.getR());
  if (_aidl_ret_status != STATUS_OK) goto _aidl_error;

  if (!AStatus_isOk(_aidl_status.get())) goto _aidl_status_return;
  _aidl_ret_status = ::ndk::AParcel_readNullableData(_aidl_out.get(), _aidl_return);
  if (_aidl_ret_status != STATUS_OK) goto _aidl_error;

  _aidl_error:
  _aidl_status.set(AStatus_fromStatus(_aidl_ret_status));
  _aidl_status_return:
  return _aidl_status;
}
::ndk::ScopedAStatus BpKeystoreOperation::abort() {
  binder_status_t _aidl_ret_status = STATUS_OK;
  ::ndk::ScopedAStatus _aidl_status;
  ::ndk::ScopedAParcel _aidl_in;
  ::ndk::ScopedAParcel _aidl_out;

  _aidl_ret_status = AIBinder_prepareTransaction(asBinder().get(), _aidl_in.getR());
  AParcel_markSensitive(_aidl_in.get());
  if (_aidl_ret_status != STATUS_OK) goto _aidl_error;

  _aidl_ret_status = AIBinder_transact(
    asBinder().get(),
    (FIRST_CALL_TRANSACTION + 3 /*abort*/),
    _aidl_in.getR(),
    _aidl_out.getR(),
    FLAG_CLEAR_BUF
    #ifdef BINDER_STABILITY_SUPPORT
    | FLAG_PRIVATE_LOCAL
    #endif  // BINDER_STABILITY_SUPPORT
    );
  if (_aidl_ret_status == STATUS_UNKNOWN_TRANSACTION && IKeystoreOperation::getDefaultImpl()) {
    _aidl_status = IKeystoreOperation::getDefaultImpl()->abort();
    goto _aidl_status_return;
  }
  if (_aidl_ret_status != STATUS_OK) goto _aidl_error;

  _aidl_ret_status = AParcel_readStatusHeader(_aidl_out.get(), _aidl_status.getR());
  if (_aidl_ret_status != STATUS_OK) goto _aidl_error;

  if (!AStatus_isOk(_aidl_status.get())) goto _aidl_status_return;
  _aidl_error:
  _aidl_status.set(AStatus_fromStatus(_aidl_ret_status));
  _aidl_status_return:
  return _aidl_status;
}
// Source for BnKeystoreOperation
BnKeystoreOperation::BnKeystoreOperation() {}
BnKeystoreOperation::~BnKeystoreOperation() {}
::ndk::SpAIBinder BnKeystoreOperation::createBinder() {
  AIBinder* binder = AIBinder_new(_g_aidl_android_system_keystore2_IKeystoreOperation_clazz, static_cast<void*>(this));
  #ifdef BINDER_STABILITY_SUPPORT
  AIBinder_markVintfStability(binder);
  #endif  // BINDER_STABILITY_SUPPORT
  return ::ndk::SpAIBinder(binder);
}
// Source for IKeystoreOperation
const char* IKeystoreOperation::descriptor = "android.system.keystore2.IKeystoreOperation";
IKeystoreOperation::IKeystoreOperation() {}
IKeystoreOperation::~IKeystoreOperation() {}


std::shared_ptr<IKeystoreOperation> IKeystoreOperation::fromBinder(const ::ndk::SpAIBinder& binder) {
  if (binder.get() == nullptr) return nullptr;
  /* 手工补丁：AIDL 重新生成会覆盖，见 attest/README.md。
   * 1) 惰性 defineClass + 互斥锁 + 非空缓存：不用 pthread_once（首次
   *    defineClass 失败会把 once 固化，之后永远 nullptr，无法重试）；
   * 2) AIBinder_associateClass 失败时 binder 未关联 class，
   *    prepareTransaction 会返回 INVALID_OPERATION(-129)，直接返回 nullptr
   *    （上层按“有服务但绑定失败”处理，不再静默继续）。 */
  static pthread_mutex_t clazz_mu = PTHREAD_MUTEX_INITIALIZER;
  pthread_mutex_lock(&clazz_mu);
  if (_g_aidl_android_system_keystore2_IKeystoreOperation_clazz == nullptr) {
    _g_aidl_android_system_keystore2_IKeystoreOperation_clazz =
        ::ndk::ICInterface::defineClass(descriptor, _aidl_android_system_keystore2_IKeystoreOperation_onTransact);
  }
  AIBinder_Class* clazz = _g_aidl_android_system_keystore2_IKeystoreOperation_clazz;
  pthread_mutex_unlock(&clazz_mu);
  if (clazz == nullptr) return nullptr;

  if (!AIBinder_associateClass(binder.get(), clazz)) {
    return nullptr;
  }
  return ::ndk::SharedRefBase::make<BpKeystoreOperation>(binder);
}

binder_status_t IKeystoreOperation::writeToParcel(AParcel* parcel, const std::shared_ptr<IKeystoreOperation>& instance) {
  return AParcel_writeStrongBinder(parcel, instance ? instance->asBinder().get() : nullptr);
}
binder_status_t IKeystoreOperation::readFromParcel(const AParcel* parcel, std::shared_ptr<IKeystoreOperation>* instance) {
  ::ndk::SpAIBinder binder;
  binder_status_t status = AParcel_readStrongBinder(parcel, binder.getR());
  if (status != STATUS_OK) return status;
  if (binder.get() == nullptr) {
    /* 手工补丁：wire null 是合法 nullable 值，不是错误 */
    *instance = nullptr;
    return STATUS_OK;
  }
  *instance = IKeystoreOperation::fromBinder(binder);
  if (!*instance) return STATUS_UNEXPECTED_NULL;
  return STATUS_OK;
}
bool IKeystoreOperation::setDefaultImpl(const std::shared_ptr<IKeystoreOperation>& impl) {
  // Only one user of this interface can use this function
  // at a time. This is a heuristic to detect if two different
  // users in the same process use this function.
  assert(!IKeystoreOperation::default_impl);
  if (impl) {
    IKeystoreOperation::default_impl = impl;
    return true;
  }
  return false;
}
const std::shared_ptr<IKeystoreOperation>& IKeystoreOperation::getDefaultImpl() {
  return IKeystoreOperation::default_impl;
}
std::shared_ptr<IKeystoreOperation> IKeystoreOperation::default_impl = nullptr;
::ndk::ScopedAStatus IKeystoreOperationDefault::updateAad(const std::vector<uint8_t>& /*in_aadInput*/) {
  ::ndk::ScopedAStatus _aidl_status;
  _aidl_status.set(AStatus_fromStatus(STATUS_UNKNOWN_TRANSACTION));
  return _aidl_status;
}
::ndk::ScopedAStatus IKeystoreOperationDefault::update(const std::vector<uint8_t>& /*in_input*/, std::optional<std::vector<uint8_t>>* /*_aidl_return*/) {
  ::ndk::ScopedAStatus _aidl_status;
  _aidl_status.set(AStatus_fromStatus(STATUS_UNKNOWN_TRANSACTION));
  return _aidl_status;
}
::ndk::ScopedAStatus IKeystoreOperationDefault::finish(const std::optional<std::vector<uint8_t>>& /*in_input*/, const std::optional<std::vector<uint8_t>>& /*in_signature*/, std::optional<std::vector<uint8_t>>* /*_aidl_return*/) {
  ::ndk::ScopedAStatus _aidl_status;
  _aidl_status.set(AStatus_fromStatus(STATUS_UNKNOWN_TRANSACTION));
  return _aidl_status;
}
::ndk::ScopedAStatus IKeystoreOperationDefault::abort() {
  ::ndk::ScopedAStatus _aidl_status;
  _aidl_status.set(AStatus_fromStatus(STATUS_UNKNOWN_TRANSACTION));
  return _aidl_status;
}
::ndk::SpAIBinder IKeystoreOperationDefault::asBinder() {
  return ::ndk::SpAIBinder();
}
bool IKeystoreOperationDefault::isRemote() {
  return false;
}
}  // namespace keystore2
}  // namespace system
}  // namespace android
}  // namespace aidl
