# keystore2 direct Binder client (C++ NDK) — AIDL findings

All work under `~/tmp_ai/attest_aidl/`; repo untouched.

## 1. AOSP AIDL sources (fetched 2026-12-30, `refs/heads/main`)

Two AOSP projects are required:

- `platform/system/hardware/interfaces` → `keystore2/aidl/` (interface `android.system.keystore2`)
  - In current AOSP this lives in **system/hardware/interfaces**, NOT system/security/keystore2.
- `platform/hardware/interfaces` → `security/keymint/aidl/` (interface `android.hardware.security.keymint`)
  - Also `security/secureclock/aidl/` only if compiling the `IKeyMintDevice`/`IKeyMintOperation` interfaces.

Raw URL pattern: `https://android.googlesource.com/platform/<proj>/+/refs/heads/main/<path>?format=TEXT` (base64).

Fetched complete AIDL tree: `aidl/` (42 files: 15 keystore2 + 24 keymint + 3 secureclock).
Minimal set for a keystore2 client: `minimal_files.txt` (27 files: 13 keymint value/enum types + 14 keystore2 types/interfaces incl. ResponseCode).
KeyMint `IKeyMintDevice`, `IKeyMintOperation`, `AttestationKey`, `Certificate`, `KeyCreationResult`, `KeyCharacteristics`, `KeyMintHardwareInfo`, `secureclock/*`, and keystore2 `KeyPermission` are NOT needed for generateKey/getKeyEntry/deleteKey.

Relevant AIDL definitions verified:
- `IKeystoreService`: `getSecurityLevel(SecurityLevel) -> IKeystoreSecurityLevel`, `getKeyEntry(KeyDescriptor) -> KeyEntryResponse`, `deleteKey(KeyDescriptor)`, `updateSubcomponent`, `grant`... No `authorize` method (authorization tokens are a separate `android.security.authorization.IKeystoreAuthorization` service used only for auth-bound keys).
- `IKeystoreSecurityLevel.generateKey(in KeyDescriptor key, in @nullable KeyDescriptor attestationKey, in KeyParameter[] params, in int flags, in byte[] entropy) -> KeyMetadata`
- `KeyDescriptor { Domain domain=APP; long nspace; @nullable String alias; @nullable byte[] blob; }`
- `Domain { APP=0, GRANT=1, SELINUX=2, BLOB=3, KEY_ID=4 }`
- `KeyMetadata { KeyDescriptor key; SecurityLevel keySecurityLevel; Authorization[] authorizations; @nullable byte[] certificate; @nullable byte[] certificateChain; long modificationTimeMs; }`
- `KeyEntryResponse { @nullable IKeystoreSecurityLevel iSecurityLevel; KeyMetadata metadata; }`
- `Authorization { SecurityLevel securityLevel; KeyParameter keyParameter; }`

## 2. AIDL generation (verified)

Tool: **`~/android-sdk/build-tools/35.0.0/aidl`** — it is an aarch64 static binary. Build-tools 36/37 `aidl` are x86-64 ELF and fail on Termux with `Exec format error` (use proot or 35.0.0).

Required flags: `--lang=ndk --structured --stability=vintf`; also `-h <header_out>` is mandatory for NDK (`ERROR: Header output directory is not set. Set with --header_out.`). Without `--structured --stability=vintf`: `Must compile @VintfStability type w/ aidl_interface 'stability: "vintf"'`.

```bash
cd ~/tmp_ai/attest_aidl
AIDL=~/android-sdk/build-tools/35.0.0/aidl
# full 42-file set -> out/ (168 files)
$AIDL --lang=ndk --structured --stability=vintf -I aidl -o out/src -h out/include $(find aidl -name '*.aidl' | sort)
# minimal 27-file set -> out_min/ (108 files)
$AIDL --lang=ndk --structured --stability=vintf -I aidl -o out_min/src -h out_min/include $(cat minimal_files.txt)
```

Generated paths: `out_min/include/aidl/android/system/keystore2/IKeystoreService.h`, `IKeystoreSecurityLevel.h`, `KeyDescriptor.h`, `KeyMetadata.h`, `KeyEntryResponse.h`, etc.; sources `out_min/src/.../*.cpp`.

## 3. NDK compile path (verified, both NDK 27.0.12077973 and 29.0.0)

Compiled and linked ARM64 Android API 35 ELF executables:
- `test_attest_min` (minimal generated set, NDK 27 toolchain)
- `test_attest_27.0.12077973`, `test_attest_29.0.0` (full set)

Environment quirks found:
1. Wrapper scripts (`.../linux-aarch64/bin/aarch64-linux-android35-clang++`) start with `#!/usr/bin/env bash`; `/usr/bin/env` does not exist on Termux → invoke `.../linux-aarch64/bin/clang++ --target=aarch64-linux-android35` directly.
2. Local NDK sysroots under `linux-aarch64/sysroot/usr/include/android/` contain only 5 binder headers. AIDL NDK output needs extra headers (`binder_interface_utils.h`, `binder_parcel_utils.h`, `binder_parcelable_utils.h`, `binder_auto_utils.h`, `binder_enums.h`, `binder_to_string.h`, `binder_ibinder_platform.h`, `binder_parcel_platform.h`, `binder_stability.h`, and `binder_manager.h`/`binder_process.h` if used). They were copied/fetched from AOSP `frameworks/native/libs/binder/ndk/{include_cpp,include_platform,include_ndk}/android/` and the local x86 NDK backup into `extra_include/android/`.
3. Public NDK stub `libbinder_ndk.so` does NOT export LLNDK/systemapi symbols needed/accepted on device:
   - `AServiceManager_waitForService` (and `AServiceManager_checkService`, `ABinderProcess_*`) — absent from stub and header. Resolve via `dlopen("libbinder_ndk.so")` + `dlsym` (present on device; `libbinder_ndk.map.txt` marks it `# systemapi llndk`, `__INTRODUCED_IN(31)`). `AIBinder_waitForService` is also absent from stub.
   - Generated code for `@SensitiveData` interfaces (`IKeystoreSecurityLevel`, `IKeystoreOperation`) calls `AParcel_markSensitive`, also `# systemapi llndk` and absent from stub. Workaround: `ndk_shims.cpp` provides a hidden forwarding definition resolving the real symbol from `libbinder_ndk.so` via `dlsym`. (Alternative untested: strip `@SensitiveData` from local AIDL copies before generation.)
   - No `ABinderProcess_startThreadPool()` needed for synchronous client calls (and unavailable in stub without dlsym); Android app process already has a binder thread pool. AOSP `keystore_cli_v2.cpp` calls it in main; vold does not.

Exact compile command used:

```bash
CXX=~/android-sdk/ndk/27.0.12077973/toolchains/llvm/prebuilt/linux-aarch64/bin/clang++
$CXX --target=aarch64-linux-android35 -std=c++17 -O2 \
  -I out_min/include -I extra_include \
  test_attest.cpp ndk_shims.cpp $(find out_min/src -name '*.cpp' | sort) \
  -o test_attest_min -lbinder_ndk -llog
```

Result: exit 0; `test_attest_min`: ELF 64-bit ARM aarch64 PIE Android 35; NEEDED `libbinder_ndk.so`, `liblog.so`, `libc++_shared.so`, `libm.so`, `libdl.so`, `libc.so`. For app `.so`, compile all generated `.cpp` into the module (or at least the referenced interfaces/parcelables) and package `libc++_shared.so` (or use static libc++).

## 4. Client call sequence (verified against generated headers + AOSP source)

Source: `aosp_src/keystore_cli_v2.cpp` (platform/system/security/keystore/keystore_cli_v2.cpp), `aosp_src/vold_Keystore.cpp` (platform/system/vold/Keystore.cpp), keystore2 Rust `aosp_src/ks2/security_level.rs` / `service.rs` / `database.rs`.

### Connect + security level

```cpp
const char* name = "android.system.keystore2.IKeystoreService/default";
// AServiceManager_waitForService resolved via dlsym from libbinder_ndk.so (see above)
ndk::SpAIBinder binder(waitForService(name));
auto keystore = aidl::android::system::keystore2::IKeystoreService::fromBinder(binder);
std::shared_ptr<IKeystoreSecurityLevel> secLevel;
ndk::ScopedAStatus st = keystore->getSecurityLevel(
    aidl::android::hardware::security::keymint::SecurityLevel::TRUSTED_ENVIRONMENT, &secLevel);
```

StrongBox: same call with `SecurityLevel::STRONGBOX`; if absent, service-specific error `-68` (`KeyMint ErrorCode::HARDWARE_TYPE_UNAVAILABLE`). Note vold comment: keystore2 may report a SOFTWARE instance as TEE when no TEE exists.

### KeyDescriptor (APP)

```cpp
KeyDescriptor key;
key.domain = Domain::APP;
key.nspace = getuid();       // Domain::APP: IGNORED by keystore2; service overwrites with caller_uid.
                             // AOSP CLI/vold pass -1 or 0; passing uid is equivalent.
key.alias = "attest_ec_p256_test";  // required for non-BLOB domains
key.blob = std::nullopt;     // must be null/empty for APP
```

Service source (`security_level.rs` generate_key): for `Domain::APP` it constructs `KeyDescriptor{domain, nspace: caller_uid as i64, alias, blob: None}`. Alias missing → `KeyMint ErrorCode::INVALID_ARGUMENT (-38)`.

### KeyParameter list for EC P-256 + attestation

```cpp
auto kp = [](Tag tag, KeyParameterValue value) {
    KeyParameter p; p.tag = tag; p.value = std::move(value); return p;
};
std::vector<uint8_t> challenge(32, 0x42); // Tag spec: max 128 bytes
std::vector<KeyParameter> params = {
  kp(Tag::ALGORITHM, KeyParameterValue::make<KeyParameterValue::algorithm>(Algorithm::EC)),
  kp(Tag::KEY_SIZE,  KeyParameterValue::make<KeyParameterValue::integer>(256)),
  kp(Tag::PURPOSE,   KeyParameterValue::make<KeyParameterValue::keyPurpose>(KeyPurpose::SIGN)),
  kp(Tag::PURPOSE,   KeyParameterValue::make<KeyParameterValue::keyPurpose>(KeyPurpose::VERIFY)),
  kp(Tag::DIGEST,    KeyParameterValue::make<KeyParameterValue::digest>(Digest::SHA_2_256)),
  kp(Tag::EC_CURVE,  KeyParameterValue::make<KeyParameterValue::ecCurve>(EcCurve::P_256)),
  kp(Tag::NO_AUTH_REQUIRED, KeyParameterValue::make<KeyParameterValue::boolValue>(true)),
  kp(Tag::ATTESTATION_CHALLENGE, KeyParameterValue::make<KeyParameterValue::blob>(challenge)),
};
```

- Do **not** pass `ATTESTATION_APPLICATION_ID`: keystore2 `add_required_parameters` detects `ATTESTATION_CHALLENGE` and automatically appends `ATTESTATION_APPLICATION_ID` derived from caller uid (`keystore2_aaid::get_aaid(uid)`), verified lines 458-466 of `security_level.rs`. It also auto-adds `CREATION_DATETIME`, `CERTIFICATE_NOT_BEFORE/AFTER`; caller passing `CREATION_DATETIME` is rejected with INVALID_ARGUMENT.
- `NO_AUTH_REQUIRED` is not auto-added; include `boolValue=true` for a non-auth app key (AOSP CLI does this for all EC/RSA/AES keys). Omit only if creating an auth-bound key (which then needs user auth flow).
- `Tag::PURPOSE` is repeatable; SIGN + VERIFY matches normal EC key pair. SIGN alone also works for attestation (non-attestation case 3 requires SIGN/ATTEST_KEY).
- No `authorize` call is needed; `IKeystoreService` has no authorize method.

### generateKey + certificate chain

```cpp
KeyMetadata md;
st = secLevel->generateKey(key, std::nullopt /*attestationKey*/, params,
                           0 /*flags*/, {} /*entropy*/, &md);
// optional explicit fetch:
KeyEntryResponse entry;
st = keystore->getKeyEntry(key, &entry);
```

- `generateKey` returns `KeyMetadata` directly, including `certificate` and `certificateChain`; `getKeyEntry` is optional for the chain (needed only if you want `entry.iSecurityLevel` / reload).
- Certificate chain format verified from keystore2 `store_new_key` (`security_level.rs` lines 123-225, `database.rs` `CertificateInfo`): KeyMint returns `Certificate[]` (DER bytes). keystore2 removes entry 0 into `KeyMetadata.certificate` (leaf DER), and concatenates entries `1..n` into `KeyMetadata.certificateChain` (DER concatenation, **excluding leaf**). RKP-concatenated chain is handled the same way. To build the full chain: `leaf || certificateChain` (leaf first).
- `KeyMetadata.key` returned is `Domain::KEY_ID` with `nspace = key_id`, alias/blob null; `keySecurityLevel` = TEE; `authorizations` = key characteristics.
- Status error handling: `ScopedAStatus`: `isOk()`, `getExceptionCode() == EX_SERVICE_SPECIFIC`, `getServiceSpecificError()` → positive = `ks2::ResponseCode` (e.g. KEY_NOT_FOUND=7, INVALID_ARGUMENT=20, OUT_OF_KEYS...=22..26, GET_ATTESTATION_APPLICATION_ID_FAILED=27), negative = `keymint::ErrorCode` (e.g. INVALID_ARGUMENT=-38, ATTESTATION_KEYS_NOT_PROVISIONED=-74).

### deleteKey

```cpp
st = keystore->deleteKey(key); // APP alias descriptor; or keystore->deleteKey(md.key) (KEY_ID)
```

`IKeystoreService.deleteKey` handles all non-BLOB domains (APP/KEY_ID/SELINUX/GRANT). `IKeystoreSecurityLevel.deleteKey` is only for `Domain::BLOB` keys and should not be used for APP keys.

## 5. Version caveats

- Fetched main branch AIDL: keystore2 latest version V5 (aidl_api versions 1..5 + current), keymint latest V4 (aidl_api 1..4 + current). Both modules declare `ndk: { apps_enabled: false }` in AOSP — keystore2/keymint AIDL NDK is not an officially app-exposed NDK interface, hence the manual generation and LLNDK shims above.
- We only call methods present since Android 12 (API 31): transactions getSecurityLevel=0, getKeyEntry=1, deleteKey=4; generateKey=1. Newer methods/fields are appended and NDK generated `readFromParcel` is size-guarded (handles missing trailing fields from older servers). Latest AIDL therefore works against Android 12+ servers for these calls. For strict version pinning use frozen `aidl_api/android.system.keystore2/<1..5>` and `aidl_api/android.hardware.security.keymint/<1..4>`.
- `getKeyEntry` / `KeyMetadata` fields `modificationTimeMs` etc. are trailing fields; older devices omit them and generated reader leaves defaults.
- Target API >= 31 required (`fromBinder` fallback uses `AIBinder_Class_getDescriptor` under `#if __ANDROID_API__ >= 31`; AServiceManager_waitForService introduced API 31).

## Files produced

- `aidl/` — 42 fetched AIDL files (complete transitive set)
- `minimal_files.txt` — 27-file minimal input list
- `out/` — full ndk generation (168 files)
- `out_min/` — minimal ndk generation (108 files)
- `extra_include/android/` — missing binder NDK/AOSP headers used for compilation
- `aosp_src/` — reference AOSP files: `keystore_cli_v2.cpp`, `vold_Keystore.cpp`, `ks2/{security_level,service,database,key_parameter,utils}.rs`, Android.bp files, libbinder_ndk.map.txt
- `test_attest.cpp` — compile-tested client (connect, generateKey EC P-256+challenge, getKeyEntry, deleteKey)
- `ndk_shims.cpp` — hidden `AParcel_markSensitive` dlsym forwarder
- `test_attest_min`, `test_attest_27.0.12077973`, `test_attest_29.0.0` — built aarch64 Android 35 executables
