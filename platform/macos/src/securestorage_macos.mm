#import <AppKit/AppKit.h>
#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <Security/Security.h>

#include "../../../src/securestorage_internal.h"

#include <huxerui/macos/platform_registry.h>

#include <cstring>
#include <memory>
#include <stop_token>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace huxerui::securestorage::detail {
namespace {

NSString* ToNSString(std::string_view text) {
  return [[NSString alloc] initWithBytes:text.data() length:text.size() encoding:NSUTF8StringEncoding];
}

std::string FromNSString(NSString* str) {
  if (!str) return {};
  const char* utf8 = [str UTF8String];
  return utf8 ? std::string(utf8) : std::string{};
}

std::string HexEncodeScope(std::string_view scope) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(scope.size() * 2);
  for (const unsigned char ch : scope) {
    out.push_back(kHex[(ch >> 4) & 0x0F]);
    out.push_back(kHex[ch & 0x0F]);
  }
  return out;
}

std::string DefaultMacServiceName() {
  @autoreleasepool {
    NSString* bundle_id = [[NSBundle mainBundle] bundleIdentifier];
    if (bundle_id && bundle_id.length > 0) {
      return FromNSString(bundle_id);
    }
    NSString* proc_name = [[NSProcessInfo processInfo] processName];
    if (proc_name && proc_name.length > 0) {
      return FromNSString(proc_name);
    }
    return "org.huxerui.app";
  }
}

NSString* BuildMacServiceAttr(std::string_view base_service, std::string_view scope) {
  std::string full = "huxerui.ss.v1." + std::string(base_service);
  if (scope.empty()) {
    full += ".default";
  } else {
    full += ".s_" + HexEncodeScope(scope);
  }
  return ToNSString(full);
}

CFTypeRef MapMacAccessibility(Accessibility accessibility) {
  switch (accessibility) {
    case Accessibility::WhenUnlockedThisDeviceOnly:
      return kSecAttrAccessibleWhenUnlockedThisDeviceOnly;
    case Accessibility::AfterFirstUnlockThisDeviceOnly:
      return kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly;
    case Accessibility::WhenPasscodeSetThisDeviceOnly:
      return kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly;
  }
  return kSecAttrAccessibleWhenUnlockedThisDeviceOnly;
}

SecureStorageError MapMacOsStatus(OSStatus status, const char* context_msg) {
  std::string detail_msg = context_msg;
  @autoreleasepool {
    CFStringRef cf_msg = SecCopyErrorMessageString(status, nullptr);
    if (cf_msg) {
      NSString* ns_msg = (__bridge_transfer NSString*)cf_msg;
      detail_msg += ": " + FromNSString(ns_msg);
    } else {
      detail_msg += " (OSStatus " + std::to_string(static_cast<long>(status)) + ")";
    }
  }
  switch (status) {
    case errSecDuplicateItem:
      return {ErrorCode::AlreadyExists, std::move(detail_msg)};
    case errSecUserCanceled:
      return {ErrorCode::UserCanceled, std::move(detail_msg)};
    case errSecAuthFailed:
      return {ErrorCode::AuthenticationFailed, std::move(detail_msg)};
    case errSecInteractionNotAllowed:
      return {ErrorCode::StorageLocked, std::move(detail_msg)};
    case errSecMissingEntitlement:
      return {ErrorCode::NotConfigured, std::move(detail_msg)};
    case errSecUnimplemented:
      return {ErrorCode::Unsupported, std::move(detail_msg)};
    case errSecDecode:
      return {ErrorCode::DataCorrupted, std::move(detail_msg)};
    case errSecNoSuchKeychain:
    case errSecInvalidKeychain:
      return {ErrorCode::ServiceUnavailable, std::move(detail_msg)};
    default:
      return {ErrorCode::PlatformFailure, std::move(detail_msg)};
  }
}

SecureStorageError MapMacLAError(NSError* error, const char* fallback_msg) {
  if (!error) return {ErrorCode::PlatformFailure, fallback_msg};
  const std::string desc = error.localizedDescription ? FromNSString(error.localizedDescription) : fallback_msg;
  if ([error.domain isEqualToString:LAErrorDomain]) {
    switch (static_cast<LAError>(error.code)) {
      case LAErrorUserCancel:
      case LAErrorSystemCancel:
      case LAErrorAppCancel:
        return {ErrorCode::UserCanceled, desc};
      case LAErrorAuthenticationFailed:
        return {ErrorCode::AuthenticationFailed, desc};
      case LAErrorBiometryNotAvailable:
        return {ErrorCode::BiometricUnavailable, desc};
      case LAErrorBiometryNotEnrolled:
      case LAErrorPasscodeNotSet:
        return {ErrorCode::BiometricNotEnrolled, desc};
      case LAErrorBiometryLockout:
        return {ErrorCode::BiometricLockout, desc};
      case LAErrorNotInteractive:
        return {ErrorCode::StorageLocked, desc};
      default:
        break;
    }
  }
  return {ErrorCode::PlatformFailure, desc};
}

bool ProbeMacDataProtectionKeychain(const std::string& base_service,
                                    const std::optional<std::string>& access_group) {
  @autoreleasepool {
    NSMutableDictionary* query = [@{
      (__bridge id)kSecClass : (__bridge id)kSecClassGenericPassword,
      (__bridge id)kSecAttrService : BuildMacServiceAttr(base_service, "__probe__"),
      (__bridge id)kSecAttrAccount : @"__probe__",
      (__bridge id)kSecUseDataProtectionKeychain : @YES,
      (__bridge id)kSecReturnAttributes : @YES,
      (__bridge id)kSecMatchLimit : (__bridge id)kSecMatchLimitOne,
    } mutableCopy];
    if (access_group && !access_group->empty()) {
      query[(__bridge id)kSecAttrAccessGroup] = ToNSString(*access_group);
    }
    CFTypeRef result = nullptr;
    const OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
    if (result) CFRelease(result);
    return status == errSecItemNotFound || status == errSecSuccess;
  }
}

BiometricCapabilities QueryMacBiometricsSync(bool data_protection_available) {
  @autoreleasepool {
    LAContext* context = [[LAContext alloc] init];
    NSError* bio_err = nil;
    const BOOL bio_ok = [context canEvaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics error:&bio_err];

    NSError* owner_err = nil;
    const BOOL owner_ok = [context canEvaluatePolicy:LAPolicyDeviceOwnerAuthentication error:&owner_err];

    BiometricCapabilities caps;
    caps.supports_biometry_only = true;
    caps.supports_device_credential_fallback = owner_ok == YES;
    caps.supports_enrollment_invalidation = data_protection_available;
    caps.key_binding = data_protection_available ? BiometricBindingStrength::HardwareBacked
                                                 : BiometricBindingStrength::None;

    if (bio_ok) {
      caps.availability = BiometricAvailability::Available;
      switch (context.biometryType) {
        case LABiometryTypeTouchID:
          caps.kinds.push_back(BiometricKind::Fingerprint);
          break;
        case LABiometryTypeFaceID:
          caps.kinds.push_back(BiometricKind::Face);
          break;
        default:
          caps.kinds.push_back(BiometricKind::Unknown);
          break;
      }
      return caps;
    }

    if (bio_err && [bio_err.domain isEqualToString:LAErrorDomain]) {
      switch (static_cast<LAError>(bio_err.code)) {
        case LAErrorBiometryNotAvailable:
          caps.availability = BiometricAvailability::NoHardware;
          break;
        case LAErrorBiometryNotEnrolled:
          caps.availability = BiometricAvailability::NotEnrolled;
          break;
        case LAErrorPasscodeNotSet:
          caps.availability = BiometricAvailability::PasscodeNotSet;
          break;
        case LAErrorBiometryLockout:
          caps.availability = BiometricAvailability::Lockout;
          break;
        default:
          caps.availability = BiometricAvailability::NoHardware;
          break;
      }
    } else {
      caps.availability = BiometricAvailability::NoHardware;
    }
    return caps;
  }
}

class MacBackend final : public Backend {
public:
  explicit MacBackend(InstallOptions options)
      : service_name_(options.service_name.empty() ? DefaultMacServiceName() : std::move(options.service_name)),
        access_group_(std::move(options.keychain_access_group)) {}

  Task<SecureStorageResult<StorageCapabilities>> QueryStorageCapabilitiesAsync() override {
    const std::string base_service = service_name_;
    const std::optional<std::string> access_group = access_group_;
    co_return co_await worker_.Run([base_service, access_group](std::stop_token) -> SecureStorageResult<StorageCapabilities> {
      const bool dp = ProbeMacDataProtectionKeychain(base_service, access_group);
      StorageCapabilities caps;
      caps.availability = StorageAvailability::Available;
      caps.backend = dp ? StorageBackendKind::AppleDataProtectionKeychain : StorageBackendKind::AppleKeychain;
      caps.hardware_backed = dp;
      caps.max_value_bytes = kMaxValueBytes;
      caps.can_list_keys = true;
      if (dp) {
        caps.supported_accessibilities = {
            Accessibility::WhenUnlockedThisDeviceOnly,
            Accessibility::AfterFirstUnlockThisDeviceOnly,
            Accessibility::WhenPasscodeSetThisDeviceOnly,
        };
        caps.supported_verifications = {
            UserVerification::None,
            UserVerification::BiometryOrDeviceCredential,
            UserVerification::BiometryOnly,
            UserVerification::BiometryCurrentSet,
        };
        caps.biometric_binding = BiometricBindingStrength::HardwareBacked;
      } else {
        caps.supported_accessibilities = {Accessibility::WhenUnlockedThisDeviceOnly};
        caps.supported_verifications = {UserVerification::None};
        caps.biometric_binding = BiometricBindingStrength::None;
      }
      return SecureStorageResult<StorageCapabilities>::Success(std::move(caps));
    });
  }

  Task<SecureStorageResult<void>> WriteAsync(std::string scope, std::string key, SecretBytes value,
                                             WriteOptions options) override {
    const std::string base_service = service_name_;
    const std::optional<std::string> access_group = access_group_;
    co_return co_await worker_.Run([base_service, access_group, scope = std::move(scope), key = std::move(key),
                                    value = std::move(value), options](std::stop_token) -> SecureStorageResult<void> {
      @autoreleasepool {
        const bool dp = ProbeMacDataProtectionKeychain(base_service, access_group);
        if (!dp) {
          if (options.verification != UserVerification::None) {
            return Failure<void>(
                ErrorCode::NotConfigured,
                "Biometric-protected macOS Keychain items require Data Protection Keychain signing/entitlement");
          }
          if (options.accessibility != Accessibility::WhenUnlockedThisDeviceOnly) {
            return Failure<void>(
                ErrorCode::NotConfigured,
                "Non-default Accessibility on macOS requires Data Protection Keychain signing/entitlement");
          }
        }

        NSString* service_attr = BuildMacServiceAttr(base_service, scope);
        NSString* account_attr = ToNSString(key);

        NSMutableDictionary* base_query = [@{
          (__bridge id)kSecClass : (__bridge id)kSecClassGenericPassword,
          (__bridge id)kSecAttrService : service_attr,
          (__bridge id)kSecAttrAccount : account_attr,
        } mutableCopy];
        if (dp) {
          base_query[(__bridge id)kSecUseDataProtectionKeychain] = @YES;
        }
        if (access_group && !access_group->empty()) {
          base_query[(__bridge id)kSecAttrAccessGroup] = ToNSString(*access_group);
        }

        if (options.overwrite) {
          // Delete any prior item so changing Accessibility/SecAccessControl takes effect cleanly.
          (void)SecItemDelete((__bridge CFDictionaryRef)base_query);
        } else {
          NSMutableDictionary* check_query = [base_query mutableCopy];
          check_query[(__bridge id)kSecReturnAttributes] = @YES;
          check_query[(__bridge id)kSecMatchLimit] = (__bridge id)kSecMatchLimitOne;
          check_query[(__bridge id)kSecUseAuthenticationUI] = (__bridge id)kSecUseAuthenticationUIFail;
          CFTypeRef existing = nullptr;
          const OSStatus check_status = SecItemCopyMatching((__bridge CFDictionaryRef)check_query, &existing);
          if (existing) CFRelease(existing);
          if (check_status == errSecSuccess || check_status == errSecInteractionNotAllowed) {
            return Failure<void>(ErrorCode::AlreadyExists, "An entry already exists for this key");
          }
        }

        NSMutableData* payload = [NSMutableData dataWithBytes:value.AsBytes().data() length:value.Size()];
        NSMutableDictionary* add_query = [base_query mutableCopy];
        add_query[(__bridge id)kSecValueData] = payload;

        if (dp) {
          CFTypeRef accessible = MapMacAccessibility(options.accessibility);
          if (options.verification == UserVerification::None) {
            add_query[(__bridge id)kSecAttrAccessible] = (__bridge id)accessible;
          } else {
            SecAccessControlCreateFlags flags = 0;
            switch (options.verification) {
              case UserVerification::BiometryOrDeviceCredential:
                flags = kSecAccessControlUserPresence;
                break;
              case UserVerification::BiometryOnly:
                flags = kSecAccessControlBiometryAny;
                break;
              case UserVerification::BiometryCurrentSet:
                flags = kSecAccessControlBiometryCurrentSet;
                break;
              case UserVerification::None:
                break;
            }
            CFErrorRef ac_error = nullptr;
            SecAccessControlRef ac = SecAccessControlCreateWithFlags(kCFAllocatorDefault, accessible, flags, &ac_error);
            if (!ac) {
              std::string err_msg = "Could not create macOS SecAccessControl";
              if (ac_error) {
                NSError* ns_err = (__bridge_transfer NSError*)ac_error;
                if (ns_err.localizedDescription) err_msg += ": " + FromNSString(ns_err.localizedDescription);
              }
              SecureZeroBuffer(payload.mutableBytes, payload.length);
              return Failure<void>(ErrorCode::PlatformFailure, std::move(err_msg));
            }
            add_query[(__bridge id)kSecAttrAccessControl] = (__bridge_transfer id)ac;
          }
        }

        const OSStatus status = SecItemAdd((__bridge CFDictionaryRef)add_query, nullptr);
        SecureZeroBuffer(payload.mutableBytes, payload.length);
        if (status != errSecSuccess) {
          return SecureStorageResult<void>::Failure(MapMacOsStatus(status, "macOS Keychain write failed"));
        }
        return SecureStorageResult<void>::Success();
      }
    });
  }

  Task<SecureStorageResult<std::optional<SecretBytes>>> ReadAsync(std::string scope, std::string key,
                                                                  ReadOptions options) override {
    if (options.owner && !macos::GetPlatformWindow(*options.owner)) {
      co_return Failure<std::optional<SecretBytes>>(ErrorCode::InvalidArgument,
                                                    "The originating macOS window is no longer open");
    }

    const std::string base_service = service_name_;
    const std::optional<std::string> access_group = access_group_;
    const std::optional<AuthPrompt> prompt = options.prompt;

    co_return co_await AwaitCallback<SecureStorageResult<std::optional<SecretBytes>>>(
        [base_service, access_group, scope = std::move(scope), key = std::move(key),
         prompt](CallbackCompletion<SecureStorageResult<std::optional<SecretBytes>>> completion)
            -> std::function<void()> {
          LAContext* auth_context = [[LAContext alloc] init];
          if (prompt) {
            auth_context.localizedReason = ToNSString(prompt->reason);
            if (!prompt->cancel_label.empty()) {
              auth_context.localizedCancelTitle = ToNSString(prompt->cancel_label);
            }
          }

          dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            @autoreleasepool {
              const bool dp = ProbeMacDataProtectionKeychain(base_service, access_group);
              NSMutableDictionary* query = [@{
                (__bridge id)kSecClass : (__bridge id)kSecClassGenericPassword,
                (__bridge id)kSecAttrService : BuildMacServiceAttr(base_service, scope),
                (__bridge id)kSecAttrAccount : ToNSString(key),
                (__bridge id)kSecReturnData : @YES,
                (__bridge id)kSecMatchLimit : (__bridge id)kSecMatchLimitOne,
              } mutableCopy];
              if (dp) {
                query[(__bridge id)kSecUseDataProtectionKeychain] = @YES;
              }
              if (access_group && !access_group->empty()) {
                query[(__bridge id)kSecAttrAccessGroup] = ToNSString(*access_group);
              }
              if (prompt) {
                query[(__bridge id)kSecUseAuthenticationContext] = auth_context;
              } else if (dp) {
                query[(__bridge id)kSecUseAuthenticationUI] = (__bridge id)kSecUseAuthenticationUIFail;
              }

              CFTypeRef data_ref = nullptr;
              const OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &data_ref);
              if (status == errSecItemNotFound) {
                completion.Complete(SecureStorageResult<std::optional<SecretBytes>>::Success(std::nullopt));
                return;
              }
              if (status == errSecInteractionNotAllowed && !prompt) {
                completion.Complete(Failure<std::optional<SecretBytes>>(
                    ErrorCode::InvalidArgument,
                    "ReadOptions::prompt is required to read an authentication-protected macOS Keychain item"));
                return;
              }
              if (status != errSecSuccess) {
                completion.Complete(SecureStorageResult<std::optional<SecretBytes>>::Failure(
                    MapMacOsStatus(status, "macOS Keychain read failed")));
                return;
              }

              NSData* data = (__bridge_transfer NSData*)data_ref;
              Bytes plain(data.length);
              if (data.length > 0) {
                std::memcpy(plain.data(), data.bytes, data.length);
              }
              completion.Complete(
                  SecureStorageResult<std::optional<SecretBytes>>::Success(SecretBytes::Take(std::move(plain))));
            }
          });

          return [auth_context] { [auth_context invalidate]; };
        });
  }

  Task<SecureStorageResult<bool>> ContainsAsync(std::string scope, std::string key) override {
    const std::string base_service = service_name_;
    const std::optional<std::string> access_group = access_group_;
    co_return co_await worker_.Run([base_service, access_group, scope = std::move(scope),
                                    key = std::move(key)](std::stop_token) -> SecureStorageResult<bool> {
      @autoreleasepool {
        const bool dp = ProbeMacDataProtectionKeychain(base_service, access_group);
        NSMutableDictionary* query = [@{
          (__bridge id)kSecClass : (__bridge id)kSecClassGenericPassword,
          (__bridge id)kSecAttrService : BuildMacServiceAttr(base_service, scope),
          (__bridge id)kSecAttrAccount : ToNSString(key),
          (__bridge id)kSecReturnAttributes : @YES,
          (__bridge id)kSecMatchLimit : (__bridge id)kSecMatchLimitOne,
          (__bridge id)kSecUseAuthenticationUI : (__bridge id)kSecUseAuthenticationUIFail,
        } mutableCopy];
        if (dp) {
          query[(__bridge id)kSecUseDataProtectionKeychain] = @YES;
        }
        if (access_group && !access_group->empty()) {
          query[(__bridge id)kSecAttrAccessGroup] = ToNSString(*access_group);
        }
        CFTypeRef result = nullptr;
        const OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
        if (result) CFRelease(result);
        if (status == errSecItemNotFound) return SecureStorageResult<bool>::Success(false);
        if (status == errSecSuccess || status == errSecInteractionNotAllowed) {
          return SecureStorageResult<bool>::Success(true);
        }
        return SecureStorageResult<bool>::Failure(MapMacOsStatus(status, "macOS Keychain existence check failed"));
      }
    });
  }

  Task<SecureStorageResult<bool>> DeleteAsync(std::string scope, std::string key) override {
    const std::string base_service = service_name_;
    const std::optional<std::string> access_group = access_group_;
    co_return co_await worker_.Run([base_service, access_group, scope = std::move(scope),
                                    key = std::move(key)](std::stop_token) -> SecureStorageResult<bool> {
      @autoreleasepool {
        const bool dp = ProbeMacDataProtectionKeychain(base_service, access_group);
        NSMutableDictionary* query = [@{
          (__bridge id)kSecClass : (__bridge id)kSecClassGenericPassword,
          (__bridge id)kSecAttrService : BuildMacServiceAttr(base_service, scope),
          (__bridge id)kSecAttrAccount : ToNSString(key),
        } mutableCopy];
        if (dp) {
          query[(__bridge id)kSecUseDataProtectionKeychain] = @YES;
        }
        if (access_group && !access_group->empty()) {
          query[(__bridge id)kSecAttrAccessGroup] = ToNSString(*access_group);
        }
        const OSStatus status = SecItemDelete((__bridge CFDictionaryRef)query);
        if (status == errSecItemNotFound) return SecureStorageResult<bool>::Success(false);
        if (status == errSecSuccess) return SecureStorageResult<bool>::Success(true);
        return SecureStorageResult<bool>::Failure(MapMacOsStatus(status, "macOS Keychain delete failed"));
      }
    });
  }

  Task<SecureStorageResult<std::vector<std::string>>> ListKeysAsync(std::string scope) override {
    const std::string base_service = service_name_;
    const std::optional<std::string> access_group = access_group_;
    co_return co_await worker_.Run(
        [base_service, access_group, scope = std::move(scope)](std::stop_token) -> SecureStorageResult<std::vector<std::string>> {
          @autoreleasepool {
            const bool dp = ProbeMacDataProtectionKeychain(base_service, access_group);
            NSMutableDictionary* query = [@{
              (__bridge id)kSecClass : (__bridge id)kSecClassGenericPassword,
              (__bridge id)kSecAttrService : BuildMacServiceAttr(base_service, scope),
              (__bridge id)kSecReturnAttributes : @YES,
              (__bridge id)kSecMatchLimit : (__bridge id)kSecMatchLimitAll,
              (__bridge id)kSecUseAuthenticationUI : (__bridge id)kSecUseAuthenticationUIFail,
            } mutableCopy];
            if (dp) {
              query[(__bridge id)kSecUseDataProtectionKeychain] = @YES;
            }
            if (access_group && !access_group->empty()) {
              query[(__bridge id)kSecAttrAccessGroup] = ToNSString(*access_group);
            }
            CFTypeRef result = nullptr;
            const OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
            if (status == errSecItemNotFound) {
              return SecureStorageResult<std::vector<std::string>>::Success({});
            }
            if (status != errSecSuccess) {
              if (result) CFRelease(result);
              return SecureStorageResult<std::vector<std::string>>::Failure(
                  MapMacOsStatus(status, "macOS Keychain key listing failed"));
            }
            NSArray* items = (__bridge_transfer NSArray*)result;
            std::vector<std::string> keys;
            if ([items isKindOfClass:[NSArray class]]) {
              keys.reserve(items.count);
              for (id entry in items) {
                if ([entry isKindOfClass:[NSDictionary class]]) {
                  NSString* account = entry[(__bridge id)kSecAttrAccount];
                  if ([account isKindOfClass:[NSString class]]) {
                    keys.push_back(FromNSString(account));
                  }
                }
              }
            }
            return SecureStorageResult<std::vector<std::string>>::Success(std::move(keys));
          }
        });
  }

  Task<SecureStorageResult<void>> ClearAsync(std::string scope) override {
    const std::string base_service = service_name_;
    const std::optional<std::string> access_group = access_group_;
    co_return co_await worker_.Run([base_service, access_group, scope = std::move(scope)](std::stop_token) -> SecureStorageResult<void> {
      @autoreleasepool {
        const bool dp = ProbeMacDataProtectionKeychain(base_service, access_group);
        NSMutableDictionary* query = [@{
          (__bridge id)kSecClass : (__bridge id)kSecClassGenericPassword,
          (__bridge id)kSecAttrService : BuildMacServiceAttr(base_service, scope),
        } mutableCopy];
        if (dp) {
          query[(__bridge id)kSecUseDataProtectionKeychain] = @YES;
        }
        if (access_group && !access_group->empty()) {
          query[(__bridge id)kSecAttrAccessGroup] = ToNSString(*access_group);
        }
        const OSStatus status = SecItemDelete((__bridge CFDictionaryRef)query);
        if (status == errSecSuccess || status == errSecItemNotFound) {
          return SecureStorageResult<void>::Success();
        }
        return SecureStorageResult<void>::Failure(MapMacOsStatus(status, "macOS Keychain clear failed"));
      }
    });
  }

  Task<SecureStorageResult<BiometricCapabilities>> QueryBiometricCapabilitiesAsync() override {
    const std::string base_service = service_name_;
    const std::optional<std::string> access_group = access_group_;
    co_return co_await worker_.Run([base_service, access_group](std::stop_token) -> SecureStorageResult<BiometricCapabilities> {
      const bool dp = ProbeMacDataProtectionKeychain(base_service, access_group);
      return SecureStorageResult<BiometricCapabilities>::Success(QueryMacBiometricsSync(dp));
    });
  }

  Task<SecureStorageResult<AuthOutcome>> AuthenticateAsync(WindowHandle owner, AuthPrompt prompt,
                                                           AuthPolicy policy) override {
    if (!macos::GetPlatformWindow(owner)) {
      co_return Failure<AuthOutcome>(ErrorCode::InvalidArgument, "The originating macOS window is no longer open");
    }

    co_return co_await AwaitCallback<SecureStorageResult<AuthOutcome>>(
        [prompt = std::move(prompt), policy](CallbackCompletion<SecureStorageResult<AuthOutcome>> completion)
            -> std::function<void()> {
          LAContext* context = [[LAContext alloc] init];
          if (!prompt.cancel_label.empty()) {
            context.localizedCancelTitle = ToNSString(prompt.cancel_label);
          }
          if (policy.mode == AuthMode::BiometryOnly) {
            context.localizedFallbackTitle = @"";
          }
          const LAPolicy la_policy = (policy.mode == AuthMode::BiometryOnly)
                                         ? LAPolicyDeviceOwnerAuthenticationWithBiometrics
                                         : LAPolicyDeviceOwnerAuthentication;

          NSError* can_err = nil;
          if (![context canEvaluatePolicy:la_policy error:&can_err]) {
            completion.Complete(SecureStorageResult<AuthOutcome>::Failure(
                MapMacLAError(can_err, "macOS LocalAuthentication policy is unavailable")));
            return {};
          }

          [context evaluatePolicy:la_policy
                  localizedReason:ToNSString(prompt.reason)
                            reply:^(BOOL success, NSError* _Nullable error) {
                              if (success) {
                                const AuthMethod method = (policy.mode == AuthMode::BiometryOnly)
                                                              ? AuthMethod::Biometry
                                                              : AuthMethod::Unknown;
                                completion.Complete(
                                    SecureStorageResult<AuthOutcome>::Success(AuthOutcome{.method = method}));
                              } else {
                                completion.Complete(SecureStorageResult<AuthOutcome>::Failure(
                                    MapMacLAError(error, "macOS biometric authentication failed")));
                              }
                            }];

          return [context] { [context invalidate]; };
        });
  }

private:
  std::string service_name_;
  std::optional<std::string> access_group_;
  WorkerSequence worker_;
};

} // namespace

std::shared_ptr<Backend> CreatePlatformBackend(InstallOptions options) {
  return std::make_shared<MacBackend>(std::move(options));
}

} // namespace huxerui::securestorage::detail
