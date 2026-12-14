#pragma once

#include "securestorage_internal.h"

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace huxerui::securestorage::testing {

struct InMemoryTestOptions {
  std::optional<StorageCapabilities> storage_capabilities;
  std::optional<BiometricCapabilities> biometric_capabilities;
  std::function<SecureStorageResult<AuthOutcome>(const AuthPrompt&, const AuthPolicy&)> on_authenticate;
  bool allow_headless_window = true;
};

class InMemoryTestController final {
public:
  explicit InMemoryTestController(InMemoryTestOptions options)
      : options_(std::move(options)),
        storage_caps_(options_.storage_capabilities.value_or(DefaultStorageCapabilities())),
        biometric_caps_(options_.biometric_capabilities.value_or(DefaultBiometricCapabilities())) {}

  static StorageCapabilities DefaultStorageCapabilities() {
    return StorageCapabilities{
        .availability = StorageAvailability::Available,
        .backend = StorageBackendKind::AppleDataProtectionKeychain,
        .hardware_backed = false,
        .max_value_bytes = kMaxValueBytes,
        .supported_accessibilities =
            {
                Accessibility::WhenUnlockedThisDeviceOnly,
                Accessibility::AfterFirstUnlockThisDeviceOnly,
                Accessibility::WhenPasscodeSetThisDeviceOnly,
            },
        .supported_verifications =
            {
                UserVerification::None,
                UserVerification::BiometryOrDeviceCredential,
                UserVerification::BiometryOnly,
                UserVerification::BiometryCurrentSet,
            },
        .biometric_binding = BiometricBindingStrength::HardwareBacked,
        .can_list_keys = true,
    };
  }

  static BiometricCapabilities DefaultBiometricCapabilities() {
    return BiometricCapabilities{
        .availability = BiometricAvailability::Available,
        .kinds = {BiometricKind::Fingerprint},
        .supports_biometry_only = true,
        .supports_device_credential_fallback = true,
        .supports_enrollment_invalidation = true,
        .key_binding = BiometricBindingStrength::HardwareBacked,
    };
  }

  void SetLocked(bool locked) {
    std::scoped_lock lock(mutex_);
    locked_ = locked;
  }

  void SimulateBiometricEnrollmentChange() {
    std::scoped_lock lock(mutex_);
    ++enrollment_generation_;
    for (auto& [scope_name, scope_map] : entries_) {
      for (auto& [key_name, entry] : scope_map) {
        if (entry.verification == UserVerification::BiometryCurrentSet) {
          entry.invalidated = true;
        }
      }
    }
  }

  void SimulatePasscodeRemoved() {
    std::scoped_lock lock(mutex_);
    passcode_set_ = false;
    biometric_caps_.availability = BiometricAvailability::PasscodeNotSet;
    for (auto& [scope_name, scope_map] : entries_) {
      for (auto& [key_name, entry] : scope_map) {
        if (entry.accessibility == Accessibility::WhenPasscodeSetThisDeviceOnly) {
          entry.invalidated = true;
        }
      }
    }
  }

  void SetNextAuthResult(SecureStorageResult<AuthOutcome> result) {
    std::scoped_lock lock(mutex_);
    next_auth_result_.emplace(std::move(result));
  }

  void ClearNextAuthResult() {
    std::scoped_lock lock(mutex_);
    next_auth_result_.reset();
  }

  void SetBiometricAvailability(BiometricAvailability availability) {
    std::scoped_lock lock(mutex_);
    biometric_caps_.availability = availability;
    if (availability == BiometricAvailability::Available) {
      passcode_set_ = true;
    }
  }

  StorageCapabilities GetStorageCapabilities() const {
    std::scoped_lock lock(mutex_);
    auto caps = storage_caps_;
    if (locked_ && caps.availability == StorageAvailability::Available) {
      caps.availability = StorageAvailability::Locked;
    }
    return caps;
  }

  BiometricCapabilities GetBiometricCapabilities() const {
    std::scoped_lock lock(mutex_);
    return biometric_caps_;
  }

  SecureStorageResult<void> Write(const std::string& scope, const std::string& key, SecretBytes value,
                                  WriteOptions options) {
    std::scoped_lock lock(mutex_);
    if (storage_caps_.availability == StorageAvailability::Unsupported) {
      return detail::Failure<void>(ErrorCode::Unsupported, "Secure storage is unsupported in this test configuration");
    }
    if (storage_caps_.availability == StorageAvailability::Unavailable) {
      return detail::Failure<void>(ErrorCode::ServiceUnavailable, "Secure storage service is unavailable");
    }
    if (storage_caps_.availability == StorageAvailability::NotConfigured) {
      return detail::Failure<void>(ErrorCode::NotConfigured, "Secure storage is not configured");
    }
    if (!detail::SupportsPolicy(storage_caps_.supported_accessibilities, options.accessibility)) {
      return detail::Failure<void>(ErrorCode::Unsupported, "Requested Accessibility policy is not supported");
    }
    if (!detail::SupportsPolicy(storage_caps_.supported_verifications, options.verification)) {
      return detail::Failure<void>(ErrorCode::Unsupported, "Requested UserVerification policy is not supported");
    }
    if (value.Size() > storage_caps_.max_value_bytes) {
      return detail::Failure<void>(ErrorCode::InvalidArgument, "Credential value exceeds storage max_value_bytes");
    }
    if (options.accessibility == Accessibility::WhenPasscodeSetThisDeviceOnly && !passcode_set_) {
      return detail::Failure<void>(ErrorCode::BiometricNotEnrolled,
                                   "A device passcode must be configured for WhenPasscodeSetThisDeviceOnly");
    }
    if (options.verification != UserVerification::None) {
      if (const auto err = CheckBiometricReadyLocked(options.verification != UserVerification::BiometryOrDeviceCredential);
          !err.Succeeded()) {
        return err;
      }
    }
    if (locked_ && options.accessibility != Accessibility::AfterFirstUnlockThisDeviceOnly) {
      return detail::Failure<void>(ErrorCode::StorageLocked, "Secure storage is currently locked");
    }

    auto& bucket = entries_[scope];
    if (!options.overwrite && bucket.find(key) != bucket.end()) {
      return detail::Failure<void>(ErrorCode::AlreadyExists, "An entry already exists for this key");
    }

    Entry entry;
    entry.value = std::move(value);
    entry.accessibility = options.accessibility;
    entry.verification = options.verification;
    entry.enrollment_generation = enrollment_generation_;
    entry.invalidated = false;
    bucket[key] = std::move(entry);
    return SecureStorageResult<void>::Success();
  }

  SecureStorageResult<std::optional<SecretBytes>> Read(const std::string& scope, const std::string& key,
                                                       const ReadOptions& options) {
    UserVerification required_verification = UserVerification::None;
    {
      std::scoped_lock lock(mutex_);
      if (storage_caps_.availability == StorageAvailability::Unsupported) {
        return detail::Failure<std::optional<SecretBytes>>(ErrorCode::Unsupported,
                                                           "Secure storage is unsupported in this test configuration");
      }
      if (storage_caps_.availability == StorageAvailability::Unavailable) {
        return detail::Failure<std::optional<SecretBytes>>(ErrorCode::ServiceUnavailable,
                                                           "Secure storage service is unavailable");
      }
      if (storage_caps_.availability == StorageAvailability::NotConfigured) {
        return detail::Failure<std::optional<SecretBytes>>(ErrorCode::NotConfigured,
                                                           "Secure storage is not configured");
      }

      const auto scope_it = entries_.find(scope);
      if (scope_it == entries_.end()) {
        if (locked_) {
          return detail::Failure<std::optional<SecretBytes>>(ErrorCode::StorageLocked,
                                                             "Secure storage is currently locked");
        }
        return SecureStorageResult<std::optional<SecretBytes>>::Success(std::nullopt);
      }
      const auto it = scope_it->second.find(key);
      if (it == scope_it->second.end()) {
        if (locked_) {
          return detail::Failure<std::optional<SecretBytes>>(ErrorCode::StorageLocked,
                                                             "Secure storage is currently locked");
        }
        return SecureStorageResult<std::optional<SecretBytes>>::Success(std::nullopt);
      }
      const auto& entry = it->second;
      if (entry.invalidated) {
        return detail::Failure<std::optional<SecretBytes>>(ErrorCode::KeyInvalidated,
                                                           "The key protecting this credential has been invalidated");
      }
      if (locked_ && entry.accessibility != Accessibility::AfterFirstUnlockThisDeviceOnly) {
        return detail::Failure<std::optional<SecretBytes>>(ErrorCode::StorageLocked,
                                                           "Secure storage is currently locked");
      }
      required_verification = entry.verification;
      if (required_verification == UserVerification::None) {
        return SecureStorageResult<std::optional<SecretBytes>>::Success(entry.value.Clone());
      }
    }

    if (!options.prompt) {
      return detail::Failure<std::optional<SecretBytes>>(
          ErrorCode::InvalidArgument, "ReadOptions::prompt is required to read a verification-protected credential");
    }
    if (const auto prompt_ok = detail::ValidateAuthPrompt(*options.prompt); !prompt_ok.Succeeded()) {
      return SecureStorageResult<std::optional<SecretBytes>>::Failure(prompt_ok.Error());
    }
    if (!options_.allow_headless_window && (!options.owner || !options.owner->IsOpen())) {
      return detail::Failure<std::optional<SecretBytes>>(
          ErrorCode::InvalidArgument, "A live WindowHandle is required to present authentication for this credential");
    }

    AuthPolicy auth_policy{
        .mode = (required_verification == UserVerification::BiometryOrDeviceCredential)
                    ? AuthMode::BiometryOrDeviceCredential
                    : AuthMode::BiometryOnly,
    };
    const auto auth = AuthenticateInternal(*options.prompt, auth_policy);
    if (!auth.Succeeded()) {
      return SecureStorageResult<std::optional<SecretBytes>>::Failure(auth.Error());
    }

    std::scoped_lock lock(mutex_);
    const auto scope_it = entries_.find(scope);
    if (scope_it == entries_.end()) {
      return SecureStorageResult<std::optional<SecretBytes>>::Success(std::nullopt);
    }
    const auto it = scope_it->second.find(key);
    if (it == scope_it->second.end()) {
      return SecureStorageResult<std::optional<SecretBytes>>::Success(std::nullopt);
    }
    if (it->second.invalidated) {
      return detail::Failure<std::optional<SecretBytes>>(ErrorCode::KeyInvalidated,
                                                         "The key protecting this credential has been invalidated");
    }
    return SecureStorageResult<std::optional<SecretBytes>>::Success(it->second.value.Clone());
  }

  SecureStorageResult<bool> Contains(const std::string& scope, const std::string& key) const {
    std::scoped_lock lock(mutex_);
    if (storage_caps_.availability == StorageAvailability::Unsupported) {
      return detail::Failure<bool>(ErrorCode::Unsupported, "Secure storage is unsupported in this test configuration");
    }
    const auto scope_it = entries_.find(scope);
    if (scope_it == entries_.end()) return SecureStorageResult<bool>::Success(false);
    return SecureStorageResult<bool>::Success(scope_it->second.find(key) != scope_it->second.end());
  }

  SecureStorageResult<bool> Delete(const std::string& scope, const std::string& key) {
    std::scoped_lock lock(mutex_);
    if (storage_caps_.availability == StorageAvailability::Unsupported) {
      return detail::Failure<bool>(ErrorCode::Unsupported, "Secure storage is unsupported in this test configuration");
    }
    const auto scope_it = entries_.find(scope);
    if (scope_it == entries_.end()) return SecureStorageResult<bool>::Success(false);
    const auto erased = scope_it->second.erase(key) > 0;
    if (scope_it->second.empty()) entries_.erase(scope_it);
    return SecureStorageResult<bool>::Success(erased);
  }

  SecureStorageResult<std::vector<std::string>> ListKeys(const std::string& scope) const {
    std::scoped_lock lock(mutex_);
    if (storage_caps_.availability == StorageAvailability::Unsupported) {
      return detail::Failure<std::vector<std::string>>(ErrorCode::Unsupported,
                                                       "Secure storage is unsupported in this test configuration");
    }
    std::vector<std::string> keys;
    const auto scope_it = entries_.find(scope);
    if (scope_it != entries_.end()) {
      keys.reserve(scope_it->second.size());
      for (const auto& [k, _] : scope_it->second) keys.push_back(k);
    }
    return SecureStorageResult<std::vector<std::string>>::Success(std::move(keys));
  }

  SecureStorageResult<void> Clear(const std::string& scope) {
    std::scoped_lock lock(mutex_);
    if (storage_caps_.availability == StorageAvailability::Unsupported) {
      return detail::Failure<void>(ErrorCode::Unsupported, "Secure storage is unsupported in this test configuration");
    }
    entries_.erase(scope);
    return SecureStorageResult<void>::Success();
  }

  SecureStorageResult<AuthOutcome> Authenticate(const WindowHandle& owner, const AuthPrompt& prompt,
                                                const AuthPolicy& policy) {
    if (!options_.allow_headless_window && !owner.IsOpen()) {
      return detail::Failure<AuthOutcome>(ErrorCode::InvalidArgument, "The originating window is no longer open");
    }
    return AuthenticateInternal(prompt, policy);
  }

private:
  struct Entry {
    SecretBytes value;
    Accessibility accessibility = Accessibility::WhenUnlockedThisDeviceOnly;
    UserVerification verification = UserVerification::None;
    std::uint64_t enrollment_generation = 0;
    bool invalidated = false;
  };

  SecureStorageResult<void> CheckBiometricReadyLocked(bool biometry_only) const {
    switch (biometric_caps_.availability) {
      case BiometricAvailability::Available:
        return SecureStorageResult<void>::Success();
      case BiometricAvailability::NoHardware:
        return detail::Failure<void>(ErrorCode::BiometricUnavailable, "No biometric hardware is available");
      case BiometricAvailability::NotEnrolled:
        if (!biometry_only && passcode_set_ && biometric_caps_.supports_device_credential_fallback) {
          return SecureStorageResult<void>::Success();
        }
        return detail::Failure<void>(ErrorCode::BiometricNotEnrolled, "No biometrics are enrolled on this device");
      case BiometricAvailability::PasscodeNotSet:
        return detail::Failure<void>(ErrorCode::BiometricNotEnrolled, "No device passcode is configured");
      case BiometricAvailability::Disabled:
        return detail::Failure<void>(ErrorCode::PermissionDenied, "Biometric authentication is disabled by policy");
      case BiometricAvailability::Lockout:
        return detail::Failure<void>(ErrorCode::BiometricLockout, "Biometric authentication is locked out");
      case BiometricAvailability::NotConfigured:
        return detail::Failure<void>(ErrorCode::NotConfigured, "Biometric authentication is not configured");
      case BiometricAvailability::Unsupported:
        return detail::Failure<void>(ErrorCode::Unsupported, "Biometric authentication is unsupported");
    }
    return detail::Failure<void>(ErrorCode::PlatformFailure, "Unknown biometric availability");
  }

  SecureStorageResult<AuthOutcome> AuthenticateInternal(const AuthPrompt& prompt, const AuthPolicy& policy) {
    std::function<SecureStorageResult<AuthOutcome>(const AuthPrompt&, const AuthPolicy&)> callback;
    {
      std::scoped_lock lock(mutex_);
      if (policy.mode == AuthMode::BiometryOnly && !biometric_caps_.supports_biometry_only) {
        return detail::Failure<AuthOutcome>(ErrorCode::Unsupported, "BiometryOnly authentication is not supported");
      }
      if (policy.mode == AuthMode::BiometryOrDeviceCredential && !biometric_caps_.supports_device_credential_fallback) {
        return detail::Failure<AuthOutcome>(ErrorCode::Unsupported,
                                            "Device credential fallback authentication is not supported");
      }
      if (const auto ready = CheckBiometricReadyLocked(policy.mode == AuthMode::BiometryOnly); !ready.Succeeded()) {
        return SecureStorageResult<AuthOutcome>::Failure(ready.Error());
      }
      if (next_auth_result_) {
        auto result = std::move(*next_auth_result_);
        next_auth_result_.reset();
        return result;
      }
      callback = options_.on_authenticate;
    }
    if (callback) {
      return callback(prompt, policy);
    }
    return SecureStorageResult<AuthOutcome>::Success(AuthOutcome{.method = AuthMethod::Biometry});
  }

  InMemoryTestOptions options_;
  mutable std::mutex mutex_;
  StorageCapabilities storage_caps_;
  BiometricCapabilities biometric_caps_;
  bool locked_ = false;
  bool passcode_set_ = true;
  std::uint64_t enrollment_generation_ = 0;
  std::optional<SecureStorageResult<AuthOutcome>> next_auth_result_;
  std::map<std::string, std::map<std::string, Entry>> entries_;
};

class InMemoryTestBackend final : public detail::Backend {
public:
  explicit InMemoryTestBackend(std::shared_ptr<InMemoryTestController> controller)
      : controller_(std::move(controller)) {}

  Task<SecureStorageResult<StorageCapabilities>> QueryStorageCapabilitiesAsync() override {
    co_return SecureStorageResult<StorageCapabilities>::Success(controller_->GetStorageCapabilities());
  }

  Task<SecureStorageResult<void>> WriteAsync(std::string scope, std::string key, SecretBytes value,
                                             WriteOptions options) override {
    co_return controller_->Write(scope, key, std::move(value), options);
  }

  Task<SecureStorageResult<std::optional<SecretBytes>>> ReadAsync(std::string scope, std::string key,
                                                                  ReadOptions options) override {
    co_return controller_->Read(scope, key, options);
  }

  Task<SecureStorageResult<bool>> ContainsAsync(std::string scope, std::string key) override {
    co_return controller_->Contains(scope, key);
  }

  Task<SecureStorageResult<bool>> DeleteAsync(std::string scope, std::string key) override {
    co_return controller_->Delete(scope, key);
  }

  Task<SecureStorageResult<std::vector<std::string>>> ListKeysAsync(std::string scope) override {
    co_return controller_->ListKeys(scope);
  }

  Task<SecureStorageResult<void>> ClearAsync(std::string scope) override {
    co_return controller_->Clear(scope);
  }

  Task<SecureStorageResult<BiometricCapabilities>> QueryBiometricCapabilitiesAsync() override {
    co_return SecureStorageResult<BiometricCapabilities>::Success(controller_->GetBiometricCapabilities());
  }

  Task<SecureStorageResult<AuthOutcome>> AuthenticateAsync(WindowHandle owner, AuthPrompt prompt,
                                                           AuthPolicy policy) override {
    co_return controller_->Authenticate(owner, prompt, policy);
  }

private:
  std::shared_ptr<InMemoryTestController> controller_;
};

inline void InstallInMemory(ApplicationContext& context, InMemoryTestOptions options = {}) {
  auto controller = std::make_shared<InMemoryTestController>(std::move(options));
  auto backend = std::make_shared<InMemoryTestBackend>(controller);
  detail::Access::InstallBackend(context, std::move(backend));
  context.Provide(std::move(controller));
}

inline ApplicationHook MakeInMemoryHook(InMemoryTestOptions options = {}) {
  return [options = std::move(options)](ApplicationContext& context) { InstallInMemory(context, options); };
}

} // namespace huxerui::securestorage::testing
