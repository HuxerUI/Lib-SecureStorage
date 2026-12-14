#include "securestorage_internal.h"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <map>
#include <mutex>
#include <stdexcept>
#include <utility>

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#elif defined(__APPLE__)
#define __STDC_WANT_LIB_EXT1__ 1
#include <cstring>
#elif defined(__linux__) || defined(__ANDROID__)
#include <strings.h>
#endif

namespace huxerui::securestorage {

namespace detail {

void SecureZeroBuffer(void* data, std::size_t size) noexcept {
  if (!data || size == 0) return;
#if defined(_WIN32)
  SecureZeroMemory(data, size);
#elif defined(__APPLE__)
  (void)memset_s(data, size, 0, size);
#else
  volatile unsigned char* ptr = static_cast<volatile unsigned char*>(data);
  for (std::size_t i = 0; i < size; ++i) {
    ptr[i] = 0;
  }
  std::atomic_signal_fence(std::memory_order_seq_cst);
#endif
}

bool IsValidUtf8NoNull(std::string_view text) noexcept {
  const auto* bytes = reinterpret_cast<const unsigned char*>(text.data());
  const std::size_t len = text.size();
  std::size_t i = 0;
  while (i < len) {
    const unsigned char c = bytes[i];
    if (c == 0x00) return false;
    if (c <= 0x7F) {
      ++i;
      continue;
    }
    if (c >= 0xC2 && c <= 0xDF) {
      if (i + 1 >= len || (bytes[i + 1] & 0xC0) != 0x80) return false;
      i += 2;
      continue;
    }
    if (c >= 0xE0 && c <= 0xEF) {
      if (i + 2 >= len) return false;
      const unsigned char c1 = bytes[i + 1];
      const unsigned char c2 = bytes[i + 2];
      if ((c1 & 0xC0) != 0x80 || (c2 & 0xC0) != 0x80) return false;
      if (c == 0xE0 && c1 < 0xA0) return false; // overlong
      if (c == 0xED && c1 >= 0xA0) return false; // UTF-16 surrogates
      i += 3;
      continue;
    }
    if (c >= 0xF0 && c <= 0xF4) {
      if (i + 3 >= len) return false;
      const unsigned char c1 = bytes[i + 1];
      const unsigned char c2 = bytes[i + 2];
      const unsigned char c3 = bytes[i + 3];
      if ((c1 & 0xC0) != 0x80 || (c2 & 0xC0) != 0x80 || (c3 & 0xC0) != 0x80) return false;
      if (c == 0xF0 && c1 < 0x90) return false; // overlong
      if (c == 0xF4 && c1 >= 0x90) return false; // > U+10FFFF
      i += 4;
      continue;
    }
    return false;
  }
  return true;
}

SecureStorageResult<void> ValidateKey(std::string_view key) {
  if (key.empty()) {
    return Failure<void>(ErrorCode::InvalidArgument, "Credential key must not be empty");
  }
  if (key.size() > kMaxKeyBytes) {
    return Failure<void>(ErrorCode::InvalidArgument, "Credential key exceeds the 256-byte limit");
  }
  if (!IsValidUtf8NoNull(key)) {
    return Failure<void>(ErrorCode::InvalidArgument, "Credential key must be valid UTF-8 without null characters");
  }
  return SecureStorageResult<void>::Success();
}

SecureStorageResult<void> ValidateScope(std::string_view scope) {
  if (scope.size() > kMaxScopeBytes) {
    return Failure<void>(ErrorCode::InvalidArgument, "Storage scope exceeds the 128-byte limit");
  }
  if (!IsValidUtf8NoNull(scope)) {
    return Failure<void>(ErrorCode::InvalidArgument, "Storage scope must be valid UTF-8 without null characters");
  }
  return SecureStorageResult<void>::Success();
}

SecureStorageResult<void> ValidateWriteOptions(const WriteOptions& options) {
  switch (options.accessibility) {
    case Accessibility::WhenUnlockedThisDeviceOnly:
    case Accessibility::AfterFirstUnlockThisDeviceOnly:
    case Accessibility::WhenPasscodeSetThisDeviceOnly:
      break;
    default:
      return Failure<void>(ErrorCode::InvalidArgument, "Invalid Accessibility value");
  }
  switch (options.verification) {
    case UserVerification::None:
    case UserVerification::BiometryOrDeviceCredential:
    case UserVerification::BiometryOnly:
    case UserVerification::BiometryCurrentSet:
      break;
    default:
      return Failure<void>(ErrorCode::InvalidArgument, "Invalid UserVerification value");
  }
  return SecureStorageResult<void>::Success();
}

SecureStorageResult<void> ValidateAuthPrompt(const AuthPrompt& prompt) {
  if (prompt.reason.empty()) {
    return Failure<void>(ErrorCode::InvalidArgument, "AuthPrompt::reason must not be empty");
  }
  if (!IsValidUtf8NoNull(prompt.title) || !IsValidUtf8NoNull(prompt.subtitle) || !IsValidUtf8NoNull(prompt.reason) ||
      !IsValidUtf8NoNull(prompt.cancel_label)) {
    return Failure<void>(ErrorCode::InvalidArgument,
                         "AuthPrompt strings must be valid UTF-8 without null characters");
  }
  return SecureStorageResult<void>::Success();
}

SecureStorageResult<void> ValidateAuthPolicy(const AuthPolicy& policy) {
  switch (policy.mode) {
    case AuthMode::BiometryOrDeviceCredential:
    case AuthMode::BiometryOnly:
      return SecureStorageResult<void>::Success();
    default:
      return Failure<void>(ErrorCode::InvalidArgument, "Invalid AuthMode value");
  }
}

SecureStorageResult<void> ValidateInstallOptions(const InstallOptions& options) {
  if (options.service_name.size() > kMaxServiceNameBytes || !IsValidUtf8NoNull(options.service_name)) {
    return Failure<void>(ErrorCode::InvalidArgument,
                         "InstallOptions::service_name must be valid UTF-8 up to 128 bytes without null characters");
  }
  if (options.keychain_access_group) {
    if (options.keychain_access_group->empty() || !IsValidUtf8NoNull(*options.keychain_access_group)) {
      return Failure<void>(ErrorCode::InvalidArgument,
                           "InstallOptions::keychain_access_group must be non-empty valid UTF-8 without null characters");
    }
  }
  return SecureStorageResult<void>::Success();
}

Service::Service(std::shared_ptr<Backend> backend) : backend_(std::move(backend)) {}

bool Service::TryBeginInteractiveAuth() noexcept {
  bool expected = false;
  return auth_in_flight_.compare_exchange_strong(expected, true, std::memory_order_acq_rel);
}

void Service::EndInteractiveAuth() noexcept {
  auth_in_flight_.store(false, std::memory_order_release);
}

// ============================================================================
// In-Memory Reference Backend for Unit Testing
// ============================================================================

struct InMemoryEntry {
  SecretBytes value;
  Accessibility accessibility = Accessibility::WhenUnlockedThisDeviceOnly;
  UserVerification verification = UserVerification::None;
  std::uint64_t enrollment_generation = 0;
  bool invalidated = false;
};

class InMemoryControl final {
public:
  explicit InMemoryControl(InMemoryTestOptions options)
      : options_(std::move(options)),
        storage_caps_(options_.storage_capabilities.value_or(DefaultStorageCapabilities())),
        biometric_caps_(options_.biometric_capabilities.value_or(DefaultBiometricCapabilities())) {}

  static StorageCapabilities DefaultStorageCapabilities() {
    return StorageCapabilities{
        .availability = StorageAvailability::Available,
        .backend = StorageBackendKind::InMemoryTest,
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
      return Failure<void>(ErrorCode::Unsupported, "Secure storage is unsupported in this test configuration");
    }
    if (storage_caps_.availability == StorageAvailability::Unavailable) {
      return Failure<void>(ErrorCode::ServiceUnavailable, "Secure storage service is unavailable");
    }
    if (storage_caps_.availability == StorageAvailability::NotConfigured) {
      return Failure<void>(ErrorCode::NotConfigured, "Secure storage is not configured");
    }
    if (!SupportsPolicy(storage_caps_.supported_accessibilities, options.accessibility)) {
      return Failure<void>(ErrorCode::Unsupported, "Requested Accessibility policy is not supported");
    }
    if (!SupportsPolicy(storage_caps_.supported_verifications, options.verification)) {
      return Failure<void>(ErrorCode::Unsupported, "Requested UserVerification policy is not supported");
    }
    if (value.Size() > storage_caps_.max_value_bytes) {
      return Failure<void>(ErrorCode::InvalidArgument, "Credential value exceeds storage max_value_bytes");
    }
    if (options.accessibility == Accessibility::WhenPasscodeSetThisDeviceOnly && !passcode_set_) {
      return Failure<void>(ErrorCode::BiometricNotEnrolled,
                           "A device passcode must be configured for WhenPasscodeSetThisDeviceOnly");
    }
    if (options.verification != UserVerification::None) {
      if (const auto err = CheckBiometricReadyLocked(options.verification != UserVerification::BiometryOrDeviceCredential);
          !err.Succeeded()) {
        return err;
      }
    }
    if (locked_ && options.accessibility != Accessibility::AfterFirstUnlockThisDeviceOnly) {
      return Failure<void>(ErrorCode::StorageLocked, "Secure storage is currently locked");
    }

    auto& bucket = entries_[scope];
    if (!options.overwrite && bucket.find(key) != bucket.end()) {
      return Failure<void>(ErrorCode::AlreadyExists, "An entry already exists for this key");
    }

    InMemoryEntry entry;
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
        return Failure<std::optional<SecretBytes>>(ErrorCode::Unsupported,
                                                   "Secure storage is unsupported in this test configuration");
      }
      if (storage_caps_.availability == StorageAvailability::Unavailable) {
        return Failure<std::optional<SecretBytes>>(ErrorCode::ServiceUnavailable,
                                                   "Secure storage service is unavailable");
      }
      if (storage_caps_.availability == StorageAvailability::NotConfigured) {
        return Failure<std::optional<SecretBytes>>(ErrorCode::NotConfigured, "Secure storage is not configured");
      }

      const auto scope_it = entries_.find(scope);
      if (scope_it == entries_.end()) {
        if (locked_) {
          return Failure<std::optional<SecretBytes>>(ErrorCode::StorageLocked, "Secure storage is currently locked");
        }
        return SecureStorageResult<std::optional<SecretBytes>>::Success(std::nullopt);
      }
      const auto it = scope_it->second.find(key);
      if (it == scope_it->second.end()) {
        if (locked_) {
          return Failure<std::optional<SecretBytes>>(ErrorCode::StorageLocked, "Secure storage is currently locked");
        }
        return SecureStorageResult<std::optional<SecretBytes>>::Success(std::nullopt);
      }
      const auto& entry = it->second;
      if (entry.invalidated) {
        return Failure<std::optional<SecretBytes>>(ErrorCode::KeyInvalidated,
                                                   "The key protecting this credential has been invalidated");
      }
      if (locked_ && entry.accessibility != Accessibility::AfterFirstUnlockThisDeviceOnly) {
        return Failure<std::optional<SecretBytes>>(ErrorCode::StorageLocked, "Secure storage is currently locked");
      }
      required_verification = entry.verification;
      if (required_verification == UserVerification::None) {
        return SecureStorageResult<std::optional<SecretBytes>>::Success(entry.value.Clone());
      }
    }

    if (!options.prompt) {
      return Failure<std::optional<SecretBytes>>(
          ErrorCode::InvalidArgument, "ReadOptions::prompt is required to read a verification-protected credential");
    }
    if (const auto prompt_ok = ValidateAuthPrompt(*options.prompt); !prompt_ok.Succeeded()) {
      return SecureStorageResult<std::optional<SecretBytes>>::Failure(prompt_ok.Error());
    }
    if (!options_.allow_headless_window && (!options.owner || !options.owner->IsOpen())) {
      return Failure<std::optional<SecretBytes>>(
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
      return Failure<std::optional<SecretBytes>>(ErrorCode::KeyInvalidated,
                                                 "The key protecting this credential has been invalidated");
    }
    return SecureStorageResult<std::optional<SecretBytes>>::Success(it->second.value.Clone());
  }

  SecureStorageResult<bool> Contains(const std::string& scope, const std::string& key) const {
    std::scoped_lock lock(mutex_);
    if (storage_caps_.availability == StorageAvailability::Unsupported) {
      return Failure<bool>(ErrorCode::Unsupported, "Secure storage is unsupported in this test configuration");
    }
    const auto scope_it = entries_.find(scope);
    if (scope_it == entries_.end()) return SecureStorageResult<bool>::Success(false);
    return SecureStorageResult<bool>::Success(scope_it->second.find(key) != scope_it->second.end());
  }

  SecureStorageResult<bool> Delete(const std::string& scope, const std::string& key) {
    std::scoped_lock lock(mutex_);
    if (storage_caps_.availability == StorageAvailability::Unsupported) {
      return Failure<bool>(ErrorCode::Unsupported, "Secure storage is unsupported in this test configuration");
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
      return Failure<std::vector<std::string>>(ErrorCode::Unsupported,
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
      return Failure<void>(ErrorCode::Unsupported, "Secure storage is unsupported in this test configuration");
    }
    entries_.erase(scope);
    return SecureStorageResult<void>::Success();
  }

  SecureStorageResult<AuthOutcome> Authenticate(const WindowHandle& owner, const AuthPrompt& prompt,
                                                const AuthPolicy& policy) {
    if (!options_.allow_headless_window && !owner.IsOpen()) {
      return Failure<AuthOutcome>(ErrorCode::InvalidArgument, "The originating window is no longer open");
    }
    return AuthenticateInternal(prompt, policy);
  }

private:
  SecureStorageResult<void> CheckBiometricReadyLocked(bool biometry_only) const {
    switch (biometric_caps_.availability) {
      case BiometricAvailability::Available:
        return SecureStorageResult<void>::Success();
      case BiometricAvailability::NoHardware:
        return Failure<void>(ErrorCode::BiometricUnavailable, "No biometric hardware is available");
      case BiometricAvailability::NotEnrolled:
        if (!biometry_only && passcode_set_ && biometric_caps_.supports_device_credential_fallback) {
          return SecureStorageResult<void>::Success();
        }
        return Failure<void>(ErrorCode::BiometricNotEnrolled, "No biometrics are enrolled on this device");
      case BiometricAvailability::PasscodeNotSet:
        return Failure<void>(ErrorCode::BiometricNotEnrolled, "No device passcode is configured");
      case BiometricAvailability::Disabled:
        return Failure<void>(ErrorCode::PermissionDenied, "Biometric authentication is disabled by policy");
      case BiometricAvailability::Lockout:
        return Failure<void>(ErrorCode::BiometricLockout, "Biometric authentication is locked out");
      case BiometricAvailability::NotConfigured:
        return Failure<void>(ErrorCode::NotConfigured, "Biometric authentication is not configured");
      case BiometricAvailability::Unsupported:
        return Failure<void>(ErrorCode::Unsupported, "Biometric authentication is unsupported");
    }
    return Failure<void>(ErrorCode::PlatformFailure, "Unknown biometric availability");
  }

  SecureStorageResult<AuthOutcome> AuthenticateInternal(const AuthPrompt& prompt, const AuthPolicy& policy) {
    std::function<SecureStorageResult<AuthOutcome>(const AuthPrompt&, const AuthPolicy&)> callback;
    {
      std::scoped_lock lock(mutex_);
      if (policy.mode == AuthMode::BiometryOnly && !biometric_caps_.supports_biometry_only) {
        return Failure<AuthOutcome>(ErrorCode::Unsupported, "BiometryOnly authentication is not supported");
      }
      if (policy.mode == AuthMode::BiometryOrDeviceCredential && !biometric_caps_.supports_device_credential_fallback) {
        return Failure<AuthOutcome>(ErrorCode::Unsupported,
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
  std::map<std::string, std::map<std::string, InMemoryEntry>> entries_;
};

class InMemoryBackend final : public Backend {
public:
  explicit InMemoryBackend(std::shared_ptr<InMemoryControl> control) : control_(std::move(control)) {}

  Task<SecureStorageResult<StorageCapabilities>> QueryStorageCapabilitiesAsync() override {
    co_return SecureStorageResult<StorageCapabilities>::Success(control_->GetStorageCapabilities());
  }

  Task<SecureStorageResult<void>> WriteAsync(std::string scope, std::string key, SecretBytes value,
                                             WriteOptions options) override {
    co_return control_->Write(scope, key, std::move(value), options);
  }

  Task<SecureStorageResult<std::optional<SecretBytes>>> ReadAsync(std::string scope, std::string key,
                                                                  ReadOptions options) override {
    co_return control_->Read(scope, key, options);
  }

  Task<SecureStorageResult<bool>> ContainsAsync(std::string scope, std::string key) override {
    co_return control_->Contains(scope, key);
  }

  Task<SecureStorageResult<bool>> DeleteAsync(std::string scope, std::string key) override {
    co_return control_->Delete(scope, key);
  }

  Task<SecureStorageResult<std::vector<std::string>>> ListKeysAsync(std::string scope) override {
    co_return control_->ListKeys(scope);
  }

  Task<SecureStorageResult<void>> ClearAsync(std::string scope) override {
    co_return control_->Clear(scope);
  }

  Task<SecureStorageResult<BiometricCapabilities>> QueryBiometricCapabilitiesAsync() override {
    co_return SecureStorageResult<BiometricCapabilities>::Success(control_->GetBiometricCapabilities());
  }

  Task<SecureStorageResult<AuthOutcome>> AuthenticateAsync(WindowHandle owner, AuthPrompt prompt,
                                                           AuthPolicy policy) override {
    co_return control_->Authenticate(owner, prompt, policy);
  }

private:
  std::shared_ptr<InMemoryControl> control_;
};

} // namespace detail

// ============================================================================
// SecretBytes Implementation
// ============================================================================

SecretBytes::~SecretBytes() {
  Clear();
}

SecretBytes::SecretBytes(Bytes&& bytes) noexcept : data_(std::move(bytes)) {}

SecretBytes::SecretBytes(SecretBytes&& other) noexcept : data_(std::move(other.data_)) {
  other.data_.clear();
}

SecretBytes& SecretBytes::operator=(SecretBytes&& other) noexcept {
  if (this != &other) {
    Clear();
    data_ = std::move(other.data_);
    other.data_.clear();
  }
  return *this;
}

SecretBytes SecretBytes::FromBytes(std::span<const std::byte> bytes) {
  Bytes copy(bytes.begin(), bytes.end());
  return SecretBytes(std::move(copy));
}

SecretBytes SecretBytes::FromUtf8(std::string_view utf8) {
  Bytes copy(utf8.size());
  if (!utf8.empty()) {
    std::memcpy(copy.data(), utf8.data(), utf8.size());
  }
  return SecretBytes(std::move(copy));
}

SecretBytes SecretBytes::Take(Bytes&& bytes) noexcept {
  Bytes owned = std::move(bytes);
  bytes.clear();
  return SecretBytes(std::move(owned));
}

SecretBytes SecretBytes::Clone() const {
  return FromBytes(AsBytes());
}

std::span<const std::byte> SecretBytes::AsBytes() const noexcept {
  return data_;
}

std::string_view SecretBytes::AsUtf8View() const noexcept {
  if (data_.empty()) return {};
  return {reinterpret_cast<const char*>(data_.data()), data_.size()};
}

std::size_t SecretBytes::Size() const noexcept {
  return data_.size();
}

bool SecretBytes::Empty() const noexcept {
  return data_.empty();
}

void SecretBytes::Clear() noexcept {
  if (!data_.empty()) {
    detail::SecureZeroBuffer(data_.data(), data_.size());
    data_.clear();
  }
  data_.shrink_to_fit();
}

// ============================================================================
// SecureStorage Facade Implementation
// ============================================================================

SecureStorage::SecureStorage(std::weak_ptr<detail::Service> service, std::string scope)
    : service_(std::move(service)), scope_(std::move(scope)) {}

SecureStorage SecureStorage::WithScope(std::string scope) const {
  return SecureStorage(service_, std::move(scope));
}

Task<SecureStorageResult<StorageCapabilities>> SecureStorage::QueryCapabilitiesAsync() const {
  const auto service = service_.lock();
  if (!service) {
    co_return detail::Failure<StorageCapabilities>(ErrorCode::Closed, "The SecureStorage service has shut down");
  }
  co_return co_await service->GetBackend().QueryStorageCapabilitiesAsync();
}

Task<SecureStorageResult<void>> SecureStorage::WriteAsync(std::string key, SecretBytes value,
                                                          WriteOptions options) const {
  const auto service = service_.lock();
  if (!service) {
    co_return detail::Failure<void>(ErrorCode::Closed, "The SecureStorage service has shut down");
  }
  if (const auto ok = detail::ValidateScope(scope_); !ok.Succeeded()) co_return ok;
  if (const auto ok = detail::ValidateKey(key); !ok.Succeeded()) co_return ok;
  if (const auto ok = detail::ValidateWriteOptions(options); !ok.Succeeded()) co_return ok;
  if (value.Size() > kMaxValueBytes) {
    co_return detail::Failure<void>(ErrorCode::InvalidArgument,
                                    "Credential value exceeds the 64 KiB maximum payload size");
  }
  co_return co_await service->GetBackend().WriteAsync(scope_, std::move(key), std::move(value), options);
}

Task<SecureStorageResult<std::optional<SecretBytes>>> SecureStorage::ReadAsync(std::string key,
                                                                               ReadOptions options) const {
  const auto service = service_.lock();
  if (!service) {
    co_return detail::Failure<std::optional<SecretBytes>>(ErrorCode::Closed, "The SecureStorage service has shut down");
  }
  if (const auto ok = detail::ValidateScope(scope_); !ok.Succeeded()) {
    co_return SecureStorageResult<std::optional<SecretBytes>>::Failure(ok.Error());
  }
  if (const auto ok = detail::ValidateKey(key); !ok.Succeeded()) {
    co_return SecureStorageResult<std::optional<SecretBytes>>::Failure(ok.Error());
  }
  if (options.prompt) {
    if (const auto ok = detail::ValidateAuthPrompt(*options.prompt); !ok.Succeeded()) {
      co_return SecureStorageResult<std::optional<SecretBytes>>::Failure(ok.Error());
    }
  }
  // If caller supplies a prompt, serialize against any other active interactive authentication prompt.
  std::optional<detail::InteractiveAuthGuard> guard;
  if (options.prompt) {
    if (!service->TryBeginInteractiveAuth()) {
      co_return detail::Failure<std::optional<SecretBytes>>(ErrorCode::Busy,
                                                            "Another authentication prompt is already active");
    }
    guard.emplace(service);
  }
  co_return co_await service->GetBackend().ReadAsync(scope_, std::move(key), std::move(options));
}

Task<SecureStorageResult<bool>> SecureStorage::ContainsAsync(std::string key) const {
  const auto service = service_.lock();
  if (!service) {
    co_return detail::Failure<bool>(ErrorCode::Closed, "The SecureStorage service has shut down");
  }
  if (const auto ok = detail::ValidateScope(scope_); !ok.Succeeded()) {
    co_return SecureStorageResult<bool>::Failure(ok.Error());
  }
  if (const auto ok = detail::ValidateKey(key); !ok.Succeeded()) {
    co_return SecureStorageResult<bool>::Failure(ok.Error());
  }
  co_return co_await service->GetBackend().ContainsAsync(scope_, std::move(key));
}

Task<SecureStorageResult<bool>> SecureStorage::DeleteAsync(std::string key) const {
  const auto service = service_.lock();
  if (!service) {
    co_return detail::Failure<bool>(ErrorCode::Closed, "The SecureStorage service has shut down");
  }
  if (const auto ok = detail::ValidateScope(scope_); !ok.Succeeded()) {
    co_return SecureStorageResult<bool>::Failure(ok.Error());
  }
  if (const auto ok = detail::ValidateKey(key); !ok.Succeeded()) {
    co_return SecureStorageResult<bool>::Failure(ok.Error());
  }
  co_return co_await service->GetBackend().DeleteAsync(scope_, std::move(key));
}

Task<SecureStorageResult<std::vector<std::string>>> SecureStorage::ListKeysAsync() const {
  const auto service = service_.lock();
  if (!service) {
    co_return detail::Failure<std::vector<std::string>>(ErrorCode::Closed, "The SecureStorage service has shut down");
  }
  if (const auto ok = detail::ValidateScope(scope_); !ok.Succeeded()) {
    co_return SecureStorageResult<std::vector<std::string>>::Failure(ok.Error());
  }
  co_return co_await service->GetBackend().ListKeysAsync(scope_);
}

Task<SecureStorageResult<void>> SecureStorage::ClearAsync() const {
  const auto service = service_.lock();
  if (!service) {
    co_return detail::Failure<void>(ErrorCode::Closed, "The SecureStorage service has shut down");
  }
  if (const auto ok = detail::ValidateScope(scope_); !ok.Succeeded()) co_return ok;
  co_return co_await service->GetBackend().ClearAsync(scope_);
}

// ============================================================================
// Biometrics Facade Implementation
// ============================================================================

Biometrics::Biometrics(std::weak_ptr<detail::Service> service) : service_(std::move(service)) {}

Task<SecureStorageResult<BiometricCapabilities>> Biometrics::QueryCapabilitiesAsync() const {
  const auto service = service_.lock();
  if (!service) {
    co_return detail::Failure<BiometricCapabilities>(ErrorCode::Closed, "The Biometrics service has shut down");
  }
  co_return co_await service->GetBackend().QueryBiometricCapabilitiesAsync();
}

Task<SecureStorageResult<AuthOutcome>> Biometrics::AuthenticateAsync(WindowHandle owner, AuthPrompt prompt,
                                                                     AuthPolicy policy) const {
  const auto service = service_.lock();
  if (!service) {
    co_return detail::Failure<AuthOutcome>(ErrorCode::Closed, "The Biometrics service has shut down");
  }
  if (const auto ok = detail::ValidateAuthPrompt(prompt); !ok.Succeeded()) {
    co_return SecureStorageResult<AuthOutcome>::Failure(ok.Error());
  }
  if (const auto ok = detail::ValidateAuthPolicy(policy); !ok.Succeeded()) {
    co_return SecureStorageResult<AuthOutcome>::Failure(ok.Error());
  }
  if (!service->TryBeginInteractiveAuth()) {
    co_return detail::Failure<AuthOutcome>(ErrorCode::Busy, "Another authentication prompt is already active");
  }
  detail::InteractiveAuthGuard guard(service);
  co_return co_await service->GetBackend().AuthenticateAsync(std::move(owner), std::move(prompt), policy);
}

// ============================================================================
// Installation Hooks
// ============================================================================

namespace {

struct ServiceLifetime {
  std::shared_ptr<detail::Service> service;
};

} // namespace

void Install(ApplicationContext& context) {
  InstallWithOptions(context, {});
}

void InstallWithOptions(ApplicationContext& context, InstallOptions options) {
  if (const auto ok = detail::ValidateInstallOptions(options); !ok.Succeeded()) {
    throw std::invalid_argument(ok.Error().message);
  }
  auto backend = detail::CreatePlatformBackend(std::move(options));
  backend->Register(context);
  auto service = std::make_shared<detail::Service>(std::move(backend));
  context.Provide(std::make_shared<ServiceLifetime>(ServiceLifetime{service}));
  context.Provide(std::shared_ptr<SecureStorage>(new SecureStorage(service, {})));
  context.Provide(std::shared_ptr<Biometrics>(new Biometrics(service)));
}

ApplicationHook MakeInstallHook(InstallOptions options) {
  return [options = std::move(options)](ApplicationContext& context) { InstallWithOptions(context, options); };
}

// ============================================================================
// In-Memory Testing Helpers
// ============================================================================

InMemoryTestHandle::InMemoryTestHandle(std::shared_ptr<detail::InMemoryControl> control)
    : control_(std::move(control)) {}

void InMemoryTestHandle::SetLocked(bool locked) const {
  if (control_) control_->SetLocked(locked);
}

void InMemoryTestHandle::SimulateBiometricEnrollmentChange() const {
  if (control_) control_->SimulateBiometricEnrollmentChange();
}

void InMemoryTestHandle::SimulatePasscodeRemoved() const {
  if (control_) control_->SimulatePasscodeRemoved();
}

void InMemoryTestHandle::SetNextAuthResult(SecureStorageResult<AuthOutcome> result) const {
  if (control_) control_->SetNextAuthResult(std::move(result));
}

void InMemoryTestHandle::ClearNextAuthResult() const {
  if (control_) control_->ClearNextAuthResult();
}

void InMemoryTestHandle::SetBiometricAvailability(BiometricAvailability availability) const {
  if (control_) control_->SetBiometricAvailability(availability);
}

InMemoryTestFixture CreateInMemoryForTesting(InMemoryTestOptions options) {
  auto control = std::make_shared<detail::InMemoryControl>(std::move(options));
  auto backend = std::make_shared<detail::InMemoryBackend>(control);
  auto service = std::make_shared<detail::Service>(std::move(backend));
  return InMemoryTestFixture{
      .lifetime = service,
      .storage = SecureStorage(service, {}),
      .biometrics = Biometrics(service),
      .control = InMemoryTestHandle(std::move(control)),
  };
}

void InstallInMemoryForTesting(ApplicationContext& context, InMemoryTestOptions options) {
  auto control = std::make_shared<detail::InMemoryControl>(std::move(options));
  auto backend = std::make_shared<detail::InMemoryBackend>(control);
  auto service = std::make_shared<detail::Service>(std::move(backend));
  context.Provide(std::make_shared<ServiceLifetime>(ServiceLifetime{service}));
  context.Provide(std::make_shared<InMemoryTestHandle>(InMemoryTestHandle(std::move(control))));
  context.Provide(std::shared_ptr<SecureStorage>(new SecureStorage(service, {})));
  context.Provide(std::shared_ptr<Biometrics>(new Biometrics(service)));
}

ApplicationHook MakeInMemoryTestHook(InMemoryTestOptions options) {
  return [options = std::move(options)](ApplicationContext& context) {
    InstallInMemoryForTesting(context, options);
  };
}

} // namespace huxerui::securestorage
