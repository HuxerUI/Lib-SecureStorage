#pragma once

#include <huxerui/securestorage.h>

#include <atomic>
#include <cstddef>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace huxerui::securestorage::detail {

constexpr std::size_t kMaxKeyBytes = 256;
constexpr std::size_t kMaxScopeBytes = 128;
constexpr std::size_t kMaxServiceNameBytes = 128;

/// Overwrites memory with zeros using a compiler-barrier wipe.
void SecureZeroBuffer(void* data, std::size_t size) noexcept;

/// Validates strict RFC 3629 UTF-8 without embedded null bytes.
bool IsValidUtf8NoNull(std::string_view text) noexcept;

template <class T>
SecureStorageResult<T> Failure(ErrorCode code, std::string message) {
  return SecureStorageResult<T>::Failure(SecureStorageError{code, std::move(message)});
}

SecureStorageResult<void> ValidateKey(std::string_view key);
SecureStorageResult<void> ValidateScope(std::string_view scope);
SecureStorageResult<void> ValidateWriteOptions(const WriteOptions& options);
SecureStorageResult<void> ValidateAuthPrompt(const AuthPrompt& prompt);
SecureStorageResult<void> ValidateAuthPolicy(const AuthPolicy& policy);
SecureStorageResult<void> ValidateInstallOptions(const InstallOptions& options);

/// Helper to test whether a policy vector contains a specific value.
template <class EnumT>
bool SupportsPolicy(const std::vector<EnumT>& supported, EnumT value) noexcept {
  for (const auto item : supported) {
    if (item == value) return true;
  }
  return false;
}

/// Platform backend interface implemented once per target OS.
class Backend {
public:
  virtual ~Backend() = default;

  /// Optional registration of PlatformModules during Install().
  virtual void Register(ApplicationContext&) {}

  virtual Task<SecureStorageResult<StorageCapabilities>> QueryStorageCapabilitiesAsync() = 0;

  virtual Task<SecureStorageResult<void>> WriteAsync(std::string scope, std::string key, SecretBytes value,
                                                     WriteOptions options) = 0;

  virtual Task<SecureStorageResult<std::optional<SecretBytes>>> ReadAsync(std::string scope, std::string key,
                                                                          ReadOptions options) = 0;

  virtual Task<SecureStorageResult<bool>> ContainsAsync(std::string scope, std::string key) = 0;

  virtual Task<SecureStorageResult<bool>> DeleteAsync(std::string scope, std::string key) = 0;

  virtual Task<SecureStorageResult<std::vector<std::string>>> ListKeysAsync(std::string scope) = 0;

  virtual Task<SecureStorageResult<void>> ClearAsync(std::string scope) = 0;

  virtual Task<SecureStorageResult<BiometricCapabilities>> QueryBiometricCapabilitiesAsync() = 0;

  virtual Task<SecureStorageResult<AuthOutcome>> AuthenticateAsync(WindowHandle owner, AuthPrompt prompt,
                                                                   AuthPolicy policy) = 0;
};

/// Owns the active backend and serializes interactive authentication prompts.
class Service final {
public:
  explicit Service(std::shared_ptr<Backend> backend);

  Backend& GetBackend() noexcept { return *backend_; }
  bool TryBeginInteractiveAuth() noexcept;
  void EndInteractiveAuth() noexcept;

private:
  std::shared_ptr<Backend> backend_;
  std::atomic_bool auth_in_flight_{false};
};

/// RAII guard for Service::TryBeginInteractiveAuth / EndInteractiveAuth.
class InteractiveAuthGuard final {
public:
  explicit InteractiveAuthGuard(std::shared_ptr<Service> service) noexcept : service_(std::move(service)) {}
  ~InteractiveAuthGuard() {
    if (service_) service_->EndInteractiveAuth();
  }
  InteractiveAuthGuard(const InteractiveAuthGuard&) = delete;
  InteractiveAuthGuard& operator=(const InteractiveAuthGuard&) = delete;
  InteractiveAuthGuard(InteractiveAuthGuard&& other) noexcept : service_(std::move(other.service_)) {}
  InteractiveAuthGuard& operator=(InteractiveAuthGuard&& other) noexcept {
    if (this != &other) {
      if (service_) service_->EndInteractiveAuth();
      service_ = std::move(other.service_);
    }
    return *this;
  }

private:
  std::shared_ptr<Service> service_;
};

/// Provided by the active platform translation unit under platform/<os>/src/.
std::shared_ptr<Backend> CreatePlatformBackend(InstallOptions options);

} // namespace huxerui::securestorage::detail
