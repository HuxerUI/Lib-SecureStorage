#include "securestorage_internal.h"

#include <atomic>
#include <cstring>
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

namespace {

struct ServiceLifetime {
  std::shared_ptr<Service> service;
};

} // namespace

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
      if (c == 0xE0 && c1 < 0xA0) return false;
      if (c == 0xED && c1 >= 0xA0) return false;
      i += 3;
      continue;
    }
    if (c >= 0xF0 && c <= 0xF4) {
      if (i + 3 >= len) return false;
      const unsigned char c1 = bytes[i + 1];
      const unsigned char c2 = bytes[i + 2];
      const unsigned char c3 = bytes[i + 3];
      if ((c1 & 0xC0) != 0x80 || (c2 & 0xC0) != 0x80 || (c3 & 0xC0) != 0x80) return false;
      if (c == 0xF0 && c1 < 0x90) return false;
      if (c == 0xF4 && c1 >= 0x90) return false;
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

void Access::InstallBackend(ApplicationContext& context, std::shared_ptr<Backend> backend) {
  backend->Register(context);
  auto service = std::make_shared<Service>(std::move(backend));
  context.Provide(std::make_shared<ServiceLifetime>(ServiceLifetime{service}));
  context.Provide(std::shared_ptr<SecureStorage>(new SecureStorage(service, {})));
  context.Provide(std::shared_ptr<Biometrics>(new Biometrics(service)));
}

} // namespace detail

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

void Install(ApplicationContext& context) {
  InstallWithOptions(context, {});
}

void InstallWithOptions(ApplicationContext& context, InstallOptions options) {
  if (const auto ok = detail::ValidateInstallOptions(options); !ok.Succeeded()) {
    throw std::invalid_argument(ok.Error().message);
  }
  detail::Access::InstallBackend(context, detail::CreatePlatformBackend(std::move(options)));
}

ApplicationHook MakeInstallHook(InstallOptions options) {
  return [options = std::move(options)](ApplicationContext& context) { InstallWithOptions(context, options); };
}

} // namespace huxerui::securestorage
