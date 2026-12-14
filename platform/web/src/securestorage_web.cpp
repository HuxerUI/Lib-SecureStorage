#include "../../../src/securestorage_internal.h"

namespace huxerui::securestorage::detail {
namespace {

constexpr const char* kWebStorageUnsupportedMessage =
    "OS-backed secure credential storage is unavailable in web browsers. Lib-SecureStorage fails closed rather than "
    "falling back to plaintext browser storage; use server-issued HttpOnly cookies or ephemeral in-memory state.";

constexpr const char* kWebBiometricsUnsupportedMessage =
    "Local biometric authentication is unsupported on Web. WebAuthn requires a remote relying-party protocol rather "
    "than local device-owner verification.";

class WebBackend final : public Backend {
public:
  Task<SecureStorageResult<StorageCapabilities>> QueryStorageCapabilitiesAsync() override {
    co_return SecureStorageResult<StorageCapabilities>::Success(StorageCapabilities{
        .availability = StorageAvailability::Unsupported,
        .backend = StorageBackendKind::Unsupported,
        .hardware_backed = std::nullopt,
        .max_value_bytes = 0,
        .supported_accessibilities = {},
        .supported_verifications = {},
        .biometric_binding = BiometricBindingStrength::None,
        .can_list_keys = false,
    });
  }

  Task<SecureStorageResult<void>> WriteAsync(std::string, std::string, SecretBytes, WriteOptions) override {
    co_return Failure<void>(ErrorCode::Unsupported, kWebStorageUnsupportedMessage);
  }

  Task<SecureStorageResult<std::optional<SecretBytes>>> ReadAsync(std::string, std::string, ReadOptions) override {
    co_return Failure<std::optional<SecretBytes>>(ErrorCode::Unsupported, kWebStorageUnsupportedMessage);
  }

  Task<SecureStorageResult<bool>> ContainsAsync(std::string, std::string) override {
    co_return Failure<bool>(ErrorCode::Unsupported, kWebStorageUnsupportedMessage);
  }

  Task<SecureStorageResult<bool>> DeleteAsync(std::string, std::string) override {
    co_return Failure<bool>(ErrorCode::Unsupported, kWebStorageUnsupportedMessage);
  }

  Task<SecureStorageResult<std::vector<std::string>>> ListKeysAsync(std::string) override {
    co_return Failure<std::vector<std::string>>(ErrorCode::Unsupported, kWebStorageUnsupportedMessage);
  }

  Task<SecureStorageResult<void>> ClearAsync(std::string) override {
    co_return Failure<void>(ErrorCode::Unsupported, kWebStorageUnsupportedMessage);
  }

  Task<SecureStorageResult<BiometricCapabilities>> QueryBiometricCapabilitiesAsync() override {
    co_return SecureStorageResult<BiometricCapabilities>::Success(BiometricCapabilities{
        .availability = BiometricAvailability::Unsupported,
        .kinds = {},
        .supports_biometry_only = false,
        .supports_device_credential_fallback = false,
        .supports_enrollment_invalidation = false,
        .key_binding = BiometricBindingStrength::None,
    });
  }

  Task<SecureStorageResult<AuthOutcome>> AuthenticateAsync(WindowHandle, AuthPrompt, AuthPolicy) override {
    co_return Failure<AuthOutcome>(ErrorCode::Unsupported, kWebBiometricsUnsupportedMessage);
  }
};

} // namespace

std::shared_ptr<Backend> CreatePlatformBackend(InstallOptions) {
  return std::make_shared<WebBackend>();
}

} // namespace huxerui::securestorage::detail
