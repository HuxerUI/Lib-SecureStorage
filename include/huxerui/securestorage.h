#pragma once

/// @file
/// @brief Cross-platform secure credential storage and biometric authentication for HuxerUI.
///
/// Include <huxerui/securestorage.h> and link HuxerUI::SecureStorage, or `import SecureStorage;` with mcpp.
/// Register `securestorage::Install` (or `MakeInstallHook(options)`) once in `AppOptions::application_hooks`, then
/// acquire `SecureStorage` and `Biometrics` independently with `UseService<T>()`.
///
/// Create and await Tasks on the application thread inside a HuxerUI `TaskScope`. Every asynchronous operation is lazy
/// and starts when its Task runs. Blocking OS credential store operations run off the UI thread and resume on the
/// application thread. Canceling the owning Task requests platform cancellation when supported and suppresses result
/// delivery; writes or deletes already accepted by the operating system may still take effect.
///
/// Security policies are enforced strictly without silent downgrade. If a platform or device cannot satisfy a
/// requested Accessibility or UserVerification policy, operations return an explicit error (typically
/// `ErrorCode::Unsupported`, `ErrorCode::NotConfigured`, or a biometric availability error). On Web (Emscripten),
/// both services fail closed with `ErrorCode::Unsupported` rather than falling back to plaintext browser storage.

#include <cstddef>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <huxerui/app.h>
#include <huxerui/data.h>
#include <huxerui/task.h>
#include <huxerui/window.h>

namespace huxerui::securestorage {

/// Portable maximum payload size accepted by SecureStorage::WriteAsync() across all backends (64 KiB).
inline constexpr std::size_t kMaxValueBytes = 64 * 1024;

namespace detail {
class Service;
class InMemoryControl;
} // namespace detail

/// @brief Move-only buffer for sensitive byte payloads that securely wipes its memory on destruction.
///
/// SecretBytes disables implicit copying to reduce accidental secret duplication in memory or logs. Destruction,
/// Clear(), and move-assignment overwrite the backing bytes with zeros using a compiler-barrier wipe before releasing
/// storage.
class SecretBytes final {
public:
  SecretBytes() noexcept = default;
  ~SecretBytes();

  SecretBytes(const SecretBytes&) = delete;
  SecretBytes& operator=(const SecretBytes&) = delete;
  SecretBytes(SecretBytes&& other) noexcept;
  SecretBytes& operator=(SecretBytes&& other) noexcept;

  /// Copies a borrowed byte span into a newly owned SecretBytes buffer.
  static SecretBytes FromBytes(std::span<const std::byte> bytes);

  /// Copies UTF-8 text into a newly owned SecretBytes buffer without a trailing null terminator.
  static SecretBytes FromUtf8(std::string_view utf8);

  /// Takes ownership of an existing Bytes buffer and leaves the source empty.
  static SecretBytes Take(Bytes&& bytes) noexcept;

  /// Creates an explicit copy when callers intentionally need a second owned instance.
  SecretBytes Clone() const;

  /// Borrows the raw secret bytes without copying.
  std::span<const std::byte> AsBytes() const noexcept;

  /// Borrows the stored bytes as a UTF-8 string view without allocating a std::string copy.
  std::string_view AsUtf8View() const noexcept;

  /// Returns the number of stored bytes.
  std::size_t Size() const noexcept;

  /// Returns true when no bytes are stored.
  bool Empty() const noexcept;

  /// Securely wipes the stored bytes and releases the buffer.
  void Clear() noexcept;

private:
  explicit SecretBytes(Bytes&& bytes) noexcept;
  Bytes data_;
};

/// @brief Portable failure categories for secure storage and biometric operations.
enum class ErrorCode {
  /// The platform, OS version, or requested security policy/option is not supported.
  Unsupported,
  /// A required platform entitlement, signing configuration, privacy usage description, or host Activity is missing.
  NotConfigured,
  /// The OS credential store daemon or service is unavailable (for example, no Linux Secret Service running).
  ServiceUnavailable,
  /// The device or system keyring is currently locked and cannot fulfill the request.
  StorageLocked,
  /// A key, scope, prompt, option, or payload size is invalid.
  InvalidArgument,
  /// An entry already exists for the key and WriteOptions::overwrite was false.
  AlreadyExists,
  /// Access to the credential store or biometric capability was denied by the user or system policy.
  PermissionDenied,
  /// No usable biometric hardware is present or the biometric subsystem is currently unavailable.
  BiometricUnavailable,
  /// Biometric hardware is present, but no biometrics (or required device passcode) are enrolled.
  BiometricNotEnrolled,
  /// Biometric authentication is temporarily or permanently locked out after failed attempts.
  BiometricLockout,
  /// The user dismissed or canceled the system authentication prompt.
  UserCanceled,
  /// Biometric or device-credential verification did not succeed.
  AuthenticationFailed,
  /// The stored secret can no longer be decrypted (for example, biometrics changed under BiometryCurrentSet
  /// or the device passcode was removed under WhenPasscodeSetThisDeviceOnly).
  KeyInvalidated,
  /// Stored ciphertext or authenticated metadata failed integrity verification.
  DataCorrupted,
  /// Another interactive authentication prompt is already active.
  Busy,
  /// The owning HuxerUI application runtime has shut down.
  Closed,
  /// An unclassified operating-system error occurred.
  PlatformFailure,
};

/// @brief Operational failure carrying a portable category and non-secret diagnostic text.
struct SecureStorageError {
  /// Stable category for programmatic error handling.
  ErrorCode code = ErrorCode::PlatformFailure;
  /// Human-readable diagnostic detail. Guaranteed never to contain stored secret payloads.
  std::string message;
};

/// @brief Owned result carrying a value or a SecureStorageError.
///
/// Check Succeeded() before accessing Value() or Error(). Use std::move(result).Value() to take ownership of
/// move-only payloads such as SecretBytes or std::optional<SecretBytes>.
template <class T> using SecureStorageResult = Result<T, SecureStorageError>;

/// @brief Device-lock accessibility and backup policy for a stored secret.
///
/// All policies are device-local (excluded from cloud or cross-device backups) for predictable security.
enum class Accessibility {
  /// Default: accessible only while the device is unlocked; excluded from backups.
  WhenUnlockedThisDeviceOnly,
  /// Accessible after first unlock since boot (suitable for background tasks); excluded from backups.
  AfterFirstUnlockThisDeviceOnly,
  /// Requires a device passcode/PIN; permanently invalidated if the passcode is removed; excluded from backups.
  WhenPasscodeSetThisDeviceOnly,
};

/// @brief User-presence verification required when reading a stored secret.
///
/// Enforced strictly without silent downgrade: writing with an unsupported verification level returns Unsupported.
enum class UserVerification {
  /// No interactive prompt; relies on OS user-session and credential-store isolation.
  None,
  /// Requires biometric verification or OS device-credential fallback (passcode / PIN / login password).
  BiometryOrDeviceCredential,
  /// Requires biometric verification only without passcode/PIN fallback.
  BiometryOnly,
  /// Requires biometric verification only and invalidates the entry if enrolled biometrics change.
  BiometryCurrentSet,
};

/// @brief Cryptographic binding strength between biometric verification and secret decryption.
enum class BiometricBindingStrength {
  /// Biometric-gated credential storage is not supported on this backend.
  None,
  /// OS verifies user presence before the process decrypts the secret (for example, Windows Hello + DPAPI).
  ApplicationGated,
  /// Hardware/TEE/Keychain daemon enforces biometric authentication before releasing key material.
  HardwareBacked,
};

/// @brief System prompt text presented during interactive biometric or device-credential authentication.
struct AuthPrompt {
  /// Primary dialog title (shown on Android and Windows; optional on Apple platforms).
  std::string title;
  /// Optional secondary heading (shown on Android).
  std::string subtitle;
  /// Non-empty UTF-8 explanation of why authentication is requested. Required on all platforms.
  std::string reason;
  /// Optional negative/cancel button label for BiometryOnly prompts. Empty uses a platform default.
  std::string cancel_label;
  /// On Android, hints whether passive biometrics (such as Face Unlock) require explicit user confirmation.
  bool require_confirmation = false;
};

/// @brief Policy and overwrite options for SecureStorage::WriteAsync().
struct WriteOptions {
  /// Device-lock accessibility and backup exclusion policy.
  Accessibility accessibility = Accessibility::WhenUnlockedThisDeviceOnly;
  /// User verification required to read this entry back.
  UserVerification verification = UserVerification::None;
  /// When false, writing to an existing key fails with ErrorCode::AlreadyExists.
  bool overwrite = true;
};

/// @brief Optional presentation context for SecureStorage::ReadAsync().
struct ReadOptions {
  /// Originating window used to anchor a system authentication dialog when reading a verification-protected entry.
  std::optional<WindowHandle> owner;
  /// Prompt shown if the entry requires user verification.
  std::optional<AuthPrompt> prompt;
};

/// @brief High-level availability of the platform secure storage backend.
enum class StorageAvailability {
  Available,     ///< Backend is ready for operations.
  Locked,        ///< Backend exists but the keyring/vault is currently locked.
  Unavailable,   ///< Backend is implemented for this OS, but the runtime service/daemon is unavailable.
  NotConfigured, ///< Required platform configuration or signing entitlement is missing.
  Unsupported,   ///< This platform provides no OS-backed secure storage (for example, Web).
};

/// @brief Informational identifier of the active storage backend.
///
/// Use capability fields rather than switching application logic on backend kind.
enum class StorageBackendKind {
  Unsupported,
  AppleKeychain,               ///< macOS login Keychain without Data Protection Keychain entitlement.
  AppleDataProtectionKeychain, ///< iOS Keychain or signed macOS Data Protection Keychain.
  WindowsDpapi,                ///< Windows DPAPI-sealed per-application vault.
  AndroidKeystore,             ///< Android Keystore (TEE/StrongBox) + AEAD-encrypted private vault.
  LinuxSecretService,          ///< Freedesktop Secret Service (libsecret / D-Bus).
  InMemoryTest,                ///< Explicit in-memory backend created for unit testing.
};

/// @brief Capability snapshot returned by SecureStorage::QueryCapabilitiesAsync().
struct StorageCapabilities {
  StorageAvailability availability = StorageAvailability::Unsupported;
  StorageBackendKind backend = StorageBackendKind::Unsupported;
  /// True if key material is backed by secure hardware (Secure Enclave / StrongBox / TEE), when determinable.
  std::optional<bool> hardware_backed;
  /// Maximum payload size accepted by WriteAsync() in bytes (0 when unsupported).
  std::size_t max_value_bytes = 0;
  /// Accessibility policies supported by the active backend.
  std::vector<Accessibility> supported_accessibilities;
  /// UserVerification policies supported by the active backend.
  std::vector<UserVerification> supported_verifications;
  /// Strength of biometric binding to stored secrets.
  BiometricBindingStrength biometric_binding = BiometricBindingStrength::None;
  /// True if ListKeysAsync() can enumerate keys in a scope without decrypting values.
  bool can_list_keys = false;
};

/// @brief High-level availability of local biometric authentication.
enum class BiometricAvailability {
  Available,      ///< Biometric hardware is present and enrolled.
  NoHardware,     ///< The device has no biometric hardware.
  NotEnrolled,    ///< Biometric hardware exists, but no biometrics are enrolled.
  PasscodeNotSet, ///< No device passcode or PIN is configured.
  Disabled,       ///< Biometrics are disabled by system or enterprise policy.
  Lockout,        ///< Biometrics are currently locked out due to failed attempts.
  NotConfigured,  ///< Required platform declaration is missing (for example, NSFaceIDUsageDescription on iOS).
  Unsupported,    ///< This platform has no local biometric authentication backend.
};

/// @brief Biometric modality reported by the platform, when known before authentication.
enum class BiometricKind {
  Fingerprint,
  Face,
  Iris,
  Unknown,
};

/// @brief Capability snapshot returned by Biometrics::QueryCapabilitiesAsync().
struct BiometricCapabilities {
  BiometricAvailability availability = BiometricAvailability::Unsupported;
  std::vector<BiometricKind> kinds;
  bool supports_biometry_only = false;
  bool supports_device_credential_fallback = false;
  bool supports_enrollment_invalidation = false;
  BiometricBindingStrength key_binding = BiometricBindingStrength::None;
};

/// @brief Mode for standalone local user authentication via Biometrics::AuthenticateAsync().
enum class AuthMode {
  BiometryOrDeviceCredential,
  BiometryOnly,
};

/// @brief Policy for Biometrics::AuthenticateAsync().
struct AuthPolicy {
  AuthMode mode = AuthMode::BiometryOrDeviceCredential;
};

/// @brief Authentication method reported upon successful verification, when disclosed by the OS.
enum class AuthMethod {
  Biometry,
  DeviceCredential,
  Unknown,
};

/// @brief Outcome of a successful Biometrics::AuthenticateAsync() call.
struct AuthOutcome {
  AuthMethod method = AuthMethod::Unknown;
};

/// @brief Optional installation configuration supplied to InstallWithOptions() or MakeInstallHook().
struct InstallOptions {
  /// Optional logical service identifier used to partition entries in OS vaults.
  /// When empty, the backend derives a stable identifier from the application package/bundle/executable identity.
  std::string service_name;
  /// Optional Apple Keychain Sharing access group (kSecAttrAccessGroup).
  /// Ignored on non-Apple platforms; on iOS/macOS requires a matching keychain-access-groups entitlement.
  std::optional<std::string> keychain_access_group;
};

/// @brief Application service for storing and retrieving small sensitive secrets in OS-backed secure storage.
///
/// Acquire through `UseService<SecureStorage>()`. Call and await methods on the application thread inside a
/// `TaskScope`. Use `WithScope()` to partition keys cleanly across subsystems.
class SecureStorage final {
public:
  /// Queries storage availability, supported policies, and limits without triggering interactive UI.
  Task<SecureStorageResult<StorageCapabilities>> QueryCapabilitiesAsync() const;

  /// Returns a lightweight handle scoped to the specified logical namespace (for example, "auth" or "agentkit").
  /// ListKeysAsync() and ClearAsync() operate exclusively within the handle's scope. Empty selects the default scope.
  SecureStorage WithScope(std::string scope) const;

  /// Writes or replaces a secret under `key` in the current scope.
  /// Enforces Accessibility and UserVerification strictly without silent downgrade.
  Task<SecureStorageResult<void>> WriteAsync(std::string key, SecretBytes value, WriteOptions options = {}) const;

  /// Reads a secret under `key` in the current scope.
  /// Returns a successful empty optional when the key does not exist, separating absence from storage/auth failures.
  Task<SecureStorageResult<std::optional<SecretBytes>>> ReadAsync(std::string key, ReadOptions options = {}) const;

  /// Checks whether an entry exists under `key` in the current scope without decrypting or prompting for biometrics.
  Task<SecureStorageResult<bool>> ContainsAsync(std::string key) const;

  /// Deletes the entry under `key` in the current scope without prompting for biometrics.
  /// Returns true if an entry existed and was deleted, or false if the key was already absent.
  Task<SecureStorageResult<bool>> DeleteAsync(std::string key) const;

  /// Lists all keys present in the current scope without decrypting values or triggering biometric prompts.
  Task<SecureStorageResult<std::vector<std::string>>> ListKeysAsync() const;

  /// Removes all entries in the current scope without affecting other scopes.
  Task<SecureStorageResult<void>> ClearAsync() const;

private:
  SecureStorage(std::weak_ptr<detail::Service> service, std::string scope);
  std::weak_ptr<detail::Service> service_;
  std::string scope_;
  friend void InstallWithOptions(ApplicationContext& context, InstallOptions options);
  friend void InstallInMemoryForTesting(ApplicationContext& context, struct InMemoryTestOptions options);
  friend struct InMemoryTestFixture CreateInMemoryForTesting(struct InMemoryTestOptions options);
};

/// @brief Application service for standalone local biometric and device-credential authentication.
///
/// Acquire through `UseService<Biometrics>()`. Call and await methods on the application thread inside a `TaskScope`.
class Biometrics final {
public:
  /// Queries current biometric hardware and enrollment capabilities without presenting UI.
  Task<SecureStorageResult<BiometricCapabilities>> QueryCapabilitiesAsync() const;

  /// Presents the operating system's biometric or device-credential authentication prompt anchored to `owner`.
  /// Only one interactive authentication prompt may be active at a time; overlapping calls return ErrorCode::Busy.
  Task<SecureStorageResult<AuthOutcome>> AuthenticateAsync(WindowHandle owner, AuthPrompt prompt,
                                                           AuthPolicy policy = {}) const;

private:
  explicit Biometrics(std::weak_ptr<detail::Service> service);
  std::weak_ptr<detail::Service> service_;
  friend void InstallWithOptions(ApplicationContext& context, InstallOptions options);
  friend void InstallInMemoryForTesting(ApplicationContext& context, struct InMemoryTestOptions options);
  friend struct InMemoryTestFixture CreateInMemoryForTesting(struct InMemoryTestOptions options);
};

/// @brief Installs SecureStorage and Biometrics with default options.
/// @pre Register once in AppOptions::application_hooks.
void Install(ApplicationContext& context);

/// @brief Installs SecureStorage and Biometrics with explicit options inside an application hook.
void InstallWithOptions(ApplicationContext& context, InstallOptions options);

/// @brief Returns an ApplicationHook that installs SecureStorage and Biometrics with the given options.
ApplicationHook MakeInstallHook(InstallOptions options);

// ============================================================================
// Testing Support (Explicit Opt-In In-Memory Backend)
// ============================================================================

/// @brief Configuration for the explicit in-memory test backend.
struct InMemoryTestOptions {
  /// Optional override for reported storage capabilities. Leave empty for full-featured test defaults.
  std::optional<StorageCapabilities> storage_capabilities;
  /// Optional override for reported biometric capabilities. Leave empty for Available test defaults.
  std::optional<BiometricCapabilities> biometric_capabilities;
  /// Optional custom authentication handler invoked on Biometrics::AuthenticateAsync() and biometric-gated reads.
  /// When empty, simulated authentication succeeds with AuthMethod::Biometry unless overridden via InMemoryTestHandle.
  std::function<SecureStorageResult<AuthOutcome>(const AuthPrompt&, const AuthPolicy&)> on_authenticate;
  /// When true, skips requiring a live native WindowHandle for interactive reads/auth in headless unit tests.
  bool allow_headless_window = true;
};

/// @brief Controller for simulating OS security state transitions in unit tests.
class InMemoryTestHandle final {
public:
  InMemoryTestHandle() = default;

  /// Simulates locking or unlocking the device/keyring (causes StorageLocked on protected accesses).
  void SetLocked(bool locked) const;

  /// Simulates adding or removing enrolled biometrics (invalidates BiometryCurrentSet entries -> KeyInvalidated).
  void SimulateBiometricEnrollmentChange() const;

  /// Simulates removing the device passcode (invalidates WhenPasscodeSetThisDeviceOnly entries -> KeyInvalidated).
  void SimulatePasscodeRemoved() const;

  /// Forces the next simulated authentication attempt to resolve with `result`.
  void SetNextAuthResult(SecureStorageResult<AuthOutcome> result) const;

  /// Clears any forced next authentication result and restores default success behavior.
  void ClearNextAuthResult() const;

  /// Updates the simulated biometric availability snapshot.
  void SetBiometricAvailability(BiometricAvailability availability) const;

private:
  explicit InMemoryTestHandle(std::shared_ptr<detail::InMemoryControl> control);
  std::shared_ptr<detail::InMemoryControl> control_;
  friend struct InMemoryTestFixture CreateInMemoryForTesting(InMemoryTestOptions options);
  friend void InstallInMemoryForTesting(ApplicationContext& context, InMemoryTestOptions options);
};

/// @brief Standalone fixture owning an isolated in-memory SecureStorage, Biometrics, and test controller.
struct InMemoryTestFixture {
  /// Keeps the backing in-memory service alive for the lifetime of the fixture.
  std::shared_ptr<detail::Service> lifetime;
  SecureStorage storage;
  Biometrics biometrics;
  InMemoryTestHandle control;
};

/// @brief Creates an isolated in-memory SecureStorage + Biometrics pair for unit testing without touching OS keychains.
InMemoryTestFixture CreateInMemoryForTesting(InMemoryTestOptions options = {});

/// @brief Installs the in-memory testing backend into a HuxerUI ApplicationContext (for example, under UiTest).
void InstallInMemoryForTesting(ApplicationContext& context, InMemoryTestOptions options = {});

/// @brief Returns an ApplicationHook that installs the in-memory testing backend.
ApplicationHook MakeInMemoryTestHook(InMemoryTestOptions options = {});

} // namespace huxerui::securestorage
