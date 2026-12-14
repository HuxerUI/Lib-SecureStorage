#pragma once

/// @file
/// @brief Cross-platform secure credential storage and local biometric authentication for HuxerUI.
///
/// Include <huxerui/securestorage.h> and link HuxerUI::SecureStorage, or use `import SecureStorage;` with mcpp.
/// Register Install() (or MakeInstallHook()) once in AppOptions::application_hooks, then obtain SecureStorage and
/// Biometrics independently with UseService().
///
/// Create and await Tasks on the application thread inside a HuxerUI TaskScope launched from an event handler or
/// committed Lifecycle setup. Every asynchronous method returns a lazy Task that starts when awaited. Blocking OS
/// credential store calls execute off the UI thread and resume on the application thread. Canceling the owning Task
/// requests platform cancellation where supported and suppresses result delivery; writes or deletes already accepted
/// by the operating system may still take effect.
///
/// Security policies are enforced strictly without silent downgrade. When a platform or device cannot satisfy an
/// explicit Accessibility or UserVerification policy, WriteAsync() returns an error such as ErrorCode::Unsupported,
/// ErrorCode::NotConfigured, or a biometric availability error. On Web (Emscripten), both services fail closed with
/// ErrorCode::Unsupported rather than falling back to plaintext browser storage.

#include <cstddef>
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

/// Portable upper bound in bytes for a single secret payload accepted by SecureStorage::WriteAsync() (64 KiB).
inline constexpr std::size_t kMaxValueBytes = 64 * 1024;

namespace detail {
class Service;
struct Access;
} // namespace detail

/// @brief Move-only owned buffer for sensitive bytes that securely wipes its storage on destruction.
///
/// SecretBytes disables implicit copying to reduce accidental duplication of credentials in memory or diagnostics.
/// Destruction, Clear(), and move-assignment overwrite the backing bytes with zeros using a compiler-barrier wipe
/// before releasing the underlying allocation.
///
/// @code{.cpp}
/// #include <huxerui/securestorage.h>
///
/// using namespace huxerui::securestorage;
///
/// SecretBytes secret = SecretBytes::FromUtf8("tok_live_example");
/// std::string_view borrowed = secret.AsUtf8View();
/// (void)borrowed;
/// secret.Clear();
/// @endcode
class SecretBytes final {
public:
  /// Constructs an empty SecretBytes buffer holding zero bytes.
  SecretBytes() noexcept = default;

  /// Securely wipes the stored bytes and releases memory.
  ~SecretBytes();

  SecretBytes(const SecretBytes&) = delete;
  SecretBytes& operator=(const SecretBytes&) = delete;

  /// @brief Transfers ownership of the secret buffer, leaving `other` empty.
  /// @param other Source secret buffer to move from.
  SecretBytes(SecretBytes&& other) noexcept;

  /// @brief Wipes any currently owned bytes and transfers ownership from `other`.
  /// @param other Source secret buffer to move from.
  /// @return Reference to this buffer.
  SecretBytes& operator=(SecretBytes&& other) noexcept;

  /// @brief Copies a borrowed byte span into a newly owned SecretBytes buffer.
  /// @param bytes Read-only byte sequence to copy; may be empty or contain embedded null bytes.
  /// @return An owned SecretBytes holding a copy of `bytes`.
  static SecretBytes FromBytes(std::span<const std::byte> bytes);

  /// @brief Copies UTF-8 text into a newly owned SecretBytes buffer without a trailing null terminator.
  /// @param utf8 Borrowed UTF-8 string view to copy; may be empty.
  /// @return An owned SecretBytes containing the raw UTF-8 bytes.
  static SecretBytes FromUtf8(std::string_view utf8);

  /// @brief Takes ownership of an existing Bytes vector without copying and leaves the source empty.
  /// @param bytes Rvalue Bytes buffer to adopt.
  /// @return An owned SecretBytes managing the adopted storage.
  static SecretBytes Take(Bytes&& bytes) noexcept;

  /// @brief Explicitly duplicates the stored secret when a second owned copy is intentionally required.
  /// @return A new SecretBytes containing a copy of the current bytes.
  [[nodiscard]] SecretBytes Clone() const;

  /// @brief Borrows the stored bytes as a read-only span without copying.
  /// @return Span valid while this SecretBytes instance remains alive and unmodified.
  [[nodiscard]] std::span<const std::byte> AsBytes() const noexcept;

  /// @brief Borrows the stored bytes as a UTF-8 string view without allocating a std::string copy.
  /// @return String view valid while this SecretBytes instance remains alive and unmodified.
  [[nodiscard]] std::string_view AsUtf8View() const noexcept;

  /// @brief Returns the number of stored bytes.
  /// @return Byte count of the secret payload.
  [[nodiscard]] std::size_t Size() const noexcept;

  /// @brief Reports whether the buffer contains zero bytes.
  /// @return True if empty; false otherwise.
  [[nodiscard]] bool Empty() const noexcept;

  /// @brief Securely overwrites the stored bytes with zeros and releases the buffer.
  void Clear() noexcept;

private:
  explicit SecretBytes(Bytes&& bytes) noexcept;
  Bytes data_;
};

/// @brief Portable failure categories for secure storage and biometric operations.
///
/// Missing keys on SecureStorage::ReadAsync() are represented by a successful empty optional rather than an error
/// code. Task cancellation suppresses result delivery and does not produce an ErrorCode.
enum class ErrorCode {
  /// The platform, OS version, or requested security policy or option is not supported.
  Unsupported,
  /// A required platform entitlement, signing profile, privacy usage description, or host Activity is missing.
  NotConfigured,
  /// The operating-system credential service or keyring daemon is unavailable or unreachable.
  ServiceUnavailable,
  /// The device or system keyring is currently locked and cannot satisfy the request under the item's policy.
  StorageLocked,
  /// A key, scope, prompt, option, or payload size failed validation.
  InvalidArgument,
  /// An entry already exists for the key and WriteOptions::overwrite was false.
  AlreadyExists,
  /// Access to the credential store or biometric capability was denied by the user or system policy.
  PermissionDenied,
  /// No usable biometric hardware is present or the biometric subsystem is currently unavailable.
  BiometricUnavailable,
  /// Biometric hardware exists, but no biometrics or required device lock credential are enrolled.
  BiometricNotEnrolled,
  /// Biometric authentication is temporarily or permanently locked out after failed attempts.
  BiometricLockout,
  /// The user dismissed or canceled the system authentication prompt.
  UserCanceled,
  /// Biometric or device-credential verification failed to match.
  AuthenticationFailed,
  /// The stored secret can no longer be decrypted (for example, biometrics changed under BiometryCurrentSet
  /// or the device passcode was removed under WhenPasscodeSetThisDeviceOnly).
  KeyInvalidated,
  /// Stored ciphertext, vault framing, or authenticated metadata failed integrity verification.
  DataCorrupted,
  /// Another interactive authentication prompt is already active in this application.
  Busy,
  /// The owning HuxerUI application runtime has shut down.
  Closed,
  /// An unclassified operating-system error occurred without a more specific portable category.
  PlatformFailure,
};

/// @brief Operational failure carrying a portable category and non-secret diagnostic text.
struct SecureStorageError {
  /// Stable category suitable for application control flow and recovery decisions.
  ErrorCode code = ErrorCode::PlatformFailure;
  /// Human-readable diagnostic text for logs. Guaranteed never to contain stored secret payloads.
  std::string message;
};

/// @brief Owned result carrying a success value or a SecureStorageError.
///
/// Follows the SDK Result contract. Check Succeeded() before calling Value(), Error(), or operator->(); accessing the
/// inactive branch throws std::logic_error. Use std::move(result).Value() to take ownership of move-only payloads such
/// as std::optional<SecretBytes>. A canceled Task delivers no result.
/// @tparam T Owned success value type, or void when success carries no payload.
template <class T> using SecureStorageResult = Result<T, SecureStorageError>;

/// @brief Device-lock accessibility and backup exclusion policy for a stored secret.
///
/// Every policy is device-local (excluded from cloud or cross-device backups) to preserve predictable cross-platform
/// security guarantees.
enum class Accessibility {
  /// Default policy: accessible only while the device is unlocked; excluded from backups.
  WhenUnlockedThisDeviceOnly,
  /// Accessible after first unlock since boot (suitable for background tasks); excluded from backups.
  AfterFirstUnlockThisDeviceOnly,
  /// Requires a configured device passcode or PIN; permanently invalidated if removed; excluded from backups.
  WhenPasscodeSetThisDeviceOnly,
};

/// @brief User-presence verification required when reading a stored secret.
///
/// Enforced strictly without silent downgrade: writing with an unsupported verification level returns
/// ErrorCode::Unsupported or ErrorCode::NotConfigured.
enum class UserVerification {
  /// No interactive prompt; relies on operating-system user-session and credential-store isolation.
  None,
  /// Requires biometric verification or OS device-credential fallback (passcode, PIN, or login password).
  BiometryOrDeviceCredential,
  /// Requires biometric verification only without passcode or PIN fallback.
  BiometryOnly,
  /// Requires biometric verification only and permanently invalidates the entry if enrolled biometrics change.
  BiometryCurrentSet,
};

/// @brief Cryptographic binding strength between biometric verification and secret decryption.
enum class BiometricBindingStrength {
  /// Biometric-gated credential storage is not supported on this backend.
  None,
  /// The OS verifies user presence before the application process decrypts the secret (for example, Windows Hello +
  /// DPAPI).
  ApplicationGated,
  /// Secure hardware, TEE, or the OS keychain daemon enforces biometric verification before releasing key material.
  HardwareBacked,
};

/// @brief System prompt text presented during interactive biometric or device-credential authentication.
///
/// Prompt strings are validated when an operation runs rather than at aggregate construction.
struct AuthPrompt {
  /// Primary dialog title shown on Android and Windows; optional on Apple platforms. Must be valid UTF-8 without nulls.
  std::string title;
  /// Optional secondary heading shown on Android. Must be valid UTF-8 without nulls.
  std::string subtitle;
  /// Non-empty UTF-8 explanation of why authentication is requested. Required on all platforms without null bytes.
  std::string reason;
  /// Optional cancel button label for BiometryOnly prompts. Empty uses a platform default.
  std::string cancel_label;
  /// On Android, hints whether passive biometrics (such as Face Unlock) require explicit confirmation.
  bool require_confirmation = false;
};

/// @brief Policy and collision options for SecureStorage::WriteAsync().
struct WriteOptions {
  /// Device-lock accessibility and backup exclusion policy. Defaults to WhenUnlockedThisDeviceOnly.
  Accessibility accessibility = Accessibility::WhenUnlockedThisDeviceOnly;
  /// User verification policy required to read this entry back. Defaults to None.
  UserVerification verification = UserVerification::None;
  /// When true, replaces any existing entry and policy for the key. When false, fails with ErrorCode::AlreadyExists.
  bool overwrite = true;
};

/// @brief Optional window anchor and prompt text for SecureStorage::ReadAsync().
struct ReadOptions {
  /// Originating window used to anchor a system authentication prompt when reading a verification-protected entry.
  std::optional<WindowHandle> owner;
  /// Prompt shown if the entry requires user verification. Required when reading verification-protected entries.
  std::optional<AuthPrompt> prompt;
};

/// @brief High-level availability of the active secure storage backend.
enum class StorageAvailability {
  /// The credential storage backend is ready for operations.
  Available,
  /// The backend exists, but the device or system keyring is currently locked.
  Locked,
  /// A backend exists for this OS, but its runtime daemon or service is currently unavailable.
  Unavailable,
  /// Required platform configuration, signing, or entitlement is missing.
  NotConfigured,
  /// This platform provides no OS-backed secure storage (for example, Web).
  Unsupported,
};

/// @brief Informational identifier of the active storage backend.
///
/// Intended for diagnostics and UI status display. Base application control flow on StorageCapabilities fields rather
/// than switching on backend kind.
enum class StorageBackendKind {
  /// No OS-backed secure storage backend is available on this platform.
  Unsupported,
  /// macOS login Keychain without a Data Protection Keychain entitlement.
  AppleKeychain,
  /// iOS Keychain or signed macOS Data Protection Keychain.
  AppleDataProtectionKeychain,
  /// Windows DPAPI-sealed per-application vault.
  WindowsDpapi,
  /// Android Keystore (TEE/StrongBox) with AEAD-encrypted private vault files.
  AndroidKeystore,
  /// Freedesktop Secret Service (libsecret / D-Bus).
  LinuxSecretService,
};

/// @brief Snapshot of storage support, limits, and enforced security capabilities.
///
/// Obtain through SecureStorage::QueryCapabilitiesAsync(). Modifying a returned copy has no effect on the backend.
struct StorageCapabilities {
  /// Current backend availability.
  StorageAvailability availability = StorageAvailability::Unsupported;
  /// Informational backend identifier.
  StorageBackendKind backend = StorageBackendKind::Unsupported;
  /// True when key material is backed by secure hardware (Secure Enclave, StrongBox, or TEE), if determinable.
  std::optional<bool> hardware_backed;
  /// Maximum payload size in bytes accepted by WriteAsync(), or 0 when unsupported.
  std::size_t max_value_bytes = 0;
  /// Accessibility policies supported by the active backend.
  std::vector<Accessibility> supported_accessibilities;
  /// UserVerification policies supported by the active backend.
  std::vector<UserVerification> supported_verifications;
  /// Strength of biometric binding to stored credentials.
  BiometricBindingStrength biometric_binding = BiometricBindingStrength::None;
  /// True when ListKeysAsync() can enumerate keys in a scope without decrypting values.
  bool can_list_keys = false;
};

/// @brief High-level availability of local biometric authentication.
enum class BiometricAvailability {
  /// Biometric hardware is present, configured, and enrolled.
  Available,
  /// The device has no usable biometric hardware.
  NoHardware,
  /// Biometric hardware exists, but no biometric credentials are enrolled.
  NotEnrolled,
  /// No device passcode or PIN is configured.
  PasscodeNotSet,
  /// Biometrics are disabled by system or enterprise policy.
  Disabled,
  /// Biometrics are currently locked out due to failed attempts.
  Lockout,
  /// Required platform declaration is missing (for example, NSFaceIDUsageDescription on iOS).
  NotConfigured,
  /// This platform has no local biometric authentication backend.
  Unsupported,
};

/// @brief Biometric modality reported by the platform when disclosed before authentication.
enum class BiometricKind {
  /// Fingerprint sensor (such as Touch ID or Android fingerprint).
  Fingerprint,
  /// Face recognition sensor (such as Face ID or Windows Hello face).
  Face,
  /// Iris scanner.
  Iris,
  /// Biometric authentication is available, but the platform does not disclose the specific modality beforehand.
  Unknown,
};

/// @brief Snapshot of local biometric hardware, enrollment, and policy support.
///
/// Obtain through Biometrics::QueryCapabilitiesAsync().
struct BiometricCapabilities {
  /// Current biometric availability state.
  BiometricAvailability availability = BiometricAvailability::Unsupported;
  /// Available biometric modalities reported by the platform, or empty when unavailable.
  std::vector<BiometricKind> kinds;
  /// True when AuthMode::BiometryOnly is supported without passcode/PIN fallback.
  bool supports_biometry_only = false;
  /// True when AuthMode::BiometryOrDeviceCredential fallback is supported.
  bool supports_device_credential_fallback = false;
  /// True when UserVerification::BiometryCurrentSet invalidation on enrollment change is supported.
  bool supports_enrollment_invalidation = false;
  /// Binding strength available when pairing biometrics with SecureStorage.
  BiometricBindingStrength key_binding = BiometricBindingStrength::None;
};

/// @brief Authentication mode for standalone Biometrics::AuthenticateAsync().
enum class AuthMode {
  /// Accept biometric verification or OS device-credential fallback (passcode, PIN, or login password).
  BiometryOrDeviceCredential,
  /// Accept biometric verification only; disallow passcode or PIN fallback.
  BiometryOnly,
};

/// @brief Policy options for Biometrics::AuthenticateAsync().
struct AuthPolicy {
  /// Requested authentication mode. Defaults to BiometryOrDeviceCredential.
  AuthMode mode = AuthMode::BiometryOrDeviceCredential;
};

/// @brief Authentication method reported on a successful Biometrics::AuthenticateAsync() call.
enum class AuthMethod {
  /// Verified through a biometric modality.
  Biometry,
  /// Verified through device passcode, PIN, or system password fallback.
  DeviceCredential,
  /// Verification succeeded, but the platform did not distinguish biometry from device-credential fallback.
  Unknown,
};

/// @brief Outcome yielded by a successful Biometrics::AuthenticateAsync() call.
struct AuthOutcome {
  /// Authentication method reported by the platform, or Unknown when not disclosed.
  AuthMethod method = AuthMethod::Unknown;
};

/// @brief Optional installation configuration supplied to InstallWithOptions() or MakeInstallHook().
struct InstallOptions {
  /// Optional logical service identifier partitioning entries in OS credential stores (up to 128 bytes of valid UTF-8
  /// without null bytes). When empty, the backend derives a stable identifier from the application bundle, package, or
  /// executable identity.
  std::string service_name;
  /// Optional Apple Keychain Sharing access group (kSecAttrAccessGroup). Ignored on non-Apple platforms; on iOS and
  /// macOS requires a matching keychain-access-groups entitlement.
  std::optional<std::string> keychain_access_group;
};

/// @brief Application service for storing and retrieving small sensitive credentials in OS-backed secure storage.
///
/// Acquire through UseService<SecureStorage>() after registering Install() or MakeInstallHook() in
/// AppOptions::application_hooks. Call and await all methods on the application thread inside a TaskScope.
/// Use WithScope() to partition keys across subsystems so ListKeysAsync() and ClearAsync() remain isolated.
///
/// @code{.cpp}
/// #include <huxerui/huxerui.h>
/// #include <huxerui/securestorage.h>
///
/// using namespace huxerui;
/// namespace ss = huxerui::securestorage;
///
/// Task<ss::SecureStorageResult<std::optional<ss::SecretBytes>>> LoadRefreshTokenAsync() {
///   auto auth_vault = UseService<ss::SecureStorage>()->WithScope("auth");
///   co_return co_await auth_vault.ReadAsync("refresh_token");
/// }
/// @endcode
/// @see Biometrics, Install(), MakeInstallHook()
class SecureStorage final {
public:
  /// @brief Queries backend availability, supported security policies, and payload limits without showing UI.
  /// @return Lazy Task yielding StorageCapabilities on success, or SecureStorageError (for example ErrorCode::Closed
  /// after runtime shutdown). On unsupported platforms such as Web, succeeds with StorageAvailability::Unsupported.
  /// @pre Call and await on the application thread inside a live TaskScope.
  Task<SecureStorageResult<StorageCapabilities>> QueryCapabilitiesAsync() const;

  /// @brief Returns a lightweight handle bound to a logical scope name within the same storage service.
  ///
  /// Keys written through a scoped handle are isolated from other scopes; ListKeysAsync() and ClearAsync() operate
  /// solely within that scope. Scope names are validated when asynchronous operations run (up to 128 bytes of valid
  /// UTF-8 without null characters).
  /// @param scope Logical partition identifier (for example "auth" or "agentkit"), or empty for the default scope.
  /// @return A lightweight SecureStorage handle referencing the same underlying service with the requested scope.
  [[nodiscard]] SecureStorage WithScope(std::string scope) const;

  /// @brief Stores or replaces a secret under `key` in the current scope.
  ///
  /// Policies are enforced strictly without silent downgrade. Even when `options.verification` requests biometric
  /// protection, writing does not prompt the user for biometrics (on Android, payloads are sealed using an asymmetric
  /// public key wrapping a per-entry AES-256-GCM DEK so only reading requires hardware-authenticated decryption).
  /// @param key Non-empty valid UTF-8 identifier up to 256 bytes without null characters.
  /// @param value Owned SecretBytes payload of at most kMaxValueBytes (64 KiB).
  /// @param options Accessibility, UserVerification, and overwrite behavior.
  /// @return Lazy Task yielding success with no payload or a SecureStorageError such as ErrorCode::AlreadyExists,
  /// ErrorCode::InvalidArgument, ErrorCode::Unsupported, ErrorCode::NotConfigured, or ErrorCode::StorageLocked.
  /// @pre Call and await on the application thread inside a live TaskScope.
  Task<SecureStorageResult<void>> WriteAsync(std::string key, SecretBytes value, WriteOptions options = {}) const;

  /// @brief Reads a stored secret under `key` in the current scope.
  ///
  /// Absence of `key` succeeds with std::nullopt rather than returning an error, allowing callers to distinguish
  /// missing entries from real storage or authentication failures (such as StorageLocked, UserCanceled, or
  /// KeyInvalidated). When `options.prompt` is supplied, interactive authentication is serialized with other prompts
  /// and overlapping requests return ErrorCode::Busy.
  /// @param key Non-empty valid UTF-8 identifier up to 256 bytes without null characters.
  /// @param options Optional WindowHandle anchor and AuthPrompt required when reading verification-protected entries.
  /// @return Lazy Task yielding std::optional<SecretBytes> (empty if absent) on success, or a SecureStorageError.
  /// @pre Call and await on the application thread inside a live TaskScope.
  Task<SecureStorageResult<std::optional<SecretBytes>>> ReadAsync(std::string key, ReadOptions options = {}) const;

  /// @brief Checks whether an entry exists under `key` in the current scope without decrypting or prompting.
  /// @param key Non-empty valid UTF-8 identifier up to 256 bytes without null characters.
  /// @return Lazy Task yielding true if an entry exists, false if absent, or a SecureStorageError.
  /// @pre Call and await on the application thread inside a live TaskScope.
  Task<SecureStorageResult<bool>> ContainsAsync(std::string key) const;

  /// @brief Removes the entry under `key` in the current scope without prompting for biometrics.
  /// @param key Non-empty valid UTF-8 identifier up to 256 bytes without null characters.
  /// @return Lazy Task yielding true if an existing entry was removed, false if the key was already absent, or a
  /// SecureStorageError on failure.
  /// @pre Call and await on the application thread inside a live TaskScope.
  Task<SecureStorageResult<bool>> DeleteAsync(std::string key) const;

  /// @brief Enumerates all keys stored in the current scope without decrypting values or triggering prompts.
  /// @return Lazy Task yielding the key names present in this scope (empty vector when none exist), or a
  /// SecureStorageError. Key ordering is unspecified across backends.
  /// @pre Call and await on the application thread inside a live TaskScope.
  Task<SecureStorageResult<std::vector<std::string>>> ListKeysAsync() const;

  /// @brief Deletes every entry stored in the current scope without affecting other scopes.
  /// @return Lazy Task yielding success with no payload or a SecureStorageError.
  /// @pre Call and await on the application thread inside a live TaskScope.
  Task<SecureStorageResult<void>> ClearAsync() const;

private:
  SecureStorage(std::weak_ptr<detail::Service> service, std::string scope);
  std::weak_ptr<detail::Service> service_;
  std::string scope_;
  friend struct detail::Access;
  friend void InstallWithOptions(ApplicationContext& context, InstallOptions options);
};

/// @brief Application service for standalone local biometric and device-credential verification.
///
/// Acquire through UseService<Biometrics>() after registering Install() or MakeInstallHook() in
/// AppOptions::application_hooks. Only one interactive authentication prompt may run at a time; concurrent calls
/// return ErrorCode::Busy.
///
/// @code{.cpp}
/// #include <huxerui/huxerui.h>
/// #include <huxerui/securestorage.h>
///
/// using namespace huxerui;
/// namespace ss = huxerui::securestorage;
///
/// Task<bool> ConfirmSensitiveActionAsync(WindowHandle window) {
///   auto biometrics = UseService<ss::Biometrics>();
///   const auto result = co_await biometrics->AuthenticateAsync(
///       window,
///       {.title = "Confirm Transfer", .reason = "Verify your identity to approve this transfer"},
///       {.mode = ss::AuthMode::BiometryOrDeviceCredential});
///   co_return result.Succeeded();
/// }
/// @endcode
/// @see SecureStorage, Install(), MakeInstallHook()
class Biometrics final {
public:
  /// @brief Queries local biometric hardware, enrollment, and policy support without presenting UI.
  /// @return Lazy Task yielding BiometricCapabilities on success, or SecureStorageError (for example ErrorCode::Closed
  /// after runtime shutdown). On platforms without local biometrics, succeeds with BiometricAvailability::Unsupported.
  /// @pre Call and await on the application thread inside a live TaskScope.
  Task<SecureStorageResult<BiometricCapabilities>> QueryCapabilitiesAsync() const;

  /// @brief Presents the operating system's biometric or device-credential authentication dialog anchored to `owner`.
  ///
  /// Canceling the owning Task requests dismissal of the native prompt where supported and suppresses result delivery.
  /// @param owner Live originating window obtained from UseWindow() used to anchor the system prompt.
  /// @param prompt Non-empty localized explanation and optional title/subtitle/cancel label shown to the user.
  /// @param policy Authentication mode selecting biometry-only or device-credential fallback.
  /// @return Lazy Task yielding AuthOutcome on verified user presence, or a SecureStorageError such as
  /// ErrorCode::UserCanceled, ErrorCode::AuthenticationFailed, ErrorCode::BiometricLockout,
  /// ErrorCode::BiometricNotEnrolled, ErrorCode::NotConfigured, ErrorCode::Busy, or ErrorCode::Unsupported.
  /// @pre Call and await on the application thread inside a live TaskScope while `owner` is open.
  Task<SecureStorageResult<AuthOutcome>> AuthenticateAsync(WindowHandle owner, AuthPrompt prompt,
                                                           AuthPolicy policy = {}) const;

private:
  explicit Biometrics(std::weak_ptr<detail::Service> service);
  std::weak_ptr<detail::Service> service_;
  friend struct detail::Access;
  friend void InstallWithOptions(ApplicationContext& context, InstallOptions options);
};

/// @brief Installs SecureStorage and Biometrics into the application with default options.
///
/// Pass directly in AppOptions::application_hooks. Application shutdown retires both services; lingering handles then
/// report ErrorCode::Closed.
/// @param context Application installation context borrowed for the duration of the hook.
/// @pre Register once in AppOptions::application_hooks.
/// @code{.cpp}
/// #include <huxerui/huxerui.h>
/// #include <huxerui/securestorage.h>
///
/// using namespace huxerui;
///
/// View App() { return Text("SecureStorage"); }
///
/// const Application application{
///     App,
///     {.application_hooks = {huxerui::securestorage::Install}},
/// };
/// @endcode
/// @see InstallWithOptions(), MakeInstallHook()
void Install(ApplicationContext& context);

/// @brief Installs SecureStorage and Biometrics with explicit service and Keychain configuration.
/// @param context Application installation context borrowed for the duration of the hook.
/// @param options Custom service identifier and optional Apple Keychain access group.
/// @pre Call once during AppOptions::application_hooks.
/// @throws std::invalid_argument If InstallOptions::service_name or keychain_access_group is invalid UTF-8, exceeds
/// length limits, or contains null characters.
/// @see Install(), MakeInstallHook()
void InstallWithOptions(ApplicationContext& context, InstallOptions options);

/// @brief Creates an ApplicationHook that installs SecureStorage and Biometrics with explicit options.
/// @param options Custom service identifier and optional Apple Keychain access group retained by the returned hook.
/// @return An ApplicationHook suitable for AppOptions::application_hooks.
/// @code{.cpp}
/// const Application application{
///     App,
///     {.application_hooks = {huxerui::securestorage::MakeInstallHook({
///          .service_name = "com.example.myapp",
///          .keychain_access_group = "TEAMID.com.example.shared",
///      })}},
/// };
/// @endcode
/// @see Install(), InstallWithOptions()
[[nodiscard]] ApplicationHook MakeInstallHook(InstallOptions options);

} // namespace huxerui::securestorage
