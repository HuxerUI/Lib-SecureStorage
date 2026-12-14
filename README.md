# Lib-SecureStorage

Cross-platform secure credential storage and local biometric authentication for [HuxerUI](https://github.com/HuxerUI/HuxerUI).

`HuxerUI::SecureStorage` provides two decoupled application services installed by a single hook (`huxerui::securestorage::Install`):

- **`SecureStorage`**: OS-backed storage for small, high-value secrets (OAuth tokens, API keys, refresh tokens, encryption master keys up to 64 KiB) with logical scope isolation (`WithScope`) and zero-on-destroy `SecretBytes`.
- **`Biometrics`**: Local user-presence verification (Touch ID, Face ID, Windows Hello, Android `BiometricPrompt`) and hardware-bound biometric access control for stored credentials.

## Boundaries & Security Model

- **Not a general database**: Use [`Lib-SQLite`](https://github.com/HuxerUI/Lib-SQLite) for structured or large datasets. If you need encrypted large data, store a 32-byte master key in `Lib-SecureStorage` and encrypt application payloads with envelope encryption.
- **No silent policy downgrade**: If a platform or device cannot enforce a requested `Accessibility` or `UserVerification` policy, `WriteAsync` fails explicitly (`ErrorCode::Unsupported`, `ErrorCode::NotConfigured`, or a biometric availability error) instead of storing an unprotected entry.
- **Fail-closed on Web & headless Linux**: Web browsers have no OS-backed secret storage. On Web (`EMSCRIPTEN`), both `SecureStorage` and `Biometrics` report `Unsupported` rather than silently falling back to plaintext `localStorage`/`IndexedDB`. On Linux without a running Freedesktop Secret Service daemon, operations fail with `ErrorCode::ServiceUnavailable`.
- **Memory hygiene**: Secrets are passed and returned through move-only `SecretBytes`, which wipes its backing memory with a compiler-barrier zeroization (`SecureZeroMemory` / `memset_s` / volatile barrier) on destruction, move-assignment, and `Clear()`. Diagnostic error messages never echo secret values.

## Installation

### CMake

Add `Lib-SecureStorage` to your project and link `HuxerUI::SecureStorage`:

```cmake
add_subdirectory(Lib-SecureStorage)
target_link_libraries(my_app PRIVATE HuxerUI::SecureStorage)
```

Include `<huxerui/securestorage.h>`.

### mcpp (C++20/23 Modules)

Add `SecureStorage` as a dependency and import the module:

```cpp
import huxerui;
import SecureStorage;
```

## Quick Start

Register `huxerui::securestorage::Install` (or `MakeInstallHook(options)` to customize `service_name` or Apple `keychain_access_group`) in `AppOptions::application_hooks`:

```cpp
#include <huxerui/huxerui.h>
#include <huxerui/securestorage.h>

using namespace huxerui;
namespace ss = huxerui::securestorage;

Task<void> SaveAndReadToken(WindowHandle window) {
  auto storage = UseService<ss::SecureStorage>();
  auto auth_vault = storage->WithScope("auth");

  // Store a secret (excluded from backups, accessible while device is unlocked)
  const auto written = co_await auth_vault.WriteAsync(
      "refresh_token",
      ss::SecretBytes::FromUtf8("rt_live_example"),
      {.accessibility = ss::Accessibility::WhenUnlockedThisDeviceOnly,
       .verification = ss::UserVerification::None});
  if (!written.Succeeded()) co_return;

  // Read returns std::optional<SecretBytes>; absence is not an error
  auto loaded = co_await auth_vault.ReadAsync("refresh_token");
  if (loaded.Succeeded() && loaded->has_value()) {
    std::string_view token = loaded.Value()->AsUtf8View();
    (void)token;
  }

  // Standalone biometric verification anchored to the current window
  auto biometrics = UseService<ss::Biometrics>();
  const auto verified = co_await biometrics->AuthenticateAsync(
      window, {.title = "Confirm Action", .reason = "Verify your identity to continue"});
  (void)verified;
}

const Application application{
    MyRootView,
    {.application_hooks = {ss::Install}},
};
```

## Platform Support Matrix

iOS and macOS are implemented completely independently (`platform/ios/src/securestorage_ios.mm` and `platform/macos/src/securestorage_macos.mm`).

| Platform | Credential Storage Backend | Biometrics Backend | Binding Strength | Supported `Accessibility` | Supported `UserVerification` |
| --- | --- | --- | --- | --- | --- |
| **iOS** | Data Protection Keychain (`SecItem*`) | `LocalAuthentication` (Face ID / Touch ID) | `HardwareBacked` (Secure Enclave) | All 3 | All 4 |
| **macOS** | Data Protection Keychain (signed) / Login Keychain (unsigned) | `LocalAuthentication` (Touch ID / Apple Watch / Password) | `HardwareBacked` (signed) / `None` (unsigned) | All 3 (signed) / `WhenUnlockedThisDeviceOnly` (unsigned) | All 4 (signed) / `None` (unsigned) |
| **Android** (API 23+) | `AndroidKeyStore` (AES-256-GCM + RSA-OAEP DEK hybrid wrapping) in `getNoBackupFilesDir()` | `androidx.biometric.BiometricPrompt` + `CryptoObject` | `HardwareBacked` (TEE / StrongBox) | All 3 | All 4 (API 24+ for `BiometryCurrentSet`) |
| **Windows** | DPAPI (`CryptProtectData`) per-application encrypted vault with policy-bound entropy | WinRT `UserConsentVerifier` (Windows Hello) | `ApplicationGated` | `WhenUnlockedThisDeviceOnly` | `None`, `BiometryOrDeviceCredential` |
| **Linux** | Freedesktop Secret Service (`libsecret-1` / D-Bus) | Unsupported (v1) | `None` | `WhenUnlockedThisDeviceOnly` | `None` |
| **Web** | Unsupported (fail-closed) | Unsupported (fail-closed) | `None` | None | None |

### Platform Configuration Notes

- **iOS**: Declare `NSFaceIDUsageDescription` in `Info.plist` when using Face ID. Note that iOS Keychain entries persist across app uninstall by default.
- **macOS**: Using `UserVerification != None` or non-default `Accessibility` requires code signing with a Data Protection Keychain entitlement (`keychain-access-groups`); unsigned local builds automatically use the login Keychain for `UserVerification::None` and return `ErrorCode::NotConfigured` for biometric-bound writes.
- **Android**: The library AAR declares `android.permission.USE_BIOMETRIC` and depends on `androidx.biometric:biometric:1.1.0`. Interactive `BiometricPrompt` operations require the HuxerUI host Activity to extend `FragmentActivity`.
- **Linux**: Requires `libsecret-1` development headers (`libsecret-1-dev` / `libsecret-devel`) at build time and a running Secret Service provider (`gnome-keyring` / `kwallet`) at runtime.

## Unit Testing Support

Use `CreateInMemoryForTesting()` or `MakeInMemoryTestHook()` to test credential flows, scope isolation, `StorageLocked`, `BiometryCurrentSet` enrollment invalidation, passcode removal, and simulated biometric outcomes without touching real OS keychains:

```cpp
const Application app{
    MyView,
    {.application_hooks = {huxerui::securestorage::MakeInMemoryTestHook()}},
};
```

Build and run the library test suite on desktop with:

```bash
cmake -S . -B build -DHUXERUI_SECURESTORAGE_BUILD_TESTS=ON
cmake --build build --target securestorage_tests
ctest --test-dir build --output-on-failure
```

## License

MIT License. See [LICENSE](LICENSE).
