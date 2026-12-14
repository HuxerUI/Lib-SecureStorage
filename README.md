# Lib-SecureStorage

Lib-SecureStorage is a C++20 secure credential storage and local biometric authentication library for
[HuxerUI](https://github.com/HuxerUI/HuxerUI) applications. `SecureStorage` stores small, high-value secrets (OAuth
tokens, API keys, refresh tokens, and encryption master keys up to 64 KiB) in operating-system protected vaults with
logical scope isolation and zero-on-destroy `SecretBytes`. `Biometrics` provides local user-presence verification
through Touch ID, Face ID, Windows Hello, and Android `BiometricPrompt`. Applications link `HuxerUI::SecureStorage`
and use the `huxerui::securestorage` namespace.

## Integration

Use CMake 3.20 or later and load the HuxerUI SDK with `find_package(HuxerUI CONFIG REQUIRED)`. Add **one** of the
following calls after creating your application's CMake target.

### Git tag

Set `LIB_SECURESTORAGE_TAG` to the plain name of an existing
[Lib-SecureStorage Git tag](https://github.com/HuxerUI/Lib-SecureStorage/tags), such as `v0.1.0`.

```cmake
huxerui_use_library(my_app
    TARGET HuxerUI::SecureStorage
    URL "https://github.com/HuxerUI/Lib-SecureStorage.git"
    TAG "${LIB_SECURESTORAGE_TAG}"
)
```

### Git commit

Set `LIB_SECURESTORAGE_COMMIT` to the full 40-character SHA of the Lib-SecureStorage revision you want to pin.

```cmake
huxerui_use_library(my_app
    TARGET HuxerUI::SecureStorage
    URL "https://github.com/HuxerUI/Lib-SecureStorage.git"
    COMMIT "${LIB_SECURESTORAGE_COMMIT}"
)
```

Include `<huxerui/securestorage.h>` to use the [public API](include/huxerui/securestorage.h). Applications that depend
on the mcpp `SecureStorage` package can use `import SecureStorage;`.

## Quick start

Register `huxerui::securestorage::Install` once in `AppOptions::application_hooks`, or use `MakeInstallHook()` to
customize `InstallOptions::service_name` or Apple `keychain_access_group`. Obtain `SecureStorage` and `Biometrics`
independently through `UseService()`, and run asynchronous calls inside a HuxerUI `TaskScope` on the application
thread.

```cpp
#include <huxerui/huxerui.h>
#include <huxerui/securestorage.h>

using namespace huxerui;
namespace ss = huxerui::securestorage;

Task<bool> SaveAndReadTokenAsync(WindowHandle window, State<std::string> status) {
  auto storage = UseService<ss::SecureStorage>();
  auto auth_vault = storage->WithScope("auth");

  const auto written = co_await auth_vault.WriteAsync(
      "refresh_token",
      ss::SecretBytes::FromUtf8("rt_live_example"),
      {.accessibility = ss::Accessibility::WhenUnlockedThisDeviceOnly,
       .verification = ss::UserVerification::None});
  if (!written.Succeeded()) {
    status = written.Error().message;
    co_return false;
  }

  auto loaded = co_await auth_vault.ReadAsync("refresh_token");
  if (!loaded.Succeeded()) {
    status = loaded.Error().message;
    co_return false;
  }
  if (loaded->has_value()) {
    status = "Loaded token (" + std::to_string(loaded.Value()->Size()) + " bytes)";
  }

  auto biometrics = UseService<ss::Biometrics>();
  const auto verified = co_await biometrics->AuthenticateAsync(
      window,
      {.title = "Confirm Action", .reason = "Verify your identity to continue"});
  co_return verified.Succeeded();
}

View App() { return Text("SecureStorage"); }

const Application application{
    App,
    {.application_hooks = {ss::Install}},
};
```

## Security model and policies

- **Small secrets only**: Use [`Lib-SQLite`](https://github.com/HuxerUI/Lib-SQLite) for structured or bulk application
  data. For encrypted local databases or large files, store a master key in `Lib-SecureStorage` and apply envelope
  encryption in application code. The portable payload limit is 64 KiB (`kMaxValueBytes`).
- **Strict policy enforcement**: `Accessibility` (`WhenUnlockedThisDeviceOnly`, `AfterFirstUnlockThisDeviceOnly`,
  `WhenPasscodeSetThisDeviceOnly`) and `UserVerification` (`None`, `BiometryOrDeviceCredential`, `BiometryOnly`,
  `BiometryCurrentSet`) never silently downgrade. Call `QueryCapabilitiesAsync()` before requesting platform-dependent
  policies.
- **Fail-closed on Web and headless Linux**: Browsers do not expose OS-backed secret vaults. On Web (`EMSCRIPTEN`),
  both `SecureStorage` and `Biometrics` report `Unsupported` instead of falling back to plaintext `localStorage` or
  `IndexedDB`. On Linux without a running Secret Service daemon, operations fail with `ErrorCode::ServiceUnavailable`.
- **Memory hygiene**: `SecretBytes` is move-only and overwrites its backing storage with a compiler-barrier wipe on
  destruction, move-assignment, and `Clear()`. Diagnostic `SecureStorageError::message` strings never echo secrets.
- **Absence vs. errors**: `ReadAsync()` returns a successful `std::nullopt` when a key is not stored, keeping missing
  entries distinct from `StorageLocked`, `UserCanceled`, `KeyInvalidated`, and `DataCorrupted`.

## Platform support

iOS and macOS are implemented independently (`platform/ios/src/securestorage_ios.mm` and
`platform/macos/src/securestorage_macos.mm`).

| Platform | Credential storage backend | Biometrics backend | Binding strength | Supported `Accessibility` | Supported `UserVerification` |
| --- | --- | --- | --- | --- | --- |
| iOS | Data Protection Keychain (`SecItem*`) | `LocalAuthentication` (Face ID / Touch ID) | `HardwareBacked` | All 3 | All 4 |
| macOS | Data Protection Keychain (signed) or Login Keychain (unsigned) | `LocalAuthentication` (Touch ID / Apple Watch / Password) | `HardwareBacked` (signed) / `None` (unsigned) | All 3 (signed) / `WhenUnlockedThisDeviceOnly` (unsigned) | All 4 (signed) / `None` (unsigned) |
| Android (API 23+) | `AndroidKeyStore` (AES-256-GCM + RSA-OAEP DEK hybrid wrapping) under `getNoBackupFilesDir()` | `androidx.biometric.BiometricPrompt` + `CryptoObject` | `HardwareBacked` | All 3 | All 4 (API 24+ for `BiometryCurrentSet`) |
| Windows | DPAPI (`CryptProtectData`) per-application encrypted vault with policy-bound entropy | WinRT `UserConsentVerifier` (Windows Hello) | `ApplicationGated` | `WhenUnlockedThisDeviceOnly` | `None`, `BiometryOrDeviceCredential` |
| Linux | Freedesktop Secret Service (`libsecret-1` / D-Bus) | `Unsupported` | `None` | `WhenUnlockedThisDeviceOnly` | `None` |
| Web | `Unsupported` (fail-closed) | `Unsupported` (fail-closed) | `None` | None | None |

### Platform requirements

- **iOS**: Declare `NSFaceIDUsageDescription` in `Info.plist` when using Face ID. Keychain items persist across app
  uninstall by default on iOS.
- **macOS**: Using `UserVerification != None` or non-default `Accessibility` requires code signing with a Data
  Protection Keychain entitlement (`keychain-access-groups`). Unsigned local builds use the login Keychain for
  `UserVerification::None` and return `ErrorCode::NotConfigured` for biometric-bound writes.
- **Android**: The library AAR declares `android.permission.USE_BIOMETRIC` and depends on
  `androidx.biometric:biometric:1.1.0`. Interactive `BiometricPrompt` operations require the host Activity to extend
  `FragmentActivity`.
- **Linux**: Requires `libsecret-1` development files at build time (`pkg-config`) and a running Secret Service
  provider (such as GNOME Keyring or KWallet) at runtime.

## Preview

The [preview application](examples/preview/src/app.cpp) queries storage and biometric capabilities, reads and writes a
scoped demo token, and launches interactive authentication. Run it from a library checkout:

```sh
cd examples/preview
huxerui run windows
```

### Automated tests

Build and run the test suite from the library root with the installed SDK:

```sh
cmake -S . -B build/tests -G Ninja \
    -DHUXERUI_SECURESTORAGE_BUILD_TESTS=ON \
    -DCMAKE_BUILD_TYPE=Debug
cmake --build build/tests --target securestorage_tests
ctest --test-dir build/tests --output-on-failure
```

## License

[MIT](LICENSE)
