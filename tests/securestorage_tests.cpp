#include <huxerui/huxerui.h>
#include <huxerui/securestorage.h>
#include <huxerui/testing/ui_test.h>

#include "securestorage_testing.h"

#include <atomic>
#include <chrono>
#include <cstddef>
#include <functional>
#include <iostream>
#include <memory>
#include <optional>
#include <random>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#if defined(__APPLE__)
#include <TargetConditionals.h>
#endif

using namespace huxerui;
namespace ss = huxerui::securestorage;
namespace sst = huxerui::securestorage::testing;

namespace {

void Check(bool condition, std::string_view message) {
  if (!condition) {
    throw std::runtime_error(std::string("Test assertion failed: ") + std::string(message));
  }
}

std::string MakeUniqueServiceName(std::string_view prefix) {
  const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
  const auto salt = std::random_device{}();
  return std::string(prefix) + "_" + std::to_string(stamp) + "_" + std::to_string(salt);
}

struct ActiveTestContext {
  std::function<Task<void>(WindowHandle)> body;
  std::shared_ptr<std::atomic_bool> done;
  std::shared_ptr<std::string> failure;
};

ActiveTestContext* g_active_test = nullptr;

View TestRootView() {
  auto tasks = UseTaskScope();
  auto window = UseWindow();
  auto started = UseState(false);

  Lifecycle([tasks, window, started]() mutable {
    if (!started.Get()) {
      started = true;
      auto* ctx = g_active_test;
      (void)tasks.Launch([window, ctx]() -> Task<void> {
        try {
          co_await ctx->body(window);
        } catch (const std::exception& ex) {
          *ctx->failure = ex.what();
        } catch (...) {
          *ctx->failure = "Unknown exception inside async test";
        }
        ctx->done->store(true, std::memory_order_release);
      });
    }
    return [] {};
  });

  return Text("test");
}

void RunAsyncInUiTest(ApplicationHook install_hook, std::function<Task<void>(WindowHandle)> body) {
  ActiveTestContext ctx{
      .body = std::move(body),
      .done = std::make_shared<std::atomic_bool>(false),
      .failure = std::make_shared<std::string>(),
  };
  g_active_test = &ctx;

  {
    const Application app{TestRootView, {.application_hooks = {std::move(install_hook)}}};
    huxerui::testing::UiTest ui(app, {.viewport = {320.0F, 240.0F}});

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
    while (!ctx.done->load(std::memory_order_acquire)) {
      if (std::chrono::steady_clock::now() > deadline) {
        g_active_test = nullptr;
        throw std::runtime_error("Timed out waiting for async SecureStorage test");
      }
      ui.Pump(std::chrono::milliseconds(10));
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
  }
  g_active_test = nullptr;

  if (!ctx.failure->empty()) {
    throw std::runtime_error(*ctx.failure);
  }
}

void TestSecretBytes() {
  auto s1 = ss::SecretBytes::FromUtf8("super-secret-token");
  Check(!s1.Empty(), "FromUtf8 should be non-empty");
  Check(s1.Size() == 18, "FromUtf8 size mismatch");
  Check(s1.AsUtf8View() == "super-secret-token", "AsUtf8View mismatch");

  auto clone = s1.Clone();
  Check(clone.AsUtf8View() == "super-secret-token", "Clone mismatch");

  auto moved = std::move(s1);
  Check(s1.Empty(), "Moved-from SecretBytes should be empty");
  Check(moved.AsUtf8View() == "super-secret-token", "Move-constructed SecretBytes mismatch");

  moved.Clear();
  Check(moved.Empty() && moved.Size() == 0, "Cleared SecretBytes should be empty");

  Bytes raw{std::byte{0x00}, std::byte{0x01}, std::byte{0xFE}, std::byte{0xFF}};
  auto taken = ss::SecretBytes::Take(std::move(raw));
  Check(taken.Size() == 4, "Take size mismatch");
  Check(taken.AsBytes()[0] == std::byte{0x00} && taken.AsBytes()[3] == std::byte{0xFF},
        "Take should preserve embedded nulls and binary bytes");
}

void TestInMemoryContract() {
  RunAsyncInUiTest(sst::MakeInMemoryHook(), [](WindowHandle window) -> Task<void> {
    auto storage = UseService<ss::SecureStorage>();
    auto biometrics = UseService<ss::Biometrics>();
    auto control = UseService<sst::InMemoryTestController>();

    const auto scaps = co_await storage->QueryCapabilitiesAsync();
    Check(scaps.Succeeded(), "QueryCapabilitiesAsync failed");
    Check(scaps->availability == ss::StorageAvailability::Available, "Expected Available");
    Check(scaps->max_value_bytes == ss::kMaxValueBytes, "Unexpected max_value_bytes");

    const auto bcaps = co_await biometrics->QueryCapabilitiesAsync();
    Check(bcaps.Succeeded(), "Biometrics::QueryCapabilitiesAsync failed");
    Check(bcaps->availability == ss::BiometricAvailability::Available, "Expected BiometricAvailability::Available");

    auto missing = co_await storage->ReadAsync("nonexistent");
    Check(missing.Succeeded() && !missing->has_value(), "Missing key should yield empty optional");

    auto contains_missing = co_await storage->ContainsAsync("nonexistent");
    Check(contains_missing.Succeeded() && !contains_missing.Value(), "ContainsAsync should be false for missing key");

    auto del_missing = co_await storage->DeleteAsync("nonexistent");
    Check(del_missing.Succeeded() && !del_missing.Value(), "DeleteAsync on missing key should succeed with false");

    const auto w1 = co_await storage->WriteAsync("api_key", ss::SecretBytes::FromUtf8("sk-12345"));
    Check(w1.Succeeded(), "WriteAsync failed");

    const auto w_dup =
        co_await storage->WriteAsync("api_key", ss::SecretBytes::FromUtf8("sk-99999"), {.overwrite = false});
    Check(!w_dup.Succeeded() && w_dup.Error().code == ss::ErrorCode::AlreadyExists,
          "overwrite=false must fail with AlreadyExists");

    auto r1 = co_await storage->ReadAsync("api_key");
    Check(r1.Succeeded() && r1->has_value(), "ReadAsync failed");
    Check(r1.Value()->AsUtf8View() == "sk-12345", "Read value mismatch");

    auto auth_scope = storage->WithScope("auth");
    auto agent_scope = storage->WithScope("agentkit");

    Check((co_await auth_scope.WriteAsync("refresh", ss::SecretBytes::FromUtf8("r-tok"))).Succeeded(),
          "Scoped write auth failed");
    Check((co_await agent_scope.WriteAsync("refresh", ss::SecretBytes::FromUtf8("a-tok"))).Succeeded(),
          "Scoped write agent failed");

    auto r_auth = co_await auth_scope.ReadAsync("refresh");
    auto r_agent = co_await agent_scope.ReadAsync("refresh");
    Check(r_auth.Succeeded() && r_auth.Value()->AsUtf8View() == "r-tok", "Auth scope mismatch");
    Check(r_agent.Succeeded() && r_agent.Value()->AsUtf8View() == "a-tok", "Agent scope mismatch");

    auto list_auth = co_await auth_scope.ListKeysAsync();
    Check(list_auth.Succeeded() && list_auth->size() == 1 && list_auth.Value()[0] == "refresh",
          "ListKeysAsync mismatch");

    Check((co_await auth_scope.ClearAsync()).Succeeded(), "ClearAsync auth failed");
    Check(!(co_await auth_scope.ContainsAsync("refresh")).Value(), "Auth scope should be empty after ClearAsync");
    Check((co_await agent_scope.ContainsAsync("refresh")).Value(),
          "Clearing auth scope must not affect agentkit scope");

    const auto bad_empty = co_await storage->WriteAsync("", ss::SecretBytes::FromUtf8("x"));
    Check(!bad_empty.Succeeded() && bad_empty.Error().code == ss::ErrorCode::InvalidArgument,
          "Empty key must fail with InvalidArgument");

    std::string nul_key("a\0b", 3);
    const auto bad_nul = co_await storage->WriteAsync(nul_key, ss::SecretBytes::FromUtf8("x"));
    Check(!bad_nul.Succeeded() && bad_nul.Error().code == ss::ErrorCode::InvalidArgument,
          "NUL byte in key must fail with InvalidArgument");

    Bytes huge(ss::kMaxValueBytes + 1, std::byte{0x42});
    const auto bad_size = co_await storage->WriteAsync("big", ss::SecretBytes::Take(std::move(huge)));
    Check(!bad_size.Succeeded() && bad_size.Error().code == ss::ErrorCode::InvalidArgument,
          "Oversized secret must fail with InvalidArgument");

    const auto bad_prompt = co_await biometrics->AuthenticateAsync(window, {.reason = ""});
    Check(!bad_prompt.Succeeded() && bad_prompt.Error().code == ss::ErrorCode::InvalidArgument,
          "Empty AuthPrompt::reason must fail with InvalidArgument");

    Check((co_await storage->WriteAsync("bio_secret", ss::SecretBytes::FromUtf8("vault-key"),
                                        {.accessibility = ss::Accessibility::WhenUnlockedThisDeviceOnly,
                                         .verification = ss::UserVerification::BiometryCurrentSet}))
              .Succeeded(),
          "Writing BiometryCurrentSet entry failed");

    const auto no_prompt_read = co_await storage->ReadAsync("bio_secret");
    Check(!no_prompt_read.Succeeded() && no_prompt_read.Error().code == ss::ErrorCode::InvalidArgument,
          "Reading biometric entry without prompt must return InvalidArgument");

    const auto ok_bio_read = co_await storage->ReadAsync(
        "bio_secret", {.owner = window, .prompt = ss::AuthPrompt{.reason = "Unlock vault"}});
    Check(ok_bio_read.Succeeded() && ok_bio_read->has_value() && ok_bio_read.Value()->AsUtf8View() == "vault-key",
          "Biometric read should succeed");

    control->SetNextAuthResult(
        ss::SecureStorageResult<ss::AuthOutcome>::Failure({ss::ErrorCode::UserCanceled, "Canceled"}));
    const auto canceled_read = co_await storage->ReadAsync(
        "bio_secret", {.owner = window, .prompt = ss::AuthPrompt{.reason = "Unlock vault"}});
    Check(!canceled_read.Succeeded() && canceled_read.Error().code == ss::ErrorCode::UserCanceled,
          "Simulated UserCanceled should propagate");

    control->SetLocked(true);
    const auto locked_read = co_await storage->ReadAsync("api_key");
    Check(!locked_read.Succeeded() && locked_read.Error().code == ss::ErrorCode::StorageLocked,
          "Locked storage must return StorageLocked");
    control->SetLocked(false);

    control->SimulateBiometricEnrollmentChange();
    const auto inv_read = co_await storage->ReadAsync(
        "bio_secret", {.owner = window, .prompt = ss::AuthPrompt{.reason = "Unlock vault"}});
    Check(!inv_read.Succeeded() && inv_read.Error().code == ss::ErrorCode::KeyInvalidated,
          "BiometryCurrentSet entry must return KeyInvalidated after enrollment change");

    Check((co_await storage->WriteAsync("passcode_secret", ss::SecretBytes::FromUtf8("pin-only"),
                                        {.accessibility = ss::Accessibility::WhenPasscodeSetThisDeviceOnly}))
              .Succeeded(),
          "Writing WhenPasscodeSetThisDeviceOnly entry failed");
    control->SimulatePasscodeRemoved();
    const auto pin_inv = co_await storage->ReadAsync("passcode_secret");
    Check(!pin_inv.Succeeded() && pin_inv.Error().code == ss::ErrorCode::KeyInvalidated,
          "WhenPasscodeSetThisDeviceOnly entry must return KeyInvalidated after passcode removal");

    control->SetBiometricAvailability(ss::BiometricAvailability::Available);
    const auto auth_ok = co_await biometrics->AuthenticateAsync(window, {.title = "Confirm", .reason = "Approve"});
    Check(auth_ok.Succeeded() && auth_ok->method == ss::AuthMethod::Biometry,
          "Standalone Biometrics::AuthenticateAsync should succeed");
  });
}

std::shared_ptr<ss::SecureStorage> g_leaked_storage;
std::shared_ptr<ss::Biometrics> g_leaked_biometrics;

View CaptureServicesRoot() {
  g_leaked_storage = UseService<ss::SecureStorage>();
  g_leaked_biometrics = UseService<ss::Biometrics>();
  return Text("shutdown-test");
}

void TestClosedAfterRuntimeShutdown() {
  g_leaked_storage.reset();
  g_leaked_biometrics.reset();

  {
    const Application app{CaptureServicesRoot, {.application_hooks = {sst::MakeInMemoryHook()}}};
    huxerui::testing::UiTest ui(app, {.viewport = {200.0F, 100.0F}});
    ui.Pump();
  }

  auto leaked_storage = std::move(g_leaked_storage);
  auto leaked_biometrics = std::move(g_leaked_biometrics);

  Check(leaked_storage != nullptr && leaked_biometrics != nullptr, "Services were not captured");
  RunAsyncInUiTest(sst::MakeInMemoryHook(), [leaked_storage, leaked_biometrics](WindowHandle) -> Task<void> {
    const auto r = co_await leaked_storage->QueryCapabilitiesAsync();
    Check(!r.Succeeded() && r.Error().code == ss::ErrorCode::Closed,
          "Stale SecureStorage handle must return Closed after runtime shutdown");
    const auto b = co_await leaked_biometrics->QueryCapabilitiesAsync();
    Check(!b.Succeeded() && b.Error().code == ss::ErrorCode::Closed,
          "Stale Biometrics handle must return Closed after runtime shutdown");
  });
}

Task<void> RunCommonLiveStorageRoundTrip(std::shared_ptr<ss::SecureStorage> storage) {
  Bytes large_binary(4096);
  for (std::size_t i = 0; i < large_binary.size(); ++i) {
    large_binary[i] = static_cast<std::byte>(i & 0xFFu);
  }
  const auto w1 = co_await storage->WriteAsync("large_jwt", ss::SecretBytes::Take(std::move(large_binary)));
  Check(w1.Succeeded(), "Live backend write of 4 KiB binary secret failed");

  const auto dup =
      co_await storage->WriteAsync("large_jwt", ss::SecretBytes::FromUtf8("overwrite"), {.overwrite = false});
  Check(!dup.Succeeded() && dup.Error().code == ss::ErrorCode::AlreadyExists,
        "Live backend overwrite=false must return AlreadyExists");

  auto scoped = storage->WithScope("oauth");
  const auto w2 = co_await scoped.WriteAsync("token", ss::SecretBytes::FromUtf8("oauth-refresh-xyz"));
  Check(w2.Succeeded(), "Live backend scoped write failed");

  auto r1 = co_await storage->ReadAsync("large_jwt");
  Check(r1.Succeeded() && r1->has_value(), "Live backend read of 4 KiB binary secret failed");
  Check(r1.Value()->Size() == 4096, "Live backend secret size mismatch");
  Check(r1.Value()->AsBytes()[0] == std::byte{0x00} && r1.Value()->AsBytes()[255] == std::byte{0xFF},
        "Live backend binary secret content mismatch");

  auto keys = co_await scoped.ListKeysAsync();
  Check(keys.Succeeded() && keys->size() == 1 && keys.Value()[0] == "token", "Live backend ListKeysAsync mismatch");

  auto r2 = co_await scoped.ReadAsync("token");
  Check(r2.Succeeded() && r2->has_value() && r2.Value()->AsUtf8View() == "oauth-refresh-xyz",
        "Live backend scoped read mismatch");

  const auto del = co_await scoped.DeleteAsync("token");
  Check(del.Succeeded() && del.Value(), "Live backend DeleteAsync failed");
  Check(!(co_await scoped.ContainsAsync("token")).Value(), "Deleted key must not exist in ContainsAsync");

  Check((co_await storage->ClearAsync()).Succeeded(), "Live backend ClearAsync failed");
  Check(!(co_await storage->ContainsAsync("large_jwt")).Value(), "Default scope should be empty after ClearAsync");
}

#if defined(_WIN32)
void TestWindowsPlatformBackend() {
  const std::string test_service = MakeUniqueServiceName("huxerui_ss_win_test");

  RunAsyncInUiTest(ss::MakeInstallHook({.service_name = test_service}), [](WindowHandle) -> Task<void> {
    auto storage = UseService<ss::SecureStorage>();
    auto biometrics = UseService<ss::Biometrics>();

    const auto caps = co_await storage->QueryCapabilitiesAsync();
    Check(caps.Succeeded(), "Windows QueryCapabilitiesAsync failed");
    Check(caps->availability == ss::StorageAvailability::Available, "Windows storage should be Available");
    Check(caps->backend == ss::StorageBackendKind::WindowsDpapi, "Expected WindowsDpapi backend");
    Check(caps->max_value_bytes == ss::kMaxValueBytes, "Expected 64 KiB max_value_bytes");

    const auto bcaps = co_await biometrics->QueryCapabilitiesAsync();
    Check(bcaps.Succeeded(), "Windows Biometrics::QueryCapabilitiesAsync failed");
    Check(!bcaps->supports_biometry_only, "Windows Hello must report supports_biometry_only=false");

    const auto unsupported_acc = co_await storage->WriteAsync(
        "k", ss::SecretBytes::FromUtf8("v"), {.accessibility = ss::Accessibility::AfterFirstUnlockThisDeviceOnly});
    Check(!unsupported_acc.Succeeded() && unsupported_acc.Error().code == ss::ErrorCode::Unsupported,
          "Unsupported Accessibility on Windows must return Unsupported");

    const auto unsupported_ver = co_await storage->WriteAsync(
        "k", ss::SecretBytes::FromUtf8("v"), {.verification = ss::UserVerification::BiometryCurrentSet});
    Check(!unsupported_ver.Succeeded() && unsupported_ver.Error().code == ss::ErrorCode::Unsupported,
          "BiometryCurrentSet on Windows must return Unsupported");

    Bytes large_binary(4096);
    for (std::size_t i = 0; i < large_binary.size(); ++i) {
      large_binary[i] = static_cast<std::byte>(i & 0xFFu);
    }
    Check((co_await storage->WriteAsync("persisted_jwt", ss::SecretBytes::Take(std::move(large_binary)))).Succeeded(),
          "Windows DPAPI write failed");
    Check((co_await storage->WithScope("oauth").WriteAsync("token", ss::SecretBytes::FromUtf8("oauth-refresh-xyz")))
              .Succeeded(),
          "Windows DPAPI scoped write failed");
  });

  RunAsyncInUiTest(ss::MakeInstallHook({.service_name = test_service}), [](WindowHandle) -> Task<void> {
    auto storage = UseService<ss::SecureStorage>();
    auto r1 = co_await storage->ReadAsync("persisted_jwt");
    Check(r1.Succeeded() && r1->has_value() && r1.Value()->Size() == 4096,
          "Persisted 4 KiB secret missing across restart");
    Check(r1.Value()->AsBytes()[0] == std::byte{0x00} && r1.Value()->AsBytes()[255] == std::byte{0xFF},
          "Persisted binary secret content mismatch");

    auto scoped = storage->WithScope("oauth");
    auto keys = co_await scoped.ListKeysAsync();
    Check(keys.Succeeded() && keys->size() == 1 && keys.Value()[0] == "token", "Windows ListKeysAsync mismatch");
    Check((co_await scoped.DeleteAsync("token")).Value(), "Windows DeleteAsync failed");
    Check((co_await storage->ClearAsync()).Succeeded(), "Windows ClearAsync failed");
    Check(!(co_await storage->ContainsAsync("persisted_jwt")).Value(),
          "Default scope should be empty after ClearAsync");
  });
}

#elif defined(__APPLE__) && TARGET_OS_IPHONE
void TestIosPlatformBackend() {
  const std::string test_service = MakeUniqueServiceName("org.huxerui.ss.ios.test");

  RunAsyncInUiTest(ss::MakeInstallHook({.service_name = test_service}), [](WindowHandle) -> Task<void> {
    auto storage = UseService<ss::SecureStorage>();
    auto biometrics = UseService<ss::Biometrics>();

    const auto caps = co_await storage->QueryCapabilitiesAsync();
    Check(caps.Succeeded(), "iOS QueryCapabilitiesAsync failed");
    Check(caps->availability == ss::StorageAvailability::Available, "iOS Keychain should be Available");
    Check(caps->backend == ss::StorageBackendKind::AppleDataProtectionKeychain,
          "Expected AppleDataProtectionKeychain on iOS");
    Check(caps->hardware_backed.value_or(false), "iOS Keychain should report hardware_backed=true");
    Check(caps->biometric_binding == ss::BiometricBindingStrength::HardwareBacked,
          "iOS Keychain should report HardwareBacked biometric binding");

    const auto bcaps = co_await biometrics->QueryCapabilitiesAsync();
    Check(bcaps.Succeeded(), "iOS Biometrics::QueryCapabilitiesAsync failed");
    Check(bcaps->supports_enrollment_invalidation, "iOS should support enrollment invalidation");

    co_await RunCommonLiveStorageRoundTrip(storage);

    const auto bg_write = co_await storage->WriteAsync(
        "bg_token", ss::SecretBytes::FromUtf8("after-first-unlock"),
        {.accessibility = ss::Accessibility::AfterFirstUnlockThisDeviceOnly});
    Check(bg_write.Succeeded(), "iOS AfterFirstUnlockThisDeviceOnly write failed");
    const auto bg_read = co_await storage->ReadAsync("bg_token");
    Check(bg_read.Succeeded() && bg_read->has_value() && bg_read.Value()->AsUtf8View() == "after-first-unlock",
          "iOS AfterFirstUnlockThisDeviceOnly read failed");
    Check((co_await storage->ClearAsync()).Succeeded(), "iOS ClearAsync failed");
  });
}

#elif defined(__APPLE__)
void TestMacosPlatformBackend() {
  const std::string test_service = MakeUniqueServiceName("org.huxerui.ss.macos.test");

  RunAsyncInUiTest(ss::MakeInstallHook({.service_name = test_service}), [](WindowHandle) -> Task<void> {
    auto storage = UseService<ss::SecureStorage>();
    auto biometrics = UseService<ss::Biometrics>();

    const auto caps = co_await storage->QueryCapabilitiesAsync();
    Check(caps.Succeeded(), "macOS QueryCapabilitiesAsync failed");
    Check(caps->availability == ss::StorageAvailability::Available, "macOS Keychain should be Available");
    const bool has_dp = caps->backend == ss::StorageBackendKind::AppleDataProtectionKeychain;
    Check(has_dp || caps->backend == ss::StorageBackendKind::AppleKeychain,
          "Unexpected macOS storage backend kind");

    const auto bcaps = co_await biometrics->QueryCapabilitiesAsync();
    Check(bcaps.Succeeded(), "macOS Biometrics::QueryCapabilitiesAsync failed");

    co_await RunCommonLiveStorageRoundTrip(storage);

    if (!has_dp) {
      const auto bio_write = co_await storage->WriteAsync(
          "dp_only", ss::SecretBytes::FromUtf8("secret"),
          {.verification = ss::UserVerification::BiometryCurrentSet});
      Check(!bio_write.Succeeded() && bio_write.Error().code == ss::ErrorCode::NotConfigured,
            "Unsigned macOS Keychain must return NotConfigured for BiometryCurrentSet");
    } else {
      const auto bg_write = co_await storage->WriteAsync(
          "bg_token", ss::SecretBytes::FromUtf8("after-first-unlock"),
          {.accessibility = ss::Accessibility::AfterFirstUnlockThisDeviceOnly});
      Check(bg_write.Succeeded(), "Signed macOS Data Protection Keychain write failed");
      Check((co_await storage->ClearAsync()).Succeeded(), "macOS ClearAsync failed");
    }
  });
}

#elif defined(__ANDROID__)
void TestAndroidPlatformBackend() {
  const std::string test_service = MakeUniqueServiceName("org.huxerui.ss.android.test");

  RunAsyncInUiTest(ss::MakeInstallHook({.service_name = test_service}), [](WindowHandle) -> Task<void> {
    auto storage = UseService<ss::SecureStorage>();
    auto biometrics = UseService<ss::Biometrics>();

    const auto caps = co_await storage->QueryCapabilitiesAsync();
    Check(caps.Succeeded(), "Android QueryCapabilitiesAsync failed");
    Check(caps->backend == ss::StorageBackendKind::AndroidKeystore, "Expected AndroidKeystore backend");
    Check(caps->max_value_bytes == ss::kMaxValueBytes, "Expected 64 KiB max_value_bytes");

    const auto bcaps = co_await biometrics->QueryCapabilitiesAsync();
    Check(bcaps.Succeeded(), "Android Biometrics::QueryCapabilitiesAsync failed");

    if (caps->availability == ss::StorageAvailability::Available) {
      co_await RunCommonLiveStorageRoundTrip(storage);
      const auto bg_write = co_await storage->WriteAsync(
          "bg_token", ss::SecretBytes::FromUtf8("after-first-unlock"),
          {.accessibility = ss::Accessibility::AfterFirstUnlockThisDeviceOnly});
      Check(bg_write.Succeeded(), "Android AfterFirstUnlockThisDeviceOnly write failed");
      Check((co_await storage->ClearAsync()).Succeeded(), "Android ClearAsync failed");
    }
  });
}

#elif defined(__linux__)
void TestLinuxPlatformBackend() {
  const std::string test_service = MakeUniqueServiceName("org.huxerui.ss.linux.test");

  RunAsyncInUiTest(ss::MakeInstallHook({.service_name = test_service}), [](WindowHandle window) -> Task<void> {
    auto storage = UseService<ss::SecureStorage>();
    auto biometrics = UseService<ss::Biometrics>();

    const auto caps = co_await storage->QueryCapabilitiesAsync();
    Check(caps.Succeeded(), "Linux QueryCapabilitiesAsync failed");
    Check(caps->backend == ss::StorageBackendKind::LinuxSecretService, "Expected LinuxSecretService backend");

    const auto bcaps = co_await biometrics->QueryCapabilitiesAsync();
    Check(bcaps.Succeeded() && bcaps->availability == ss::BiometricAvailability::Unsupported,
          "Linux Biometrics must report Unsupported");

    const auto bio_auth = co_await biometrics->AuthenticateAsync(window, {.reason = "Verify"});
    Check(!bio_auth.Succeeded() && bio_auth.Error().code == ss::ErrorCode::Unsupported,
          "Linux Biometrics::AuthenticateAsync must fail closed with Unsupported");

    const auto bad_acc = co_await storage->WriteAsync(
        "k", ss::SecretBytes::FromUtf8("v"), {.accessibility = ss::Accessibility::AfterFirstUnlockThisDeviceOnly});
    Check(!bad_acc.Succeeded() && bad_acc.Error().code == ss::ErrorCode::Unsupported,
          "Unsupported Accessibility on Linux must return Unsupported");

    const auto bad_ver = co_await storage->WriteAsync(
        "k", ss::SecretBytes::FromUtf8("v"), {.verification = ss::UserVerification::BiometryOrDeviceCredential});
    Check(!bad_ver.Succeeded() && bad_ver.Error().code == ss::ErrorCode::Unsupported,
          "Biometric UserVerification on Linux must return Unsupported");

    if (caps->availability == ss::StorageAvailability::Available) {
      co_await RunCommonLiveStorageRoundTrip(storage);
    } else if (caps->availability == ss::StorageAvailability::Unavailable) {
      const auto write_res = co_await storage->WriteAsync("headless_key", ss::SecretBytes::FromUtf8("v"));
      Check(!write_res.Succeeded() && write_res.Error().code == ss::ErrorCode::ServiceUnavailable,
            "Headless Linux without Secret Service must fail closed with ServiceUnavailable");
    }
  });
}

#elif defined(__EMSCRIPTEN__)
void TestWebPlatformBackend() {
  RunAsyncInUiTest(ss::Install, [](WindowHandle window) -> Task<void> {
    auto storage = UseService<ss::SecureStorage>();
    auto biometrics = UseService<ss::Biometrics>();

    const auto scaps = co_await storage->QueryCapabilitiesAsync();
    Check(scaps.Succeeded(), "Web Storage QueryCapabilitiesAsync should succeed with Unsupported snapshot");
    Check(scaps->availability == ss::StorageAvailability::Unsupported, "Web storage must report Unsupported");
    Check(scaps->backend == ss::StorageBackendKind::Unsupported, "Web storage backend must be Unsupported");
    Check(scaps->max_value_bytes == 0, "Web storage max_value_bytes must be 0");

    const auto bcaps = co_await biometrics->QueryCapabilitiesAsync();
    Check(bcaps.Succeeded() && bcaps->availability == ss::BiometricAvailability::Unsupported,
          "Web biometrics must report Unsupported");

    Check((co_await storage->WriteAsync("k", ss::SecretBytes::FromUtf8("v"))).Error().code == ss::ErrorCode::Unsupported,
          "Web WriteAsync must fail closed with Unsupported");
    Check((co_await storage->ReadAsync("k")).Error().code == ss::ErrorCode::Unsupported,
          "Web ReadAsync must fail closed with Unsupported");
    Check((co_await storage->ContainsAsync("k")).Error().code == ss::ErrorCode::Unsupported,
          "Web ContainsAsync must fail closed with Unsupported");
    Check((co_await storage->DeleteAsync("k")).Error().code == ss::ErrorCode::Unsupported,
          "Web DeleteAsync must fail closed with Unsupported");
    Check((co_await storage->ListKeysAsync()).Error().code == ss::ErrorCode::Unsupported,
          "Web ListKeysAsync must fail closed with Unsupported");
    Check((co_await storage->ClearAsync()).Error().code == ss::ErrorCode::Unsupported,
          "Web ClearAsync must fail closed with Unsupported");
    Check((co_await biometrics->AuthenticateAsync(window, {.reason = "Verify"})).Error().code ==
              ss::ErrorCode::Unsupported,
          "Web AuthenticateAsync must fail closed with Unsupported");
  });
}
#endif

} // namespace

int main() {
  try {
    TestSecretBytes();
    std::cout << "[PASS] TestSecretBytes\n";
    TestInMemoryContract();
    std::cout << "[PASS] TestInMemoryContract\n";
    TestClosedAfterRuntimeShutdown();
    std::cout << "[PASS] TestClosedAfterRuntimeShutdown\n";
#if defined(_WIN32)
    TestWindowsPlatformBackend();
    std::cout << "[PASS] TestWindowsPlatformBackend\n";
#elif defined(__APPLE__) && TARGET_OS_IPHONE
    TestIosPlatformBackend();
    std::cout << "[PASS] TestIosPlatformBackend\n";
#elif defined(__APPLE__)
    TestMacosPlatformBackend();
    std::cout << "[PASS] TestMacosPlatformBackend\n";
#elif defined(__ANDROID__)
    TestAndroidPlatformBackend();
    std::cout << "[PASS] TestAndroidPlatformBackend\n";
#elif defined(__linux__)
    TestLinuxPlatformBackend();
    std::cout << "[PASS] TestLinuxPlatformBackend\n";
#elif defined(__EMSCRIPTEN__)
    TestWebPlatformBackend();
    std::cout << "[PASS] TestWebPlatformBackend\n";
#endif
    std::cout << "All SecureStorage tests passed.\n";
    return 0;
  } catch (const std::exception& ex) {
    std::cerr << "[FAIL] " << ex.what() << "\n";
    return 1;
  }
}
