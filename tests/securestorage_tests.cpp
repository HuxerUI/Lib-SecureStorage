#include <huxerui/huxerui.h>
#include <huxerui/securestorage.h>
#include <huxerui/testing/ui_test.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstring>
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

using namespace huxerui;
namespace ss = huxerui::securestorage;

namespace {

void Check(bool condition, std::string_view message) {
  if (!condition) {
    throw std::runtime_error(std::string("Test assertion failed: ") + std::string(message));
  }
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
    testing::UiTest ui(app, {.viewport = {320.0F, 240.0F}});

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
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
  RunAsyncInUiTest(ss::MakeInMemoryTestHook(), [](WindowHandle window) -> Task<void> {
                     auto storage = UseService<ss::SecureStorage>();
                     auto biometrics = UseService<ss::Biometrics>();
                     auto control = UseService<ss::InMemoryTestHandle>();

                     // 1. Capabilities
                     const auto scaps = co_await storage->QueryCapabilitiesAsync();
                     Check(scaps.Succeeded(), "QueryCapabilitiesAsync failed");
                     Check(scaps->availability == ss::StorageAvailability::Available, "Expected Available");
                     Check(scaps->backend == ss::StorageBackendKind::InMemoryTest, "Expected InMemoryTest backend");
                     Check(scaps->max_value_bytes == ss::kMaxValueBytes, "Unexpected max_value_bytes");

                     const auto bcaps = co_await biometrics->QueryCapabilitiesAsync();
                     Check(bcaps.Succeeded(), "Biometrics::QueryCapabilitiesAsync failed");
                     Check(bcaps->availability == ss::BiometricAvailability::Available,
                           "Expected BiometricAvailability::Available");

                     // 2. Missing key returns success with std::nullopt
                     auto missing = co_await storage->ReadAsync("nonexistent");
                     Check(missing.Succeeded() && !missing->has_value(), "Missing key should yield empty optional");

                     auto contains_missing = co_await storage->ContainsAsync("nonexistent");
                     Check(contains_missing.Succeeded() && !contains_missing.Value(),
                           "ContainsAsync should be false for missing key");

                     auto del_missing = co_await storage->DeleteAsync("nonexistent");
                     Check(del_missing.Succeeded() && !del_missing.Value(),
                           "DeleteAsync on missing key should succeed with false");

                     // 3. Basic write / read / overwrite=false / delete
                     const auto w1 = co_await storage->WriteAsync("api_key", ss::SecretBytes::FromUtf8("sk-12345"));
                     Check(w1.Succeeded(), "WriteAsync failed");

                     const auto w_dup = co_await storage->WriteAsync(
                         "api_key", ss::SecretBytes::FromUtf8("sk-99999"), {.overwrite = false});
                     Check(!w_dup.Succeeded() && w_dup.Error().code == ss::ErrorCode::AlreadyExists,
                           "overwrite=false must fail with AlreadyExists");

                     auto r1 = co_await storage->ReadAsync("api_key");
                     Check(r1.Succeeded() && r1->has_value(), "ReadAsync failed");
                     Check(r1.Value()->AsUtf8View() == "sk-12345", "Read value mismatch");

                     // 4. Scope isolation and ClearAsync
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
                     Check(!(co_await auth_scope.ContainsAsync("refresh")).Value(),
                           "Auth scope should be empty after ClearAsync");
                     Check((co_await agent_scope.ContainsAsync("refresh")).Value(),
                           "Clearing auth scope must not affect agentkit scope");

                     // 5. Validation rules (empty key, NUL byte, oversized payload, empty reason)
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

                     // 6. Lockout / StorageLocked / BiometryCurrentSet / PasscodeRemoved
                     Check((co_await storage->WriteAsync(
                                "bio_secret", ss::SecretBytes::FromUtf8("vault-key"),
                                {.accessibility = ss::Accessibility::WhenUnlockedThisDeviceOnly,
                                 .verification = ss::UserVerification::BiometryCurrentSet}))
                               .Succeeded(),
                           "Writing BiometryCurrentSet entry failed");

                     // Reading biometric item without prompt must fail with InvalidArgument
                     const auto no_prompt_read = co_await storage->ReadAsync("bio_secret");
                     Check(!no_prompt_read.Succeeded() &&
                               no_prompt_read.Error().code == ss::ErrorCode::InvalidArgument,
                           "Reading biometric entry without prompt must return InvalidArgument");

                     // Reading biometric item with prompt succeeds
                     const auto ok_bio_read = co_await storage->ReadAsync(
                         "bio_secret", {.owner = window, .prompt = ss::AuthPrompt{.reason = "Unlock vault"}});
                     Check(ok_bio_read.Succeeded() && ok_bio_read->has_value() &&
                               ok_bio_read.Value()->AsUtf8View() == "vault-key",
                           "Biometric read should succeed");

                     // UserCanceled simulation
                     control->SetNextAuthResult(
                         ss::SecureStorageResult<ss::AuthOutcome>::Failure({ss::ErrorCode::UserCanceled, "Canceled"}));
                     const auto canceled_read = co_await storage->ReadAsync(
                         "bio_secret", {.owner = window, .prompt = ss::AuthPrompt{.reason = "Unlock vault"}});
                     Check(!canceled_read.Succeeded() && canceled_read.Error().code == ss::ErrorCode::UserCanceled,
                           "Simulated UserCanceled should propagate");

                     // Locked device blocks WhenUnlockedThisDeviceOnly
                     control->SetLocked(true);
                     const auto locked_read = co_await storage->ReadAsync("api_key");
                     Check(!locked_read.Succeeded() && locked_read.Error().code == ss::ErrorCode::StorageLocked,
                           "Locked storage must return StorageLocked");
                     control->SetLocked(false);

                     // Biometric enrollment change invalidates BiometryCurrentSet
                     control->SimulateBiometricEnrollmentChange();
                     const auto inv_read = co_await storage->ReadAsync(
                         "bio_secret", {.owner = window, .prompt = ss::AuthPrompt{.reason = "Unlock vault"}});
                     Check(!inv_read.Succeeded() && inv_read.Error().code == ss::ErrorCode::KeyInvalidated,
                           "BiometryCurrentSet entry must return KeyInvalidated after enrollment change");

                     // Passcode removal invalidates WhenPasscodeSetThisDeviceOnly
                     Check((co_await storage->WriteAsync(
                                "passcode_secret", ss::SecretBytes::FromUtf8("pin-only"),
                                {.accessibility = ss::Accessibility::WhenPasscodeSetThisDeviceOnly}))
                               .Succeeded(),
                           "Writing WhenPasscodeSetThisDeviceOnly entry failed");
                     control->SimulatePasscodeRemoved();
                     const auto pin_inv = co_await storage->ReadAsync("passcode_secret");
                     Check(!pin_inv.Succeeded() && pin_inv.Error().code == ss::ErrorCode::KeyInvalidated,
                           "WhenPasscodeSetThisDeviceOnly entry must return KeyInvalidated after passcode removal");

                     // Standalone Biometrics::AuthenticateAsync
                     control->SetBiometricAvailability(ss::BiometricAvailability::Available);
                     const auto auth_ok =
                         co_await biometrics->AuthenticateAsync(window, {.title = "Confirm", .reason = "Approve"});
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
    const Application app{CaptureServicesRoot, {.application_hooks = {ss::MakeInMemoryTestHook()}}};
    testing::UiTest ui(app, {.viewport = {200.0F, 100.0F}});
    ui.Pump();
  }

  auto leaked_storage = std::move(g_leaked_storage);
  auto leaked_biometrics = std::move(g_leaked_biometrics);

  // After UiTest / Runtime teardown, handles must report ErrorCode::Closed when awaited.
  Check(leaked_storage != nullptr && leaked_biometrics != nullptr, "Services were not captured");
  RunAsyncInUiTest(ss::MakeInMemoryTestHook(), [leaked_storage, leaked_biometrics](WindowHandle) -> Task<void> {
    const auto r = co_await leaked_storage->QueryCapabilitiesAsync();
    Check(!r.Succeeded() && r.Error().code == ss::ErrorCode::Closed,
          "Stale SecureStorage handle must return Closed after runtime shutdown");
    const auto b = co_await leaked_biometrics->QueryCapabilitiesAsync();
    Check(!b.Succeeded() && b.Error().code == ss::ErrorCode::Closed,
          "Stale Biometrics handle must return Closed after runtime shutdown");
  });
}

#if defined(_WIN32)
void TestWindowsDpapiBackendRoundTrip() {
  const auto unique_id = std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + "_" +
                         std::to_string(std::random_device{}());
  const std::string test_service = "huxerui_ss_test_" + unique_id;

  // Session 1: Write secrets in two scopes using real Windows DPAPI backend
  RunAsyncInUiTest(ss::MakeInstallHook({.service_name = test_service}), [](WindowHandle) -> Task<void> {
                     auto storage = UseService<ss::SecureStorage>();
                     auto biometrics = UseService<ss::Biometrics>();

                     const auto caps = co_await storage->QueryCapabilitiesAsync();
                     Check(caps.Succeeded(), "Windows QueryCapabilitiesAsync failed");
                     Check(caps->availability == ss::StorageAvailability::Available, "Windows storage should be Ready");
                     Check(caps->backend == ss::StorageBackendKind::WindowsDpapi, "Expected WindowsDpapi backend");
                     Check(caps->max_value_bytes == ss::kMaxValueBytes, "Expected 64 KiB max_value_bytes");

                     const auto bcaps = co_await biometrics->QueryCapabilitiesAsync();
                     Check(bcaps.Succeeded(), "Windows Biometrics::QueryCapabilitiesAsync failed");
                     Check(!bcaps->supports_biometry_only, "Windows Hello must report supports_biometry_only=false");

                     // Unsupported policies must fail closed (no silent downgrade)
                     const auto unsupported_acc = co_await storage->WriteAsync(
                         "k", ss::SecretBytes::FromUtf8("v"),
                         {.accessibility = ss::Accessibility::AfterFirstUnlockThisDeviceOnly});
                     Check(!unsupported_acc.Succeeded() && unsupported_acc.Error().code == ss::ErrorCode::Unsupported,
                           "Unsupported Accessibility on Windows must return Unsupported");

                     const auto unsupported_ver = co_await storage->WriteAsync(
                         "k", ss::SecretBytes::FromUtf8("v"),
                         {.verification = ss::UserVerification::BiometryCurrentSet});
                     Check(!unsupported_ver.Succeeded() && unsupported_ver.Error().code == ss::ErrorCode::Unsupported,
                           "BiometryCurrentSet on Windows must return Unsupported");

                     // Binary secret with embedded nulls + >2560 bytes (proving no Credential Manager 2560B cap)
                     Bytes large_binary(4096);
                     for (std::size_t i = 0; i < large_binary.size(); ++i) {
                       large_binary[i] = static_cast<std::byte>(i & 0xFFu);
                     }
                     const auto w1 = co_await storage->WriteAsync("large_jwt", ss::SecretBytes::Take(std::move(large_binary)));
                     Check(w1.Succeeded(), "Windows DPAPI write of 4 KiB secret failed");

                     auto scoped = storage->WithScope("oauth");
                     const auto w2 = co_await scoped.WriteAsync("token", ss::SecretBytes::FromUtf8("oauth-refresh-xyz"));
                     Check(w2.Succeeded(), "Windows DPAPI scoped write failed");
                   });

  // Session 2: Reopen fresh runtime and verify persistence across restart, then clean up
  RunAsyncInUiTest(ss::MakeInstallHook({.service_name = test_service}), [](WindowHandle) -> Task<void> {
    auto storage = UseService<ss::SecureStorage>();
    auto r1 = co_await storage->ReadAsync("large_jwt");
    Check(r1.Succeeded() && r1->has_value(), "Persisted 4 KiB secret missing on reopen");
    Check(r1.Value()->Size() == 4096, "Persisted secret size mismatch");
    Check(r1.Value()->AsBytes()[0] == std::byte{0x00} && r1.Value()->AsBytes()[255] == std::byte{0xFF},
          "Persisted binary secret content mismatch");

    auto scoped = storage->WithScope("oauth");
    auto keys = co_await scoped.ListKeysAsync();
    Check(keys.Succeeded() && keys->size() == 1 && keys.Value()[0] == "token", "Windows ListKeysAsync mismatch");

    auto r2 = co_await scoped.ReadAsync("token");
    Check(r2.Succeeded() && r2->has_value() && r2.Value()->AsUtf8View() == "oauth-refresh-xyz",
          "Persisted scoped secret mismatch");

    const auto del = co_await scoped.DeleteAsync("token");
    Check(del.Succeeded() && del.Value(), "Windows DeleteAsync failed");
    Check(!(co_await scoped.ContainsAsync("token")).Value(), "Deleted key must not exist in ContainsAsync");

    Check((co_await storage->ClearAsync()).Succeeded(), "Windows ClearAsync failed");
    Check(!(co_await storage->ContainsAsync("large_jwt")).Value(), "Default scope should be empty after ClearAsync");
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
    TestWindowsDpapiBackendRoundTrip();
    std::cout << "[PASS] TestWindowsDpapiBackendRoundTrip\n";
#endif
    std::cout << "All SecureStorage tests passed.\n";
    return 0;
  } catch (const std::exception& ex) {
    std::cerr << "[FAIL] " << ex.what() << "\n";
    return 1;
  }
}
