#include <huxerui/huxerui.h>
#include <huxerui/securestorage.h>

#include <string>
#include <utility>

using namespace huxerui;
namespace ss = huxerui::securestorage;

namespace {

std::string DescribeStorageAvailability(ss::StorageAvailability value) {
  switch (value) {
    case ss::StorageAvailability::Available:
      return "Available";
    case ss::StorageAvailability::Locked:
      return "Locked";
    case ss::StorageAvailability::Unavailable:
      return "Unavailable";
    case ss::StorageAvailability::NotConfigured:
      return "NotConfigured";
    case ss::StorageAvailability::Unsupported:
      return "Unsupported";
  }
  return "Unknown";
}

std::string DescribeBiometricAvailability(ss::BiometricAvailability value) {
  switch (value) {
    case ss::BiometricAvailability::Available:
      return "Available";
    case ss::BiometricAvailability::NoHardware:
      return "NoHardware";
    case ss::BiometricAvailability::NotEnrolled:
      return "NotEnrolled";
    case ss::BiometricAvailability::PasscodeNotSet:
      return "PasscodeNotSet";
    case ss::BiometricAvailability::Disabled:
      return "Disabled";
    case ss::BiometricAvailability::Lockout:
      return "Lockout";
    case ss::BiometricAvailability::NotConfigured:
      return "NotConfigured";
    case ss::BiometricAvailability::Unsupported:
      return "Unsupported";
  }
  return "Unknown";
}

} // namespace

View App() {
  auto storage = UseService<ss::SecureStorage>();
  auto biometrics = UseService<ss::Biometrics>();
  auto tasks = UseTaskScope();
  auto window = UseWindow();

  auto storage_summary = UseState(std::string("Storage: querying..."));
  auto bio_summary = UseState(std::string("Biometrics: querying..."));
  auto status = UseState(std::string("Ready"));
  auto initialized = UseState(false);

  Lifecycle([storage, biometrics, tasks, storage_summary, bio_summary, initialized]() mutable {
    if (!initialized.Get()) {
      initialized = true;
      (void)tasks.Launch([storage, biometrics, storage_summary, bio_summary]() -> Task<void> {
        const auto sc = co_await storage->QueryCapabilitiesAsync();
        storage_summary = sc.Succeeded()
                              ? ("Storage: " + DescribeStorageAvailability(sc->availability) + " (max " +
                                 std::to_string(sc->max_value_bytes) + " bytes)")
                              : ("Storage query failed: " + sc.Error().message);

        const auto bc = co_await biometrics->QueryCapabilitiesAsync();
        bio_summary = bc.Succeeded() ? ("Biometrics: " + DescribeBiometricAvailability(bc->availability))
                                     : ("Biometrics query failed: " + bc.Error().message);
      });
    }
    return [] {};
  });

  return Column{
      Text("HuxerUI SecureStorage Preview"),
      Text(storage_summary),
      Text(bio_summary),
      Text(status),
      Row{
          Button("Write Demo Token").OnClick([storage, tasks, status] {
            (void)tasks.Launch([storage, status]() -> Task<void> {
              auto scoped = storage->WithScope("preview");
              const auto res =
                  co_await scoped.WriteAsync("demo_token", ss::SecretBytes::FromUtf8("huxerui-demo-secret-value"));
              status = res.Succeeded() ? std::string("Wrote demo_token in scope 'preview'") : res.Error().message;
            });
          }),
          Button("Read Demo Token").OnClick([storage, tasks, status] {
            (void)tasks.Launch([storage, status]() -> Task<void> {
              auto scoped = storage->WithScope("preview");
              const auto res = co_await scoped.ReadAsync("demo_token");
              if (!res.Succeeded()) {
                status = "Read failed: " + res.Error().message;
              } else if (!res->has_value()) {
                status = "demo_token is not stored";
              } else {
                status = "Read demo_token (" + std::to_string(res.Value()->Size()) + " bytes)";
              }
            });
          }),
          Button("Delete Demo Token").OnClick([storage, tasks, status] {
            (void)tasks.Launch([storage, status]() -> Task<void> {
              auto scoped = storage->WithScope("preview");
              const auto res = co_await scoped.DeleteAsync("demo_token");
              if (!res.Succeeded()) {
                status = "Delete failed: " + res.Error().message;
              } else {
                status = res.Value() ? "Deleted demo_token" : "demo_token was already absent";
              }
            });
          }),
          Button("Authenticate").OnClick([biometrics, tasks, window, status] {
            (void)tasks.Launch([biometrics, window, status]() -> Task<void> {
              const auto res = co_await biometrics->AuthenticateAsync(
                  window, {.title = "SecureStorage Preview", .reason = "Verify your identity"});
              status = res.Succeeded() ? std::string("Authentication succeeded")
                                       : ("Authentication failed: " + res.Error().message);
            });
          }),
      },
  };
}

const Application application{
    App,
    {
        .window = {
            .title = "SecureStorage Preview",
        },
        .application_hooks = {huxerui::securestorage::Install},
    },
};
