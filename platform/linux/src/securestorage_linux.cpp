#include "../../../src/securestorage_internal.h"

#include <libsecret/secret.h>

#include <climits>
#include <cstring>
#include <filesystem>
#include <memory>
#include <stop_token>
#include <string>
#include <unistd.h>
#include <utility>
#include <vector>

namespace huxerui::securestorage::detail {
namespace {

const SecretSchema* GetSchema() noexcept {
  static const SecretSchema kSchema = {
      "org.huxerui.securestorage.v1",
      SECRET_SCHEMA_NONE,
      {
          {"service", SECRET_SCHEMA_ATTRIBUTE_STRING},
          {"scope", SECRET_SCHEMA_ATTRIBUTE_STRING},
          {"key", SECRET_SCHEMA_ATTRIBUTE_STRING},
          {nullptr, static_cast<SecretSchemaAttributeType>(0)},
      },
      0,
      nullptr,
      nullptr,
      nullptr,
      nullptr,
      nullptr,
      nullptr,
      nullptr,
  };
  return &kSchema;
}

std::string DefaultLinuxServiceName() {
  char buf[PATH_MAX] = {};
  const ssize_t len = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
  if (len <= 0) return "huxerui_app";
  buf[len] = '\0';
  const std::filesystem::path exe_path(buf);
  const std::string stem = exe_path.filename().string();
  return stem.empty() ? "huxerui_app" : stem;
}

std::string EncodeHex(std::span<const std::byte> bytes) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(bytes.size() * 2);
  for (const auto b : bytes) {
    const auto v = static_cast<unsigned char>(b);
    out.push_back(kHex[(v >> 4) & 0x0F]);
    out.push_back(kHex[v & 0x0F]);
  }
  return out;
}

SecureStorageResult<SecretBytes> DecodeHex(std::string_view hex) {
  if ((hex.size() % 2) != 0) {
    return Failure<SecretBytes>(ErrorCode::DataCorrupted, "Stored secret payload encoding is malformed");
  }
  Bytes out(hex.size() / 2);
  const auto nibble = [](char ch) -> int {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
    if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
    return -1;
  };
  for (std::size_t i = 0; i < out.size(); ++i) {
    const int hi = nibble(hex[2 * i]);
    const int lo = nibble(hex[2 * i + 1]);
    if (hi < 0 || lo < 0) {
      SecureZeroBuffer(out.data(), out.size());
      return Failure<SecretBytes>(ErrorCode::DataCorrupted, "Stored secret payload contains invalid hex characters");
    }
    out[i] = static_cast<std::byte>((hi << 4) | lo);
  }
  return SecureStorageResult<SecretBytes>::Success(SecretBytes::Take(std::move(out)));
}

SecureStorageError MapGError(const GError* error, const char* fallback_msg) {
  if (!error) return {ErrorCode::PlatformFailure, fallback_msg};
  const std::string msg = error->message ? error->message : fallback_msg;
  if (error->domain == SECRET_ERROR) {
    if (error->code == SECRET_ERROR_IS_LOCKED) {
      return {ErrorCode::StorageLocked, "The system keyring is locked: " + msg};
    }
    if (error->code == SECRET_ERROR_NO_SUCH_OBJECT) {
      return {ErrorCode::ServiceUnavailable, "The system keyring collection is unavailable: " + msg};
    }
  }
  if (error->domain == G_DBUS_ERROR) {
    if (error->code == G_DBUS_ERROR_SERVICE_UNKNOWN || error->code == G_DBUS_ERROR_SPAWN_EXEC_FAILED ||
        error->code == G_DBUS_ERROR_NO_SERVER || error->code == G_DBUS_ERROR_DISCONNECTED) {
      return {ErrorCode::ServiceUnavailable, "Freedesktop Secret Service daemon is unavailable: " + msg};
    }
    if (error->code == G_DBUS_ERROR_ACCESS_DENIED) {
      return {ErrorCode::PermissionDenied, "Access to Freedesktop Secret Service was denied: " + msg};
    }
  }
  return {ErrorCode::PlatformFailure, msg};
}

GHashTable* MakeAttributes(const std::string& service, const std::string& scope,
                           const std::optional<std::string>& key = std::nullopt) {
  GHashTable* attrs = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
  g_hash_table_insert(attrs, g_strdup("service"), g_strdup(service.c_str()));
  g_hash_table_insert(attrs, g_strdup("scope"), g_strdup(scope.c_str()));
  if (key) {
    g_hash_table_insert(attrs, g_strdup("key"), g_strdup(key->c_str()));
  }
  return attrs;
}

struct UnrefGObject {
  void operator()(gpointer obj) const noexcept {
    if (obj) g_object_unref(obj);
  }
};
using ServicePtr = std::unique_ptr<SecretService, UnrefGObject>;
using CollectionPtr = std::unique_ptr<SecretCollection, UnrefGObject>;

SecureStorageResult<ServicePtr> ConnectSecretService() {
  GError* error = nullptr;
  SecretService* svc = secret_service_get_sync(SECRET_SERVICE_OPEN_SESSION, nullptr, &error);
  if (!svc) {
    const auto mapped = MapGError(error, "Could not connect to Freedesktop Secret Service");
    if (error) g_error_free(error);
    return SecureStorageResult<ServicePtr>::Failure(mapped);
  }
  return SecureStorageResult<ServicePtr>::Success(ServicePtr(svc));
}

class LinuxBackend final : public Backend {
public:
  explicit LinuxBackend(InstallOptions options)
      : service_name_(options.service_name.empty() ? DefaultLinuxServiceName() : std::move(options.service_name)) {}

  Task<SecureStorageResult<StorageCapabilities>> QueryStorageCapabilitiesAsync() override {
    co_return co_await worker_.Run([](std::stop_token) -> SecureStorageResult<StorageCapabilities> {
      StorageCapabilities caps;
      caps.backend = StorageBackendKind::LinuxSecretService;
      caps.hardware_backed = false;
      caps.max_value_bytes = kMaxValueBytes;
      caps.supported_accessibilities = {Accessibility::WhenUnlockedThisDeviceOnly};
      caps.supported_verifications = {UserVerification::None};
      caps.biometric_binding = BiometricBindingStrength::None;
      caps.can_list_keys = true;

      auto svc = ConnectSecretService();
      if (!svc.Succeeded()) {
        caps.availability = StorageAvailability::Unavailable;
        return SecureStorageResult<StorageCapabilities>::Success(std::move(caps));
      }

      GError* error = nullptr;
      CollectionPtr default_col(
          secret_collection_for_alias_sync(svc.Value().get(), SECRET_COLLECTION_DEFAULT, SECRET_COLLECTION_NONE,
                                           nullptr, &error));
      if (error) g_error_free(error);
      if (!default_col) {
        caps.availability = StorageAvailability::Unavailable;
      } else if (secret_collection_get_locked(default_col.get())) {
        caps.availability = StorageAvailability::Locked;
      } else {
        caps.availability = StorageAvailability::Available;
      }
      return SecureStorageResult<StorageCapabilities>::Success(std::move(caps));
    });
  }

  Task<SecureStorageResult<void>> WriteAsync(std::string scope, std::string key, SecretBytes value,
                                             WriteOptions options) override {
    if (options.accessibility != Accessibility::WhenUnlockedThisDeviceOnly) {
      co_return Failure<void>(ErrorCode::Unsupported,
                              "Linux libsecret backend only supports Accessibility::WhenUnlockedThisDeviceOnly");
    }
    if (options.verification != UserVerification::None) {
      co_return Failure<void>(ErrorCode::Unsupported,
                              "Linux libsecret backend does not support biometric-gated UserVerification policies");
    }
    co_return co_await worker_.Run(
        [service = service_name_, scope = std::move(scope), key = std::move(key), value = std::move(value),
         overwrite = options.overwrite](std::stop_token) -> SecureStorageResult<void> {
          auto svc = ConnectSecretService();
          if (!svc.Succeeded()) return SecureStorageResult<void>::Failure(svc.Error());

          GHashTable* attrs = MakeAttributes(service, scope, key);
          struct TableGuard {
            GHashTable* t = nullptr;
            ~TableGuard() {
              if (t) g_hash_table_unref(t);
            }
          } attrs_guard{attrs};

          if (!overwrite) {
            GError* search_err = nullptr;
            GList* existing = secret_service_search_sync(svc.Value().get(), GetSchema(), attrs, SECRET_SEARCH_ALL,
                                                         nullptr, &search_err);
            if (search_err) {
              const auto mapped = MapGError(search_err, "Could not inspect existing secret entry");
              g_error_free(search_err);
              return SecureStorageResult<void>::Failure(mapped);
            }
            const bool found = existing != nullptr;
            g_list_free_full(existing, g_object_unref);
            if (found) {
              return Failure<void>(ErrorCode::AlreadyExists, "An entry already exists for this key");
            }
          }

          // Encode arbitrary binary secrets as lowercase hex so null bytes and non-UTF-8 bytes round-trip safely.
          std::string encoded = EncodeHex(value.AsBytes());
          SecretValue* secret_val = secret_value_new(encoded.c_str(), static_cast<gssize>(encoded.size()),
                                                     "application/octet-stream");
          SecureZeroBuffer(encoded.data(), encoded.size());
          struct SecretValGuard {
            SecretValue* v = nullptr;
            ~SecretValGuard() {
              if (v) secret_value_unref(v);
            }
          } val_guard{secret_val};

          const std::string label = "HuxerUI SecureStorage (" + service + ")";
          GError* error = nullptr;
          const gboolean ok = secret_service_store_sync(svc.Value().get(), GetSchema(), attrs,
                                                        SECRET_COLLECTION_DEFAULT, label.c_str(), secret_val, nullptr,
                                                        &error);
          if (!ok) {
            const auto mapped = MapGError(error, "Could not store secret in Freedesktop Secret Service");
            if (error) g_error_free(error);
            return SecureStorageResult<void>::Failure(mapped);
          }
          return SecureStorageResult<void>::Success();
        });
  }

  Task<SecureStorageResult<std::optional<SecretBytes>>> ReadAsync(std::string scope, std::string key,
                                                                  ReadOptions) override {
    co_return co_await worker_.Run(
        [service = service_name_, scope = std::move(scope),
         key = std::move(key)](std::stop_token) -> SecureStorageResult<std::optional<SecretBytes>> {
          auto svc = ConnectSecretService();
          if (!svc.Succeeded()) return SecureStorageResult<std::optional<SecretBytes>>::Failure(svc.Error());

          GHashTable* attrs = MakeAttributes(service, scope, key);
          struct TableGuard {
            GHashTable* t = nullptr;
            ~TableGuard() {
              if (t) g_hash_table_unref(t);
            }
          } attrs_guard{attrs};

          GError* error = nullptr;
          SecretValue* val = secret_service_lookup_sync(svc.Value().get(), GetSchema(), attrs, nullptr, &error);
          if (error) {
            const auto mapped = MapGError(error, "Could not look up secret in Freedesktop Secret Service");
            g_error_free(error);
            return SecureStorageResult<std::optional<SecretBytes>>::Failure(mapped);
          }
          if (!val) {
            return SecureStorageResult<std::optional<SecretBytes>>::Success(std::nullopt);
          }
          struct SecretValGuard {
            SecretValue* v = nullptr;
            ~SecretValGuard() {
              if (v) secret_value_unref(v);
            }
          } val_guard{val};

          gsize length = 0;
          const gchar* text = secret_value_get(val, &length);
          if (!text) {
            return SecureStorageResult<std::optional<SecretBytes>>::Success(SecretBytes{});
          }
          auto decoded = DecodeHex(std::string_view(text, length));
          if (!decoded.Succeeded()) {
            return SecureStorageResult<std::optional<SecretBytes>>::Failure(decoded.Error());
          }
          return SecureStorageResult<std::optional<SecretBytes>>::Success(std::move(decoded).Value());
        });
  }

  Task<SecureStorageResult<bool>> ContainsAsync(std::string scope, std::string key) override {
    co_return co_await worker_.Run(
        [service = service_name_, scope = std::move(scope), key = std::move(key)](std::stop_token) -> SecureStorageResult<bool> {
          auto svc = ConnectSecretService();
          if (!svc.Succeeded()) return SecureStorageResult<bool>::Failure(svc.Error());

          GHashTable* attrs = MakeAttributes(service, scope, key);
          struct TableGuard {
            GHashTable* t = nullptr;
            ~TableGuard() {
              if (t) g_hash_table_unref(t);
            }
          } attrs_guard{attrs};

          GError* error = nullptr;
          // Intentionally omit SECRET_SEARCH_LOAD_SECRETS so secrets are never decrypted or loaded.
          GList* items = secret_service_search_sync(svc.Value().get(), GetSchema(), attrs, SECRET_SEARCH_ALL, nullptr,
                                                    &error);
          if (error) {
            const auto mapped = MapGError(error, "Could not check secret existence");
            g_error_free(error);
            return SecureStorageResult<bool>::Failure(mapped);
          }
          const bool exists = items != nullptr;
          g_list_free_full(items, g_object_unref);
          return SecureStorageResult<bool>::Success(exists);
        });
  }

  Task<SecureStorageResult<bool>> DeleteAsync(std::string scope, std::string key) override {
    co_return co_await worker_.Run(
        [service = service_name_, scope = std::move(scope), key = std::move(key)](std::stop_token) -> SecureStorageResult<bool> {
          auto svc = ConnectSecretService();
          if (!svc.Succeeded()) return SecureStorageResult<bool>::Failure(svc.Error());

          GHashTable* attrs = MakeAttributes(service, scope, key);
          struct TableGuard {
            GHashTable* t = nullptr;
            ~TableGuard() {
              if (t) g_hash_table_unref(t);
            }
          } attrs_guard{attrs};

          GError* error = nullptr;
          const gboolean cleared = secret_service_clear_sync(svc.Value().get(), GetSchema(), attrs, nullptr, &error);
          if (error) {
            const auto mapped = MapGError(error, "Could not delete secret entry");
            g_error_free(error);
            return SecureStorageResult<bool>::Failure(mapped);
          }
          return SecureStorageResult<bool>::Success(cleared != FALSE);
        });
  }

  Task<SecureStorageResult<std::vector<std::string>>> ListKeysAsync(std::string scope) override {
    co_return co_await worker_.Run(
        [service = service_name_, scope = std::move(scope)](std::stop_token) -> SecureStorageResult<std::vector<std::string>> {
          auto svc = ConnectSecretService();
          if (!svc.Succeeded()) return SecureStorageResult<std::vector<std::string>>::Failure(svc.Error());

          GHashTable* attrs = MakeAttributes(service, scope);
          struct TableGuard {
            GHashTable* t = nullptr;
            ~TableGuard() {
              if (t) g_hash_table_unref(t);
            }
          } attrs_guard{attrs};

          GError* error = nullptr;
          GList* items = secret_service_search_sync(svc.Value().get(), GetSchema(), attrs, SECRET_SEARCH_ALL, nullptr,
                                                    &error);
          if (error) {
            const auto mapped = MapGError(error, "Could not enumerate secret keys");
            g_error_free(error);
            return SecureStorageResult<std::vector<std::string>>::Failure(mapped);
          }

          std::vector<std::string> keys;
          for (GList* node = items; node != nullptr; node = node->next) {
            auto* item = static_cast<SecretItem*>(node->data);
            GHashTable* item_attrs = secret_item_get_attributes(item);
            if (item_attrs) {
              const auto* key_val = static_cast<const char*>(g_hash_table_lookup(item_attrs, "key"));
              if (key_val && *key_val) {
                keys.emplace_back(key_val);
              }
              g_hash_table_unref(item_attrs);
            }
          }
          g_list_free_full(items, g_object_unref);
          return SecureStorageResult<std::vector<std::string>>::Success(std::move(keys));
        });
  }

  Task<SecureStorageResult<void>> ClearAsync(std::string scope) override {
    co_return co_await worker_.Run([service = service_name_, scope = std::move(scope)](std::stop_token) -> SecureStorageResult<void> {
      auto svc = ConnectSecretService();
      if (!svc.Succeeded()) return SecureStorageResult<void>::Failure(svc.Error());

      GHashTable* attrs = MakeAttributes(service, scope);
      struct TableGuard {
        GHashTable* t = nullptr;
        ~TableGuard() {
          if (t) g_hash_table_unref(t);
        }
      } attrs_guard{attrs};

      GError* error = nullptr;
      (void)secret_service_clear_sync(svc.Value().get(), GetSchema(), attrs, nullptr, &error);
      if (error) {
        const auto mapped = MapGError(error, "Could not clear secret scope");
        g_error_free(error);
        return SecureStorageResult<void>::Failure(mapped);
      }
      return SecureStorageResult<void>::Success();
    });
  }

  Task<SecureStorageResult<BiometricCapabilities>> QueryBiometricCapabilitiesAsync() override {
    co_return SecureStorageResult<BiometricCapabilities>::Success(BiometricCapabilities{
        .availability = BiometricAvailability::Unsupported,
    });
  }

  Task<SecureStorageResult<AuthOutcome>> AuthenticateAsync(WindowHandle, AuthPrompt, AuthPolicy) override {
    co_return Failure<AuthOutcome>(ErrorCode::Unsupported,
                                   "Local biometric authentication is not supported on Linux in this release");
  }

private:
  std::string service_name_;
  WorkerSequence worker_;
};

} // namespace

std::shared_ptr<Backend> CreatePlatformBackend(InstallOptions options) {
  return std::make_shared<LinuxBackend>(std::move(options));
}

} // namespace huxerui::securestorage::detail
