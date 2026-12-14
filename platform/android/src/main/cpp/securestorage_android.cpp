#include "../../../../../src/securestorage_internal.h"

#include <huxerui/android/platform_registry.h>

#include <cstring>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace huxerui::securestorage::detail {
namespace {

constexpr char kAppModule[] = "huxerui.securestorage.android.app";
constexpr char kWindowModule[] = "huxerui.securestorage.android.window";

using Payload = PlatformPayload;
using Reply = SecureStorageResult<Payload>;

struct ChannelLifetime {
  PlatformChannel channel;
  ~ChannelLifetime() { channel.Close(); }
};

ErrorCode MapAndroidErrorCode(std::string_view code) {
  if (code == "ss/unsupported") return ErrorCode::Unsupported;
  if (code == "ss/not_configured") return ErrorCode::NotConfigured;
  if (code == "ss/service_unavailable") return ErrorCode::ServiceUnavailable;
  if (code == "ss/storage_locked") return ErrorCode::StorageLocked;
  if (code == "ss/invalid_argument") return ErrorCode::InvalidArgument;
  if (code == "ss/already_exists") return ErrorCode::AlreadyExists;
  if (code == "ss/permission_denied") return ErrorCode::PermissionDenied;
  if (code == "ss/biometric_unavailable") return ErrorCode::BiometricUnavailable;
  if (code == "ss/biometric_not_enrolled") return ErrorCode::BiometricNotEnrolled;
  if (code == "ss/biometric_lockout") return ErrorCode::BiometricLockout;
  if (code == "ss/user_canceled") return ErrorCode::UserCanceled;
  if (code == "ss/auth_failed") return ErrorCode::AuthenticationFailed;
  if (code == "ss/key_invalidated") return ErrorCode::KeyInvalidated;
  if (code == "ss/data_corrupted") return ErrorCode::DataCorrupted;
  if (code == "ss/busy") return ErrorCode::Busy;
  return ErrorCode::PlatformFailure;
}

Task<Reply> InvokeAndroid(PlatformChannel channel, std::string method, Payload args = {}) {
  co_return co_await AwaitCallback<Reply>(
      [channel, method = std::move(method), args = std::move(args)](
          CallbackCompletion<Reply> completion) -> std::function<void()> {
        if (!channel.IsOpen()) {
          completion.Complete(Failure<Payload>(ErrorCode::ServiceUnavailable,
                                               "The Android SecureStorage module channel is closed"));
          return {};
        }
        const auto request = channel.Invoke(method, args, [completion](PlatformResult<Payload> result) {
          if (auto* err = std::get_if<PlatformError>(&result)) {
            completion.Complete(Failure<Payload>(MapAndroidErrorCode(err->code), err->message));
          } else {
            completion.Complete(Reply::Success(std::get<Payload>(std::move(result))));
          }
        });
        return [channel, request] { (void)channel.Cancel(request); };
      });
}

void EncodePrompt(Payload::Object& obj, const AuthPrompt& prompt) {
  obj.emplace("title", prompt.title);
  obj.emplace("subtitle", prompt.subtitle);
  obj.emplace("reason", prompt.reason);
  obj.emplace("cancelLabel", prompt.cancel_label);
  obj.emplace("requireConfirmation", prompt.require_confirmation);
}

class AndroidBackend final : public Backend {
public:
  explicit AndroidBackend(InstallOptions options) : service_name_(std::move(options.service_name)) {}

  void Register(ApplicationContext& context) override {
    android::JavaPlatformModuleFactory<PlatformChannel> app_factory;
    app_factory.class_name = "org.huxerui.lib.securestorage.SecureStorageModule$AppFactory";
    app_factory.create = [](PlatformChannel channel) { return channel; };
    context.RegisterPlatformModule<PlatformChannel>(kAppModule, std::move(app_factory));

    context.RegisterPlatformModule<PlatformChannel>(
        kWindowModule, android::JavaWindowPlatformModuleFactory<PlatformChannel>{
                           .class_name = "org.huxerui.lib.securestorage.SecureStorageModule$WindowFactory",
                           .create = [](PlatformChannel channel) { return channel; },
                       });
  }

  Task<SecureStorageResult<StorageCapabilities>> QueryStorageCapabilitiesAsync() override {
    ChannelLifetime app{OpenPlatformModule<PlatformChannel>(kAppModule)};
    Payload::Object args{{"service", service_name_}};
    auto reply = co_await InvokeAndroid(app.channel, "queryStorageCapabilities", Payload(std::move(args)));
    if (!reply.Succeeded()) {
      co_return SecureStorageResult<StorageCapabilities>::Failure(reply.Error());
    }
    const auto& obj = reply->AsObject();
    StorageCapabilities caps;
    caps.availability = static_cast<StorageAvailability>(obj.at("availability").AsInteger());
    caps.backend = StorageBackendKind::AndroidKeystore;
    if (const auto it = obj.find("hardwareBacked");
        it != obj.end() && it->second.Kind() == PlatformPayloadKind::Boolean) {
      caps.hardware_backed = it->second.AsBoolean();
    }
    caps.max_value_bytes = static_cast<std::size_t>(obj.at("maxValueBytes").AsInteger());
    caps.biometric_binding = static_cast<BiometricBindingStrength>(obj.at("biometricBinding").AsInteger());
    caps.can_list_keys = obj.at("canListKeys").AsBoolean();
    for (const auto& item : obj.at("supportedAccessibilities").AsList()) {
      caps.supported_accessibilities.push_back(static_cast<Accessibility>(item.AsInteger()));
    }
    for (const auto& item : obj.at("supportedVerifications").AsList()) {
      caps.supported_verifications.push_back(static_cast<UserVerification>(item.AsInteger()));
    }
    co_return SecureStorageResult<StorageCapabilities>::Success(std::move(caps));
  }

  Task<SecureStorageResult<void>> WriteAsync(std::string scope, std::string key, SecretBytes value,
                                             WriteOptions options) override {
    ChannelLifetime app{OpenPlatformModule<PlatformChannel>(kAppModule)};
    Bytes payload_bytes(value.AsBytes().begin(), value.AsBytes().end());
    Payload::Object args{
        {"service", service_name_},
        {"scope", std::move(scope)},
        {"key", std::move(key)},
        {"value", Payload(std::move(payload_bytes))},
        {"accessibility", static_cast<std::int64_t>(options.accessibility)},
        {"verification", static_cast<std::int64_t>(options.verification)},
        {"overwrite", options.overwrite},
    };
    auto reply = co_await InvokeAndroid(app.channel, "write", Payload(std::move(args)));
    if (!reply.Succeeded()) {
      co_return SecureStorageResult<void>::Failure(reply.Error());
    }
    co_return SecureStorageResult<void>::Success();
  }

  Task<SecureStorageResult<std::optional<SecretBytes>>> ReadAsync(std::string scope, std::string key,
                                                                  ReadOptions options) override {
    const bool use_window = options.owner.has_value();
    if (use_window && !options.owner->IsOpen()) {
      co_return Failure<std::optional<SecretBytes>>(ErrorCode::InvalidArgument,
                                                    "The originating Android window is no longer open");
    }
    ChannelLifetime ch{OpenPlatformModule<PlatformChannel>(use_window ? kWindowModule : kAppModule)};
    Payload::Object args{
        {"service", service_name_},
        {"scope", std::move(scope)},
        {"key", std::move(key)},
        {"hasPrompt", options.prompt.has_value()},
    };
    if (options.prompt) {
      EncodePrompt(args, *options.prompt);
    }
    auto reply = co_await InvokeAndroid(ch.channel, "read", Payload(std::move(args)));
    if (!reply.Succeeded()) {
      co_return SecureStorageResult<std::optional<SecretBytes>>::Failure(reply.Error());
    }
    if (reply->IsNull()) {
      co_return SecureStorageResult<std::optional<SecretBytes>>::Success(std::nullopt);
    }
    const auto& bytes = reply->AsBytes();
    co_return SecureStorageResult<std::optional<SecretBytes>>::Success(SecretBytes::FromBytes(bytes));
  }

  Task<SecureStorageResult<bool>> ContainsAsync(std::string scope, std::string key) override {
    ChannelLifetime app{OpenPlatformModule<PlatformChannel>(kAppModule)};
    Payload::Object args{{"service", service_name_}, {"scope", std::move(scope)}, {"key", std::move(key)}};
    auto reply = co_await InvokeAndroid(app.channel, "contains", Payload(std::move(args)));
    if (!reply.Succeeded()) {
      co_return SecureStorageResult<bool>::Failure(reply.Error());
    }
    co_return SecureStorageResult<bool>::Success(reply->AsBoolean());
  }

  Task<SecureStorageResult<bool>> DeleteAsync(std::string scope, std::string key) override {
    ChannelLifetime app{OpenPlatformModule<PlatformChannel>(kAppModule)};
    Payload::Object args{{"service", service_name_}, {"scope", std::move(scope)}, {"key", std::move(key)}};
    auto reply = co_await InvokeAndroid(app.channel, "delete", Payload(std::move(args)));
    if (!reply.Succeeded()) {
      co_return SecureStorageResult<bool>::Failure(reply.Error());
    }
    co_return SecureStorageResult<bool>::Success(reply->AsBoolean());
  }

  Task<SecureStorageResult<std::vector<std::string>>> ListKeysAsync(std::string scope) override {
    ChannelLifetime app{OpenPlatformModule<PlatformChannel>(kAppModule)};
    Payload::Object args{{"service", service_name_}, {"scope", std::move(scope)}};
    auto reply = co_await InvokeAndroid(app.channel, "listKeys", Payload(std::move(args)));
    if (!reply.Succeeded()) {
      co_return SecureStorageResult<std::vector<std::string>>::Failure(reply.Error());
    }
    std::vector<std::string> keys;
    const auto& list = reply->AsList();
    keys.reserve(list.size());
    for (const auto& entry : list) {
      keys.emplace_back(entry.AsString());
    }
    co_return SecureStorageResult<std::vector<std::string>>::Success(std::move(keys));
  }

  Task<SecureStorageResult<void>> ClearAsync(std::string scope) override {
    ChannelLifetime app{OpenPlatformModule<PlatformChannel>(kAppModule)};
    Payload::Object args{{"service", service_name_}, {"scope", std::move(scope)}};
    auto reply = co_await InvokeAndroid(app.channel, "clear", Payload(std::move(args)));
    if (!reply.Succeeded()) {
      co_return SecureStorageResult<void>::Failure(reply.Error());
    }
    co_return SecureStorageResult<void>::Success();
  }

  Task<SecureStorageResult<BiometricCapabilities>> QueryBiometricCapabilitiesAsync() override {
    ChannelLifetime app{OpenPlatformModule<PlatformChannel>(kAppModule)};
    auto reply = co_await InvokeAndroid(app.channel, "queryBiometricCapabilities");
    if (!reply.Succeeded()) {
      co_return SecureStorageResult<BiometricCapabilities>::Failure(reply.Error());
    }
    const auto& obj = reply->AsObject();
    BiometricCapabilities caps;
    caps.availability = static_cast<BiometricAvailability>(obj.at("availability").AsInteger());
    caps.supports_biometry_only = obj.at("supportsBiometryOnly").AsBoolean();
    caps.supports_device_credential_fallback = obj.at("supportsDeviceCredentialFallback").AsBoolean();
    caps.supports_enrollment_invalidation = obj.at("supportsEnrollmentInvalidation").AsBoolean();
    caps.key_binding = static_cast<BiometricBindingStrength>(obj.at("keyBinding").AsInteger());
    for (const auto& item : obj.at("kinds").AsList()) {
      caps.kinds.push_back(static_cast<BiometricKind>(item.AsInteger()));
    }
    co_return SecureStorageResult<BiometricCapabilities>::Success(std::move(caps));
  }

  Task<SecureStorageResult<AuthOutcome>> AuthenticateAsync(WindowHandle owner, AuthPrompt prompt,
                                                           AuthPolicy policy) override {
    if (!owner.IsOpen()) {
      co_return Failure<AuthOutcome>(ErrorCode::InvalidArgument, "The originating Android window is no longer open");
    }
    ChannelLifetime win{OpenPlatformModule<PlatformChannel>(kWindowModule)};
    Payload::Object args{{"mode", static_cast<std::int64_t>(policy.mode)}};
    EncodePrompt(args, prompt);
    auto reply = co_await InvokeAndroid(win.channel, "authenticate", Payload(std::move(args)));
    if (!reply.Succeeded()) {
      co_return SecureStorageResult<AuthOutcome>::Failure(reply.Error());
    }
    const auto method = static_cast<AuthMethod>(reply->AsInteger());
    co_return SecureStorageResult<AuthOutcome>::Success(AuthOutcome{.method = method});
  }

private:
  std::string service_name_;
};

} // namespace

std::shared_ptr<Backend> CreatePlatformBackend(InstallOptions options) {
  return std::make_shared<AndroidBackend>(std::move(options));
}

} // namespace huxerui::securestorage::detail
