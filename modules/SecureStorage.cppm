// Re-export the public header under the stable SecureStorage module name.

module;

#include <typeinfo>
#include <huxerui/securestorage.h>

export module SecureStorage;

export import huxerui;

export namespace huxerui::securestorage {
    using huxerui::securestorage::kMaxValueBytes;
    using huxerui::securestorage::SecretBytes;
    using huxerui::securestorage::ErrorCode;
    using huxerui::securestorage::SecureStorageError;
    using huxerui::securestorage::SecureStorageResult;
    using huxerui::securestorage::Accessibility;
    using huxerui::securestorage::UserVerification;
    using huxerui::securestorage::BiometricBindingStrength;
    using huxerui::securestorage::AuthPrompt;
    using huxerui::securestorage::WriteOptions;
    using huxerui::securestorage::ReadOptions;
    using huxerui::securestorage::StorageAvailability;
    using huxerui::securestorage::StorageBackendKind;
    using huxerui::securestorage::StorageCapabilities;
    using huxerui::securestorage::BiometricAvailability;
    using huxerui::securestorage::BiometricKind;
    using huxerui::securestorage::BiometricCapabilities;
    using huxerui::securestorage::AuthMode;
    using huxerui::securestorage::AuthPolicy;
    using huxerui::securestorage::AuthMethod;
    using huxerui::securestorage::AuthOutcome;
    using huxerui::securestorage::InstallOptions;
    using huxerui::securestorage::SecureStorage;
    using huxerui::securestorage::Biometrics;
    using huxerui::securestorage::Install;
    using huxerui::securestorage::InstallWithOptions;
    using huxerui::securestorage::MakeInstallHook;
    using huxerui::securestorage::InMemoryTestOptions;
    using huxerui::securestorage::InMemoryTestHandle;
    using huxerui::securestorage::InMemoryTestFixture;
    using huxerui::securestorage::CreateInMemoryForTesting;
    using huxerui::securestorage::InstallInMemoryForTesting;
    using huxerui::securestorage::MakeInMemoryTestHook;
}
