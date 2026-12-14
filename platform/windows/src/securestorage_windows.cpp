#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#include <dpapi.h>
#include <roapi.h>
#include <shlobj.h>
#include <winstring.h>

#if __has_include(<windows.security.credentials.ui.h>) && __has_include(<UserConsentVerifierInterop.h>)
#include <UserConsentVerifierInterop.h>
#include <windows.foundation.h>
#include <windows.security.credentials.ui.h>
#define HUXERUI_SECURESTORAGE_WINRT_HELLO 1
#endif

#include "../../../src/securestorage_internal.h"

#include <huxerui/windows/platform_registry.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace huxerui::securestorage::detail {
namespace {

constexpr char kVaultMagic[4] = {'H', 'X', 'S', 'S'};
constexpr std::uint32_t kVaultVersion = 1;
constexpr std::uint32_t kMaxVaultEntries = 100000;
constexpr std::size_t kMaxCiphertextBytes = kMaxValueBytes + 4096;

std::wstring ToWide(std::string_view utf8) {
  if (utf8.empty()) return {};
  const int needed = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), static_cast<int>(utf8.size()),
                                         nullptr, 0);
  if (needed <= 0) return {};
  std::wstring result(static_cast<std::size_t>(needed), L'\0');
  MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), static_cast<int>(utf8.size()), result.data(), needed);
  return result;
}

std::string ToUtf8(std::wstring_view wide) {
  if (wide.empty()) return {};
  const int needed = WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), nullptr, 0, nullptr,
                                         nullptr);
  if (needed <= 0) return {};
  std::string result(static_cast<std::size_t>(needed), '\0');
  WideCharToMultiByte(CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()), result.data(), needed, nullptr, nullptr);
  return result;
}

std::string SanitizeFilename(std::string_view input) {
  std::string out;
  out.reserve(input.size());
  for (const unsigned char ch : input) {
    if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' ||
        ch == '.') {
      out.push_back(static_cast<char>(ch));
    } else {
      out.push_back('_');
    }
  }
  if (out.empty()) out = "default";
  return out;
}

std::string DefaultServiceName() {
  wchar_t path_buf[MAX_PATH] = {};
  const DWORD len = GetModuleFileNameW(nullptr, path_buf, MAX_PATH);
  if (len == 0 || len >= MAX_PATH) return "huxerui_app";
  const std::filesystem::path exe_path(std::wstring_view(path_buf, len));
  auto stem = ToUtf8(exe_path.stem().wstring());
  return stem.empty() ? "huxerui_app" : stem;
}

std::string BuildEntropy(std::string_view service_name, std::string_view scope, std::string_view key,
                         Accessibility accessibility, UserVerification verification) {
  std::string entropy;
  entropy.reserve(64 + service_name.size() + scope.size() + key.size());
  entropy.append("huxerui.securestorage.win.v1|");
  entropy.append(service_name);
  entropy.push_back('|');
  entropy.append(scope);
  entropy.push_back('|');
  entropy.append(key);
  entropy.push_back('|');
  entropy.push_back(static_cast<char>('0' + static_cast<int>(accessibility)));
  entropy.push_back('|');
  entropy.push_back(static_cast<char>('0' + static_cast<int>(verification)));
  return entropy;
}

SecureStorageResult<Bytes> DpapiProtect(std::span<const std::byte> plaintext, std::string_view entropy) {
  DATA_BLOB input{};
  input.cbData = static_cast<DWORD>(plaintext.size());
  input.pbData = plaintext.empty() ? reinterpret_cast<BYTE*>(const_cast<char*>(""))
                                   : reinterpret_cast<BYTE*>(const_cast<std::byte*>(plaintext.data()));

  DATA_BLOB entropy_blob{};
  entropy_blob.cbData = static_cast<DWORD>(entropy.size());
  entropy_blob.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(entropy.data()));

  DATA_BLOB output{};
  if (!CryptProtectData(&input, L"HuxerUI SecureStorage", &entropy_blob, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN,
                        &output)) {
    const DWORD err = GetLastError();
    return Failure<Bytes>(ErrorCode::PlatformFailure,
                          "DPAPI encryption failed (Win32 " + std::to_string(err) + ")");
  }

  Bytes ciphertext(output.cbData);
  if (output.cbData > 0) {
    std::memcpy(ciphertext.data(), output.pbData, output.cbData);
  }
  LocalFree(output.pbData);
  return SecureStorageResult<Bytes>::Success(std::move(ciphertext));
}

SecureStorageResult<SecretBytes> DpapiUnprotect(std::span<const std::byte> ciphertext, std::string_view entropy) {
  DATA_BLOB input{};
  input.cbData = static_cast<DWORD>(ciphertext.size());
  input.pbData = reinterpret_cast<BYTE*>(const_cast<std::byte*>(ciphertext.data()));

  DATA_BLOB entropy_blob{};
  entropy_blob.cbData = static_cast<DWORD>(entropy.size());
  entropy_blob.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(entropy.data()));

  DATA_BLOB output{};
  if (!CryptUnprotectData(&input, nullptr, &entropy_blob, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &output)) {
    const DWORD err = GetLastError();
    if (err == ERROR_INVALID_DATA || err == NTE_BAD_KEY_STATE || err == static_cast<DWORD>(CRYPT_E_BAD_MSG)) {
      return Failure<SecretBytes>(ErrorCode::DataCorrupted,
                                  "DPAPI integrity verification or decryption failed (Win32 " + std::to_string(err) +
                                      ")");
    }
    return Failure<SecretBytes>(ErrorCode::PlatformFailure,
                                "DPAPI decryption failed (Win32 " + std::to_string(err) + ")");
  }

  Bytes plain(output.cbData);
  if (output.cbData > 0) {
    std::memcpy(plain.data(), output.pbData, output.cbData);
    SecureZeroBuffer(output.pbData, output.cbData);
  }
  LocalFree(output.pbData);
  return SecureStorageResult<SecretBytes>::Success(SecretBytes::Take(std::move(plain)));
}

struct VaultRecord {
  Accessibility accessibility = Accessibility::WhenUnlockedThisDeviceOnly;
  UserVerification verification = UserVerification::None;
  Bytes ciphertext;
};

using VaultMap = std::map<std::string, std::map<std::string, VaultRecord>>;

void AppendU32(Bytes& out, std::uint32_t value) {
  for (int shift = 0; shift < 32; shift += 8) {
    out.push_back(static_cast<std::byte>((value >> shift) & 0xFFu));
  }
}

bool ReadU32(std::span<const std::byte> data, std::size_t& offset, std::uint32_t& out) {
  if (offset + 4 > data.size()) return false;
  out = static_cast<std::uint32_t>(data[offset]) | (static_cast<std::uint32_t>(data[offset + 1]) << 8) |
        (static_cast<std::uint32_t>(data[offset + 2]) << 16) | (static_cast<std::uint32_t>(data[offset + 3]) << 24);
  offset += 4;
  return true;
}

bool ReadString(std::span<const std::byte> data, std::size_t& offset, std::size_t max_len, std::string& out) {
  std::uint32_t len = 0;
  if (!ReadU32(data, offset, len) || len > max_len || offset + len > data.size()) return false;
  out.assign(reinterpret_cast<const char*>(data.data() + offset), len);
  offset += len;
  return true;
}

SecureStorageResult<VaultMap> ParseVault(std::span<const std::byte> raw) {
  if (raw.size() < 12) {
    return Failure<VaultMap>(ErrorCode::DataCorrupted, "Secure storage vault header is truncated");
  }
  if (std::memcmp(raw.data(), kVaultMagic, 4) != 0) {
    return Failure<VaultMap>(ErrorCode::DataCorrupted, "Secure storage vault magic mismatch");
  }
  std::size_t offset = 4;
  std::uint32_t version = 0;
  std::uint32_t count = 0;
  if (!ReadU32(raw, offset, version) || version != kVaultVersion) {
    return Failure<VaultMap>(ErrorCode::DataCorrupted, "Unsupported secure storage vault version");
  }
  if (!ReadU32(raw, offset, count) || count > kMaxVaultEntries) {
    return Failure<VaultMap>(ErrorCode::DataCorrupted, "Secure storage vault entry count is invalid");
  }

  VaultMap map;
  for (std::uint32_t i = 0; i < count; ++i) {
    std::string scope;
    std::string key;
    if (!ReadString(raw, offset, kMaxScopeBytes, scope) || !ReadString(raw, offset, kMaxKeyBytes, key)) {
      return Failure<VaultMap>(ErrorCode::DataCorrupted, "Secure storage vault entry metadata is corrupted");
    }
    if (offset + 2 > raw.size()) {
      return Failure<VaultMap>(ErrorCode::DataCorrupted, "Secure storage vault policy flags are truncated");
    }
    const auto acc_raw = static_cast<std::uint8_t>(raw[offset++]);
    const auto ver_raw = static_cast<std::uint8_t>(raw[offset++]);
    if (acc_raw > static_cast<std::uint8_t>(Accessibility::WhenPasscodeSetThisDeviceOnly) ||
        ver_raw > static_cast<std::uint8_t>(UserVerification::BiometryCurrentSet)) {
      return Failure<VaultMap>(ErrorCode::DataCorrupted, "Secure storage vault policy value is out of range");
    }
    std::uint32_t ct_len = 0;
    if (!ReadU32(raw, offset, ct_len) || ct_len > kMaxCiphertextBytes || offset + ct_len > raw.size()) {
      return Failure<VaultMap>(ErrorCode::DataCorrupted, "Secure storage vault ciphertext record is corrupted");
    }
    VaultRecord rec;
    rec.accessibility = static_cast<Accessibility>(acc_raw);
    rec.verification = static_cast<UserVerification>(ver_raw);
    rec.ciphertext.assign(raw.begin() + static_cast<std::ptrdiff_t>(offset),
                          raw.begin() + static_cast<std::ptrdiff_t>(offset + ct_len));
    offset += ct_len;
    map[std::move(scope)][std::move(key)] = std::move(rec);
  }
  if (offset != raw.size()) {
    return Failure<VaultMap>(ErrorCode::DataCorrupted, "Secure storage vault contains unexpected trailing bytes");
  }
  return SecureStorageResult<VaultMap>::Success(std::move(map));
}

Bytes SerializeVault(const VaultMap& map) {
  std::uint32_t total_entries = 0;
  for (const auto& [_, entries] : map) {
    total_entries += static_cast<std::uint32_t>(entries.size());
  }
  Bytes out;
  out.reserve(64 + static_cast<std::size_t>(total_entries) * 128);
  for (const char ch : kVaultMagic) out.push_back(static_cast<std::byte>(ch));
  AppendU32(out, kVaultVersion);
  AppendU32(out, total_entries);
  for (const auto& [scope, entries] : map) {
    for (const auto& [key, rec] : entries) {
      AppendU32(out, static_cast<std::uint32_t>(scope.size()));
      for (const char ch : scope) out.push_back(static_cast<std::byte>(ch));
      AppendU32(out, static_cast<std::uint32_t>(key.size()));
      for (const char ch : key) out.push_back(static_cast<std::byte>(ch));
      out.push_back(static_cast<std::byte>(static_cast<std::uint8_t>(rec.accessibility)));
      out.push_back(static_cast<std::byte>(static_cast<std::uint8_t>(rec.verification)));
      AppendU32(out, static_cast<std::uint32_t>(rec.ciphertext.size()));
      out.insert(out.end(), rec.ciphertext.begin(), rec.ciphertext.end());
    }
  }
  return out;
}

SecureStorageResult<VaultMap> LoadVaultFile(const std::filesystem::path& path) {
  HANDLE handle = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
  if (handle == INVALID_HANDLE_VALUE) {
    const DWORD err = GetLastError();
    if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
      return SecureStorageResult<VaultMap>::Success(VaultMap{});
    }
    return Failure<VaultMap>(ErrorCode::PlatformFailure,
                             "Could not open secure storage vault (Win32 " + std::to_string(err) + ")");
  }

  LARGE_INTEGER file_size{};
  if (!GetFileSizeEx(handle, &file_size) || file_size.QuadPart < 0 || file_size.QuadPart > 64 * 1024 * 1024) {
    CloseHandle(handle);
    return Failure<VaultMap>(ErrorCode::DataCorrupted, "Secure storage vault size is invalid");
  }
  Bytes raw(static_cast<std::size_t>(file_size.QuadPart));
  std::size_t total_read = 0;
  while (total_read < raw.size()) {
    DWORD chunk = 0;
    const DWORD to_read = static_cast<DWORD>(std::min<std::size_t>(raw.size() - total_read, 1024 * 1024));
    if (!ReadFile(handle, raw.data() + total_read, to_read, &chunk, nullptr) || chunk == 0) {
      const DWORD err = GetLastError();
      CloseHandle(handle);
      return Failure<VaultMap>(ErrorCode::PlatformFailure,
                               "Could not read secure storage vault (Win32 " + std::to_string(err) + ")");
    }
    total_read += chunk;
  }
  CloseHandle(handle);
  if (raw.empty()) {
    return Failure<VaultMap>(ErrorCode::DataCorrupted, "Secure storage vault file is empty");
  }
  return ParseVault(raw);
}

SecureStorageResult<void> SaveVaultFileAtomic(const std::filesystem::path& path, const VaultMap& map) {
  std::error_code ec;
  std::filesystem::create_directories(path.parent_path(), ec);
  if (ec) {
    return Failure<void>(ErrorCode::PlatformFailure, "Could not create secure storage directory: " + ec.message());
  }

  static std::atomic_uint64_t temp_counter{0};
  const auto suffix = L".tmp." + std::to_wstring(GetCurrentProcessId()) + L"." +
                      std::to_wstring(temp_counter.fetch_add(1, std::memory_order_relaxed));
  std::filesystem::path temp_path = path;
  temp_path += suffix;

  const Bytes serialized = SerializeVault(map);
  HANDLE handle = CreateFileW(temp_path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, nullptr);
  if (handle == INVALID_HANDLE_VALUE) {
    const DWORD err = GetLastError();
    return Failure<void>(ErrorCode::PlatformFailure,
                         "Could not create temporary vault file (Win32 " + std::to_string(err) + ")");
  }

  std::size_t written_total = 0;
  while (written_total < serialized.size()) {
    DWORD chunk = 0;
    const DWORD to_write =
        static_cast<DWORD>(std::min<std::size_t>(serialized.size() - written_total, 1024 * 1024));
    if (!WriteFile(handle, serialized.data() + written_total, to_write, &chunk, nullptr)) {
      const DWORD err = GetLastError();
      CloseHandle(handle);
      DeleteFileW(temp_path.c_str());
      return Failure<void>(ErrorCode::PlatformFailure,
                           "Could not write secure storage vault (Win32 " + std::to_string(err) + ")");
    }
    written_total += chunk;
  }
  FlushFileBuffers(handle);
  CloseHandle(handle);

  if (!MoveFileExW(temp_path.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
    const DWORD err = GetLastError();
    DeleteFileW(temp_path.c_str());
    return Failure<void>(ErrorCode::PlatformFailure,
                         "Could not atomically commit secure storage vault (Win32 " + std::to_string(err) + ")");
  }
  return SecureStorageResult<void>::Success();
}

// ============================================================================
// Windows Hello (WinRT UserConsentVerifier ABI)
// ============================================================================

#if defined(HUXERUI_SECURESTORAGE_WINRT_HELLO)

struct ComScope {
  HRESULT hr = RoInitialize(RO_INIT_MULTITHREADED);
  ~ComScope() {
    if (SUCCEEDED(hr)) RoUninitialize();
  }
};

template <class T>
struct ComRelease {
  void operator()(T* ptr) const noexcept {
    if (ptr) ptr->Release();
  }
};
template <class T> using ComPtr = std::unique_ptr<T, ComRelease<T>>;

class HStringRef final {
public:
  explicit HStringRef(const wchar_t* text, UINT32 length) noexcept {
    WindowsCreateStringReference(text, length, &header_, &handle_);
  }
  HSTRING Get() const noexcept { return handle_; }

private:
  HSTRING_HEADER header_{};
  HSTRING handle_ = nullptr;
};

template <class ResultT>
HRESULT WaitWinRtOperation(ABI::Windows::Foundation::IAsyncOperation<ResultT>* operation, ResultT& out_result) {
  if (!operation) return E_POINTER;
  ABI::Windows::Foundation::IAsyncInfo* info = nullptr;
  HRESULT hr = operation->QueryInterface(IID_PPV_ARGS(&info));
  if (FAILED(hr)) return hr;
  ComPtr<ABI::Windows::Foundation::IAsyncInfo> info_guard(info);

  while (true) {
    AsyncStatus status = AsyncStatus::Started;
    hr = info->get_Status(&status);
    if (FAILED(hr)) return hr;
    if (status == AsyncStatus::Completed) {
      return operation->GetResults(&out_result);
    }
    if (status == AsyncStatus::Canceled) {
      return HRESULT_FROM_WIN32(ERROR_CANCELLED);
    }
    if (status == AsyncStatus::Error) {
      HRESULT error_code = E_FAIL;
      (void)info->get_ErrorCode(&error_code);
      return FAILED(error_code) ? error_code : E_FAIL;
    }
    Sleep(15);
  }
}

SecureStorageResult<BiometricCapabilities> QueryWindowsHelloSync() {
  ComScope com;
  const wchar_t* class_name = RuntimeClass_Windows_Security_Credentials_UI_UserConsentVerifier;
  HStringRef class_ref(class_name, static_cast<UINT32>(wcslen(class_name)));

  ABI::Windows::Security::Credentials::UI::IUserConsentVerifierStatics* statics = nullptr;
  HRESULT hr = RoGetActivationFactory(class_ref.Get(), IID_PPV_ARGS(&statics));
  if (FAILED(hr) || !statics) {
    return SecureStorageResult<BiometricCapabilities>::Success(BiometricCapabilities{
        .availability = BiometricAvailability::Unsupported,
    });
  }
  ComPtr<ABI::Windows::Security::Credentials::UI::IUserConsentVerifierStatics> statics_guard(statics);

  ABI::Windows::Foundation::IAsyncOperation<
      ABI::Windows::Security::Credentials::UI::UserConsentVerifierAvailability>* op = nullptr;
  hr = statics->CheckAvailabilityAsync(&op);
  if (FAILED(hr) || !op) {
    return Failure<BiometricCapabilities>(ErrorCode::PlatformFailure,
                                          "Could not query Windows Hello availability (HRESULT " + std::to_string(hr) +
                                              ")");
  }
  ComPtr<ABI::Windows::Foundation::IAsyncOperation<
      ABI::Windows::Security::Credentials::UI::UserConsentVerifierAvailability>>
      op_guard(op);

  ABI::Windows::Security::Credentials::UI::UserConsentVerifierAvailability avail =
      ABI::Windows::Security::Credentials::UI::UserConsentVerifierAvailability_DeviceNotPresent;
  hr = WaitWinRtOperation(op, avail);
  if (FAILED(hr)) {
    return Failure<BiometricCapabilities>(ErrorCode::PlatformFailure,
                                          "Windows Hello availability query failed (HRESULT " + std::to_string(hr) +
                                              ")");
  }

  BiometricCapabilities caps;
  caps.supports_biometry_only = false; // Windows Hello always allows PIN/password fallback.
  caps.supports_device_credential_fallback = true;
  caps.supports_enrollment_invalidation = false;
  caps.key_binding = BiometricBindingStrength::ApplicationGated;

  switch (avail) {
    case ABI::Windows::Security::Credentials::UI::UserConsentVerifierAvailability_Available:
      caps.availability = BiometricAvailability::Available;
      caps.kinds = {BiometricKind::Unknown};
      break;
    case ABI::Windows::Security::Credentials::UI::UserConsentVerifierAvailability_DeviceNotPresent:
      caps.availability = BiometricAvailability::NoHardware;
      break;
    case ABI::Windows::Security::Credentials::UI::UserConsentVerifierAvailability_NotConfiguredForUser:
      caps.availability = BiometricAvailability::NotEnrolled;
      break;
    case ABI::Windows::Security::Credentials::UI::UserConsentVerifierAvailability_DisabledByPolicy:
      caps.availability = BiometricAvailability::Disabled;
      break;
    case ABI::Windows::Security::Credentials::UI::UserConsentVerifierAvailability_DeviceBusy:
      caps.availability = BiometricAvailability::Lockout;
      break;
  }
  return SecureStorageResult<BiometricCapabilities>::Success(std::move(caps));
}

SecureStorageResult<AuthOutcome> AuthenticateWindowsHelloSync(HWND hwnd, std::string message) {
  ComScope com;
  const wchar_t* class_name = RuntimeClass_Windows_Security_Credentials_UI_UserConsentVerifier;
  HStringRef class_ref(class_name, static_cast<UINT32>(wcslen(class_name)));

  const std::wstring wide_msg = ToWide(message);
  HSTRING msg_hstring = nullptr;
  HRESULT hr = WindowsCreateString(wide_msg.c_str(), static_cast<UINT32>(wide_msg.size()), &msg_hstring);
  if (FAILED(hr)) {
    return Failure<AuthOutcome>(ErrorCode::PlatformFailure, "Could not allocate Windows Hello prompt message");
  }
  struct HStringGuard {
    HSTRING h = nullptr;
    ~HStringGuard() {
      if (h) WindowsDeleteString(h);
    }
  } msg_guard{msg_hstring};

  ABI::Windows::Foundation::IAsyncOperation<
      ABI::Windows::Security::Credentials::UI::UserConsentVerificationResult>* op = nullptr;

  if (hwnd != nullptr) {
    IUserConsentVerifierInterop* interop = nullptr;
    hr = RoGetActivationFactory(class_ref.Get(), IID_PPV_ARGS(&interop));
    if (SUCCEEDED(hr) && interop) {
      ComPtr<IUserConsentVerifierInterop> interop_guard(interop);
      hr = interop->RequestVerificationForWindowAsync(hwnd, msg_hstring, IID_PPV_ARGS(&op));
    }
  }
  if (!op) {
    ABI::Windows::Security::Credentials::UI::IUserConsentVerifierStatics* statics = nullptr;
    hr = RoGetActivationFactory(class_ref.Get(), IID_PPV_ARGS(&statics));
    if (FAILED(hr) || !statics) {
      return Failure<AuthOutcome>(ErrorCode::Unsupported, "Windows Hello UserConsentVerifier is unavailable");
    }
    ComPtr<ABI::Windows::Security::Credentials::UI::IUserConsentVerifierStatics> statics_guard(statics);
    hr = statics->RequestVerificationAsync(msg_hstring, &op);
  }

  if (FAILED(hr) || !op) {
    return Failure<AuthOutcome>(ErrorCode::PlatformFailure,
                                "Could not start Windows Hello verification (HRESULT " + std::to_string(hr) + ")");
  }
  ComPtr<ABI::Windows::Foundation::IAsyncOperation<
      ABI::Windows::Security::Credentials::UI::UserConsentVerificationResult>>
      op_guard(op);

  ABI::Windows::Security::Credentials::UI::UserConsentVerificationResult result =
      ABI::Windows::Security::Credentials::UI::UserConsentVerificationResult_Canceled;
  hr = WaitWinRtOperation(op, result);
  if (hr == HRESULT_FROM_WIN32(ERROR_CANCELLED)) {
    return Failure<AuthOutcome>(ErrorCode::UserCanceled, "Windows Hello verification was canceled");
  }
  if (FAILED(hr)) {
    return Failure<AuthOutcome>(ErrorCode::PlatformFailure,
                                "Windows Hello verification failed (HRESULT " + std::to_string(hr) + ")");
  }

  switch (result) {
    case ABI::Windows::Security::Credentials::UI::UserConsentVerificationResult_Verified:
      return SecureStorageResult<AuthOutcome>::Success(AuthOutcome{.method = AuthMethod::Unknown});
    case ABI::Windows::Security::Credentials::UI::UserConsentVerificationResult_DeviceNotPresent:
      return Failure<AuthOutcome>(ErrorCode::BiometricUnavailable, "No Windows Hello biometric device is present");
    case ABI::Windows::Security::Credentials::UI::UserConsentVerificationResult_NotConfiguredForUser:
      return Failure<AuthOutcome>(ErrorCode::BiometricNotEnrolled, "Windows Hello is not configured for this user");
    case ABI::Windows::Security::Credentials::UI::UserConsentVerificationResult_DisabledByPolicy:
      return Failure<AuthOutcome>(ErrorCode::PermissionDenied, "Windows Hello is disabled by system policy");
    case ABI::Windows::Security::Credentials::UI::UserConsentVerificationResult_DeviceBusy:
      return Failure<AuthOutcome>(ErrorCode::Busy, "Windows Hello biometric device is busy");
    case ABI::Windows::Security::Credentials::UI::UserConsentVerificationResult_RetriesExhausted:
      return Failure<AuthOutcome>(ErrorCode::BiometricLockout, "Windows Hello verification retries exhausted");
    case ABI::Windows::Security::Credentials::UI::UserConsentVerificationResult_Canceled:
      return Failure<AuthOutcome>(ErrorCode::UserCanceled, "User canceled Windows Hello verification");
  }
  return Failure<AuthOutcome>(ErrorCode::AuthenticationFailed, "Windows Hello verification did not succeed");
}

#else

SecureStorageResult<BiometricCapabilities> QueryWindowsHelloSync() {
  return SecureStorageResult<BiometricCapabilities>::Success(BiometricCapabilities{
      .availability = BiometricAvailability::Unsupported,
  });
}

SecureStorageResult<AuthOutcome> AuthenticateWindowsHelloSync(HWND, std::string) {
  return Failure<AuthOutcome>(ErrorCode::Unsupported,
                              "Windows Hello WinRT headers were not available in this build toolchain");
}

#endif

class WindowsBackend final : public Backend {
public:
  explicit WindowsBackend(InstallOptions options)
      : service_name_(options.service_name.empty() ? DefaultServiceName() : std::move(options.service_name)) {}

  Task<SecureStorageResult<StorageCapabilities>> QueryStorageCapabilitiesAsync() override {
    const auto bio = co_await RunWorker(QueryWindowsHelloSync);
    StorageCapabilities caps;
    caps.availability = StorageAvailability::Available;
    caps.backend = StorageBackendKind::WindowsDpapi;
    caps.hardware_backed = false;
    caps.max_value_bytes = kMaxValueBytes;
    caps.supported_accessibilities = {Accessibility::WhenUnlockedThisDeviceOnly};
    caps.supported_verifications = {UserVerification::None};
    caps.can_list_keys = true;
    if (bio.Succeeded() && bio->availability == BiometricAvailability::Available) {
      caps.supported_verifications.push_back(UserVerification::BiometryOrDeviceCredential);
      caps.biometric_binding = BiometricBindingStrength::ApplicationGated;
    } else {
      caps.biometric_binding = BiometricBindingStrength::None;
    }
    co_return SecureStorageResult<StorageCapabilities>::Success(std::move(caps));
  }

  Task<SecureStorageResult<void>> WriteAsync(std::string scope, std::string key, SecretBytes value,
                                             WriteOptions options) override {
    if (options.accessibility != Accessibility::WhenUnlockedThisDeviceOnly) {
      co_return Failure<void>(ErrorCode::Unsupported,
                              "Windows DPAPI backend only supports Accessibility::WhenUnlockedThisDeviceOnly");
    }
    if (options.verification == UserVerification::BiometryOnly ||
        options.verification == UserVerification::BiometryCurrentSet) {
      co_return Failure<void>(ErrorCode::Unsupported,
                              "Windows Hello does not support BiometryOnly or BiometryCurrentSet policies");
    }
    if (options.verification == UserVerification::BiometryOrDeviceCredential) {
      const auto bio = co_await RunWorker(QueryWindowsHelloSync);
      if (!bio.Succeeded()) co_return SecureStorageResult<void>::Failure(bio.Error());
      if (bio->availability != BiometricAvailability::Available) {
        co_return Failure<void>(
            bio->availability == BiometricAvailability::NotEnrolled ? ErrorCode::BiometricNotEnrolled
            : bio->availability == BiometricAvailability::Disabled  ? ErrorCode::PermissionDenied
            : bio->availability == BiometricAvailability::Unsupported
                ? ErrorCode::Unsupported
                : ErrorCode::BiometricUnavailable,
            "Windows Hello is not available for BiometryOrDeviceCredential protection");
      }
    }

    const auto path = ResolveVaultPath();
    co_return co_await worker_.Run(
        [path, service = service_name_, scope = std::move(scope), key = std::move(key), value = std::move(value),
         options](std::stop_token) mutable -> SecureStorageResult<void> {
          auto loaded = LoadVaultFile(path);
          if (!loaded.Succeeded()) return SecureStorageResult<void>::Failure(loaded.Error());
          auto& vault = loaded.Value();
          auto& bucket = vault[scope];
          if (!options.overwrite && bucket.find(key) != bucket.end()) {
            return Failure<void>(ErrorCode::AlreadyExists, "An entry already exists for this key");
          }

          const auto entropy = BuildEntropy(service, scope, key, options.accessibility, options.verification);
          auto protected_bytes = DpapiProtect(value.AsBytes(), entropy);
          if (!protected_bytes.Succeeded()) return SecureStorageResult<void>::Failure(protected_bytes.Error());

          VaultRecord record;
          record.accessibility = options.accessibility;
          record.verification = options.verification;
          record.ciphertext = std::move(protected_bytes).Value();
          bucket[key] = std::move(record);
          return SaveVaultFileAtomic(path, vault);
        });
  }

  Task<SecureStorageResult<std::optional<SecretBytes>>> ReadAsync(std::string scope, std::string key,
                                                                  ReadOptions options) override {
    const auto path = ResolveVaultPath();
    auto lookup = co_await worker_.Run(
        [path, scope, key](std::stop_token) -> SecureStorageResult<std::optional<VaultRecord>> {
          auto loaded = LoadVaultFile(path);
          if (!loaded.Succeeded()) {
            return SecureStorageResult<std::optional<VaultRecord>>::Failure(loaded.Error());
          }
          const auto scope_it = loaded->find(scope);
          if (scope_it == loaded->end()) {
            return SecureStorageResult<std::optional<VaultRecord>>::Success(std::nullopt);
          }
          const auto it = scope_it->second.find(key);
          if (it == scope_it->second.end()) {
            return SecureStorageResult<std::optional<VaultRecord>>::Success(std::nullopt);
          }
          return SecureStorageResult<std::optional<VaultRecord>>::Success(it->second);
        });

    if (!lookup.Succeeded()) {
      co_return SecureStorageResult<std::optional<SecretBytes>>::Failure(lookup.Error());
    }
    if (!lookup.Value().has_value()) {
      co_return SecureStorageResult<std::optional<SecretBytes>>::Success(std::nullopt);
    }

    auto record = std::move(*lookup.Value());
    if (record.verification != UserVerification::None) {
      if (!options.prompt) {
        co_return Failure<std::optional<SecretBytes>>(
            ErrorCode::InvalidArgument,
            "ReadOptions::prompt is required to read a Windows Hello-protected credential");
      }
      HWND hwnd = nullptr;
      if (options.owner) {
        hwnd = windows::GetPlatformWindow(*options.owner);
      }
      std::string prompt_text = options.prompt->title.empty()
                                    ? options.prompt->reason
                                    : (options.prompt->title + "\n" + options.prompt->reason);
      const auto auth = co_await RunWorker(AuthenticateWindowsHelloSync, hwnd, std::move(prompt_text));
      if (!auth.Succeeded()) {
        co_return SecureStorageResult<std::optional<SecretBytes>>::Failure(auth.Error());
      }
    }

    co_return co_await worker_.Run(
        [service = service_name_, scope = std::move(scope), key = std::move(key),
         record = std::move(record)](std::stop_token) -> SecureStorageResult<std::optional<SecretBytes>> {
          const auto entropy = BuildEntropy(service, scope, key, record.accessibility, record.verification);
          auto plain = DpapiUnprotect(record.ciphertext, entropy);
          if (!plain.Succeeded()) {
            return SecureStorageResult<std::optional<SecretBytes>>::Failure(plain.Error());
          }
          return SecureStorageResult<std::optional<SecretBytes>>::Success(std::move(plain).Value());
        });
  }

  Task<SecureStorageResult<bool>> ContainsAsync(std::string scope, std::string key) override {
    const auto path = ResolveVaultPath();
    co_return co_await worker_.Run([path, scope = std::move(scope), key = std::move(key)](std::stop_token) -> SecureStorageResult<bool> {
      auto loaded = LoadVaultFile(path);
      if (!loaded.Succeeded()) return SecureStorageResult<bool>::Failure(loaded.Error());
      const auto scope_it = loaded->find(scope);
      if (scope_it == loaded->end()) return SecureStorageResult<bool>::Success(false);
      return SecureStorageResult<bool>::Success(scope_it->second.find(key) != scope_it->second.end());
    });
  }

  Task<SecureStorageResult<bool>> DeleteAsync(std::string scope, std::string key) override {
    const auto path = ResolveVaultPath();
    co_return co_await worker_.Run([path, scope = std::move(scope), key = std::move(key)](std::stop_token) -> SecureStorageResult<bool> {
      auto loaded = LoadVaultFile(path);
      if (!loaded.Succeeded()) return SecureStorageResult<bool>::Failure(loaded.Error());
      auto& vault = loaded.Value();
      const auto scope_it = vault.find(scope);
      if (scope_it == vault.end()) return SecureStorageResult<bool>::Success(false);
      const bool removed = scope_it->second.erase(key) > 0;
      if (!removed) return SecureStorageResult<bool>::Success(false);
      if (scope_it->second.empty()) vault.erase(scope_it);
      const auto saved = SaveVaultFileAtomic(path, vault);
      if (!saved.Succeeded()) return SecureStorageResult<bool>::Failure(saved.Error());
      return SecureStorageResult<bool>::Success(true);
    });
  }

  Task<SecureStorageResult<std::vector<std::string>>> ListKeysAsync(std::string scope) override {
    const auto path = ResolveVaultPath();
    co_return co_await worker_.Run([path, scope = std::move(scope)](std::stop_token) -> SecureStorageResult<std::vector<std::string>> {
      auto loaded = LoadVaultFile(path);
      if (!loaded.Succeeded()) return SecureStorageResult<std::vector<std::string>>::Failure(loaded.Error());
      std::vector<std::string> keys;
      const auto scope_it = loaded->find(scope);
      if (scope_it != loaded->end()) {
        keys.reserve(scope_it->second.size());
        for (const auto& [k, _] : scope_it->second) keys.push_back(k);
      }
      return SecureStorageResult<std::vector<std::string>>::Success(std::move(keys));
    });
  }

  Task<SecureStorageResult<void>> ClearAsync(std::string scope) override {
    const auto path = ResolveVaultPath();
    co_return co_await worker_.Run([path, scope = std::move(scope)](std::stop_token) -> SecureStorageResult<void> {
      auto loaded = LoadVaultFile(path);
      if (!loaded.Succeeded()) return SecureStorageResult<void>::Failure(loaded.Error());
      auto& vault = loaded.Value();
      if (vault.erase(scope) == 0) return SecureStorageResult<void>::Success();
      return SaveVaultFileAtomic(path, vault);
    });
  }

  Task<SecureStorageResult<BiometricCapabilities>> QueryBiometricCapabilitiesAsync() override {
    co_return co_await RunWorker(QueryWindowsHelloSync);
  }

  Task<SecureStorageResult<AuthOutcome>> AuthenticateAsync(WindowHandle owner, AuthPrompt prompt,
                                                           AuthPolicy policy) override {
    if (policy.mode == AuthMode::BiometryOnly) {
      co_return Failure<AuthOutcome>(
          ErrorCode::Unsupported, "Windows Hello UserConsentVerifier does not support BiometryOnly without PIN fallback");
    }
    const HWND hwnd = windows::GetPlatformWindow(owner);
    if (!hwnd) {
      co_return Failure<AuthOutcome>(ErrorCode::InvalidArgument, "The originating Windows window is no longer open");
    }
    std::string prompt_text = prompt.title.empty() ? prompt.reason : (prompt.title + "\n" + prompt.reason);
    co_return co_await RunWorker(AuthenticateWindowsHelloSync, hwnd, std::move(prompt_text));
  }

private:
  std::filesystem::path ResolveVaultPath() {
    std::scoped_lock lock(path_mutex_);
    if (!cached_vault_path_.empty()) return cached_vault_path_;

    std::filesystem::path base_dir;
    try {
      const auto data_dir = UseApplication().Directories().data_directory;
      base_dir = std::filesystem::path(ToWide(data_dir.Path())) / L"huxerui_securestorage";
    } catch (...) {
      PWSTR local_app_data = nullptr;
      if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &local_app_data)) && local_app_data) {
        base_dir = std::filesystem::path(local_app_data) / L"HuxerUI" / L"SecureStorage";
        CoTaskMemFree(local_app_data);
      } else {
        base_dir = std::filesystem::temp_directory_path() / L"HuxerUI_SecureStorage";
      }
    }
    cached_vault_path_ = base_dir / (ToWide(SanitizeFilename(service_name_)) + L".vault");
    return cached_vault_path_;
  }

  std::string service_name_;
  std::mutex path_mutex_;
  std::filesystem::path cached_vault_path_;
  WorkerSequence worker_;
};

} // namespace

std::shared_ptr<Backend> CreatePlatformBackend(InstallOptions options) {
  return std::make_shared<WindowsBackend>(std::move(options));
}

} // namespace huxerui::securestorage::detail
