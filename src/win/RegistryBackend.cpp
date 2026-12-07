#include "RegistryBackend.hpp"

#include "spoof/Encoding.hpp"
#include "spoof/Generators.hpp"

#include <algorithm>

namespace spoof::win {

static_assert(kRegNone == REG_NONE);
static_assert(kRegSz == REG_SZ);
static_assert(kRegExpandSz == REG_EXPAND_SZ);
static_assert(kRegBinary == REG_BINARY);
static_assert(kRegDword == REG_DWORD);
static_assert(kRegMultiSz == REG_MULTI_SZ);
static_assert(kRegQword == REG_QWORD);

std::optional<HKEY> RegistryBackend::ResolveRoot(const std::string& rootUtf8) {
    const std::string r = ToUpperAscii(TrimAscii(rootUtf8));
    if (r == "HKLM" || r == "HKEY_LOCAL_MACHINE") return HKEY_LOCAL_MACHINE;
    if (r == "HKCU" || r == "HKEY_CURRENT_USER") return HKEY_CURRENT_USER;
    return std::nullopt;
}

bool RegistryBackend::ReadValue(
    const std::string& root,
    const std::string& subkey,
    const std::string& valueName,
    RegistrySnapshot& out,
    WinError& err) {
    err.Clear();
    out = RegistrySnapshot{};
    out.root = root;
    out.subkey = subkey;
    out.valueName = valueName;

    const auto hRoot = ResolveRoot(root);
    if (!hRoot) {
        err = MakeLastError("ResolveRoot(" + root + ")", ERROR_INVALID_PARAMETER);
        return false;
    }
    const auto wSubkey = Utf8ToWide(subkey);
    const auto wValue = Utf8ToWide(valueName);
    if (!wSubkey || !wValue) {
        err = MakeLastError("registry path UTF-8 conversion", ERROR_NO_UNICODE_TRANSLATION);
        return false;
    }

    UniqueHKey key;
    LSTATUS st = ::RegOpenKeyExW(*hRoot, wSubkey->c_str(), 0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, key.Put());
    if (st == ERROR_FILE_NOT_FOUND || st == ERROR_PATH_NOT_FOUND) {
        out.keyExisted = false;
        out.existed = false;
        return true;
    }
    if (st != ERROR_SUCCESS) {
        err = MakeLastError("RegOpenKeyExW(" + subkey + ")", static_cast<DWORD>(st));
        return false;
    }
    out.keyExisted = true;

    DWORD type = REG_NONE;
    DWORD byteCount = 0;
    st = ::RegQueryValueExW(key.Get(), wValue->empty() ? nullptr : wValue->c_str(), nullptr, &type, nullptr, &byteCount);
    if (st == ERROR_FILE_NOT_FOUND) {
        out.existed = false;
        return true;
    }
    if (st != ERROR_SUCCESS) {
        err = MakeLastError("RegQueryValueExW(size) " + valueName, static_cast<DWORD>(st));
        return false;
    }
    if (byteCount > kMaxValueBytes) {
        err = MakeLastError("registry value exceeds 16 MiB bound", ERROR_NOT_SUPPORTED);
        return false;
    }

    std::vector<uint8_t> buffer(byteCount);
    uint8_t dummy = 0;
    BYTE* dataPtr = buffer.empty() ? &dummy : buffer.data();
    DWORD readCount = byteCount;
    st = ::RegQueryValueExW(key.Get(), wValue->empty() ? nullptr : wValue->c_str(), nullptr, &type, dataPtr, &readCount);
    if (st != ERROR_SUCCESS) {
        err = MakeLastError("RegQueryValueExW(data) " + valueName, static_cast<DWORD>(st));
        return false;
    }
    if (readCount != byteCount) {
        err = MakeLastError("registry value changed size during read (partial read rejected)", ERROR_INVALID_DATA);
        return false;
    }

    out.existed = true;
    out.regType = static_cast<uint32_t>(type);
    out.rawData = std::move(buffer);
    return true;
}

bool RegistryBackend::ValidateValuePayload(uint32_t regType, std::span<const uint8_t> data, std::string& reason) {
    if (data.size() > kMaxValueBytes) {
        reason = "payload exceeds 16 MiB";
        return false;
    }
    switch (regType) {
    case kRegSz:
    case kRegExpandSz:
        if (data.size() < 2 || data[data.size() - 2] != 0 || data[data.size() - 1] != 0) {
            reason = "REG_SZ must end with a UTF-16LE NUL terminator";
            return false;
        }
        if (!DecodeRegSz(data)) {
            reason = "REG_SZ payload is not valid NUL-terminated UTF-16LE";
            return false;
        }
        return true;
    case kRegDword:
        if (data.size() != 4) {
            reason = "REG_DWORD payload must be exactly 4 bytes";
            return false;
        }
        return true;
    case kRegQword:
        if (data.size() != 8) {
            reason = "REG_QWORD payload must be exactly 8 bytes";
            return false;
        }
        return true;
    case kRegMultiSz:
        if (!DecodeRegMultiSz(data)) {
            reason = "REG_MULTI_SZ payload is not valid double-NUL-terminated UTF-16LE";
            return false;
        }
        return true;
    case kRegBinary:
        return true;
    default:
        reason = "unsupported registry value type " + std::to_string(regType);
        return false;
    }
}

bool RegistryBackend::WriteValueVerified(
    const RegistrySnapshot& original,
    uint32_t newType,
    std::span<const uint8_t> newData,
    WinError& err) {
    err.Clear();
    std::string reason;
    if (!ValidateValuePayload(newType, newData, reason)) {
        err = MakeLastError("ValidateValuePayload: " + reason, ERROR_INVALID_DATA);
        return false;
    }
    if (original.existed && original.regType != newType) {
        err = MakeLastError(
            "refusing type change: existing type " + std::to_string(original.regType) +
                " != planned type " + std::to_string(newType),
            ERROR_INVALID_DATATYPE);
        return false;
    }

    const auto hRoot = ResolveRoot(original.root);
    const auto wSubkey = Utf8ToWide(original.subkey);
    const auto wValue = Utf8ToWide(original.valueName);
    if (!hRoot || !wSubkey || !wValue) {
        err = MakeLastError("registry path conversion", ERROR_NO_UNICODE_TRANSLATION);
        return false;
    }

    // Re-read immediately before writing so concurrent external edits are detected.
    RegistrySnapshot current;
    if (!ReadValue(original.root, original.subkey, original.valueName, current, err)) {
        return false;
    }
    if (current.existed != original.existed ||
        (current.existed && (current.regType != original.regType || current.rawData != original.rawData))) {
        err = MakeLastError("registry value changed externally since backup; aborting write", ERROR_BUSY);
        return false;
    }

    UniqueHKey key;
    DWORD disposition = 0;
    LSTATUS st = ::RegCreateKeyExW(*hRoot, wSubkey->c_str(), 0, nullptr, REG_OPTION_NON_VOLATILE,
                                   KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr, key.Put(), &disposition);
    if (st != ERROR_SUCCESS) {
        err = MakeLastError("RegCreateKeyExW(" + original.subkey + ")", static_cast<DWORD>(st));
        return false;
    }

    const uint8_t dummy = 0;
    const BYTE* dataPtr = newData.empty() ? &dummy : newData.data();
    st = ::RegSetValueExW(key.Get(), wValue->empty() ? nullptr : wValue->c_str(), 0, static_cast<DWORD>(newType),
                          dataPtr, static_cast<DWORD>(newData.size()));
    if (st != ERROR_SUCCESS) {
        err = MakeLastError("RegSetValueExW(" + original.valueName + ")", static_cast<DWORD>(st));
        return false;
    }
    st = ::RegFlushKey(key.Get());
    if (st != ERROR_SUCCESS) {
        err = MakeLastError("RegFlushKey", static_cast<DWORD>(st));
        return false;
    }
    key.Reset();

    RegistrySnapshot verify;
    if (!ReadValue(original.root, original.subkey, original.valueName, verify, err)) {
        return false;
    }
    if (!verify.existed || verify.regType != newType ||
        !std::equal(verify.rawData.begin(), verify.rawData.end(), newData.begin(), newData.end())) {
        err = MakeLastError("registry readback mismatch after RegSetValueExW", ERROR_INVALID_DATA);
        return false;
    }
    return true;
}

bool RegistryBackend::RestoreValueVerified(const RegistrySnapshot& original, WinError& err) {
    err.Clear();
    if (original.existed) {
        RegistrySnapshot current;
        if (!ReadValue(original.root, original.subkey, original.valueName, current, err)) {
            return false;
        }
        // If already byte-identical to original, nothing to write.
        if (current.existed && current.regType == original.regType && current.rawData == original.rawData) {
            return true;
        }
        // Allow restoring even when current value differs (it is our applied value), but keep original type.
        RegistrySnapshot baseline = current;
        baseline.regType = original.regType;
        const auto hRoot = ResolveRoot(original.root);
        const auto wSubkey = Utf8ToWide(original.subkey);
        const auto wValue = Utf8ToWide(original.valueName);
        if (!hRoot || !wSubkey || !wValue) {
            err = MakeLastError("registry path conversion", ERROR_NO_UNICODE_TRANSLATION);
            return false;
        }
        UniqueHKey key;
        LSTATUS st = ::RegCreateKeyExW(*hRoot, wSubkey->c_str(), 0, nullptr, REG_OPTION_NON_VOLATILE,
                                       KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr, key.Put(), nullptr);
        if (st != ERROR_SUCCESS) {
            err = MakeLastError("RegCreateKeyExW(restore)", static_cast<DWORD>(st));
            return false;
        }
        st = ::RegSetValueExW(key.Get(), wValue->empty() ? nullptr : wValue->c_str(), 0,
                              static_cast<DWORD>(original.regType), original.rawData.data(),
                              static_cast<DWORD>(original.rawData.size()));
        if (st != ERROR_SUCCESS) {
            err = MakeLastError("RegSetValueExW(restore)", static_cast<DWORD>(st));
            return false;
        }
        st = ::RegFlushKey(key.Get());
        if (st != ERROR_SUCCESS) {
            err = MakeLastError("RegFlushKey(restore)", static_cast<DWORD>(st));
            return false;
        }
        key.Reset();
        RegistrySnapshot verify;
        if (!ReadValue(original.root, original.subkey, original.valueName, verify, err)) {
            return false;
        }
        if (!verify.existed || verify.regType != original.regType || verify.rawData != original.rawData) {
            err = MakeLastError("restore readback mismatch", ERROR_INVALID_DATA);
            return false;
        }
        return true;
    }

    const auto hRoot = ResolveRoot(original.root);
    const auto wSubkey = Utf8ToWide(original.subkey);
    const auto wValue = Utf8ToWide(original.valueName);
    if (!hRoot || !wSubkey || !wValue) {
        err = MakeLastError("registry path conversion", ERROR_NO_UNICODE_TRANSLATION);
        return false;
    }
    UniqueHKey key;
    LSTATUS st = ::RegOpenKeyExW(*hRoot, wSubkey->c_str(), 0, KEY_SET_VALUE | KEY_WOW64_64KEY, key.Put());
    if (st == ERROR_FILE_NOT_FOUND || st == ERROR_PATH_NOT_FOUND) {
        return true;
    }
    if (st != ERROR_SUCCESS) {
        err = MakeLastError("RegOpenKeyExW(delete restore)", static_cast<DWORD>(st));
        return false;
    }
    st = ::RegDeleteValueW(key.Get(), wValue->empty() ? nullptr : wValue->c_str());
    if (st != ERROR_SUCCESS && st != ERROR_FILE_NOT_FOUND) {
        err = MakeLastError("RegDeleteValueW(restore)", static_cast<DWORD>(st));
        return false;
    }
    st = ::RegFlushKey(key.Get());
    if (st != ERROR_SUCCESS) {
        err = MakeLastError("RegFlushKey(delete restore)", static_cast<DWORD>(st));
        return false;
    }
    key.Reset();

    RegistrySnapshot verify;
    if (!ReadValue(original.root, original.subkey, original.valueName, verify, err)) {
        return false;
    }
    if (verify.existed) {
        err = MakeLastError("value still present after delete restore", ERROR_INVALID_DATA);
        return false;
    }
    if (!original.keyExisted && verify.keyExisted) {
        // Best-effort removal of the key we created; RegDeleteKeyW only succeeds if it has no subkeys.
        const auto pos = original.subkey.find_last_of('\\');
        if (pos != std::string::npos) {
            const auto wParent = Utf8ToWide(original.subkey.substr(0, pos));
            const auto wLeaf = Utf8ToWide(original.subkey.substr(pos + 1));
            if (wParent && wLeaf) {
                UniqueHKey parent;
                if (::RegOpenKeyExW(*hRoot, wParent->c_str(), 0, DELETE | KEY_WOW64_64KEY, parent.Put()) == ERROR_SUCCESS) {
                    ::RegDeleteKeyW(parent.Get(), wLeaf->c_str());
                }
            }
        }
    }
    return true;
}

std::optional<std::vector<std::string>> RegistryBackend::EnumerateSubkeys(
    const std::string& root,
    const std::string& subkey,
    WinError& err) {
    err.Clear();
    const auto hRoot = ResolveRoot(root);
    const auto wSubkey = Utf8ToWide(subkey);
    if (!hRoot || !wSubkey) {
        err = MakeLastError("registry path conversion", ERROR_NO_UNICODE_TRANSLATION);
        return std::nullopt;
    }
    UniqueHKey key;
    LSTATUS st = ::RegOpenKeyExW(*hRoot, wSubkey->c_str(), 0, KEY_ENUMERATE_SUB_KEYS | KEY_WOW64_64KEY, key.Put());
    if (st == ERROR_FILE_NOT_FOUND || st == ERROR_PATH_NOT_FOUND) {
        return std::vector<std::string>{};
    }
    if (st != ERROR_SUCCESS) {
        err = MakeLastError("RegOpenKeyExW(enum)", static_cast<DWORD>(st));
        return std::nullopt;
    }

    DWORD subkeyCount = 0;
    DWORD maxNameChars = 0;
    st = ::RegQueryInfoKeyW(key.Get(), nullptr, nullptr, nullptr, &subkeyCount, &maxNameChars, nullptr,
                            nullptr, nullptr, nullptr, nullptr, nullptr);
    if (st != ERROR_SUCCESS) {
        err = MakeLastError("RegQueryInfoKeyW", static_cast<DWORD>(st));
        return std::nullopt;
    }
    if (subkeyCount > kMaxSubkeys || maxNameChars > 32767) {
        err = MakeLastError("subkey enumeration exceeds bounds", ERROR_NOT_SUPPORTED);
        return std::nullopt;
    }

    std::vector<wchar_t> nameBuf(static_cast<size_t>(maxNameChars) + 2, L'\0');
    std::vector<std::string> names;
    names.reserve(subkeyCount);
    for (DWORD i = 0; i < subkeyCount; ++i) {
        DWORD nameLen = static_cast<DWORD>(nameBuf.size());
        st = ::RegEnumKeyExW(key.Get(), i, nameBuf.data(), &nameLen, nullptr, nullptr, nullptr, nullptr);
        if (st == ERROR_NO_MORE_ITEMS) {
            break;
        }
        if (st != ERROR_SUCCESS) {
            err = MakeLastError("RegEnumKeyExW", static_cast<DWORD>(st));
            return std::nullopt;
        }
        if (nameLen >= nameBuf.size()) {
            err = MakeLastError("RegEnumKeyExW name length out of bounds", ERROR_INVALID_DATA);
            return std::nullopt;
        }
        names.push_back(WideToUtf8(std::wstring_view(nameBuf.data(), nameLen)));
    }
    return names;
}

} // namespace spoof::win
