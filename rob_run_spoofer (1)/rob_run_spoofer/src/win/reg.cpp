#include "hwid/win/reg.hpp"

namespace hwid::win {
namespace {

constexpr REGSAM kView = KEY_WOW64_64KEY;

}  // namespace

std::wstring root_name(HKEY root) {
    if (root == HKEY_LOCAL_MACHINE) return L"HKLM";
    if (root == HKEY_CURRENT_USER) return L"HKCU";
    if (root == HKEY_CLASSES_ROOT) return L"HKCR";
    if (root == HKEY_USERS) return L"HKU";
    return L"HK?";
}

bool reg_read(HKEY root, const std::wstring& subkey, const std::wstring& name, RegValue& out,
              std::string& err) {
    out = RegValue{};
    out.subkey = subkey;
    out.name = name;

    HKEY key = nullptr;
    const LSTATUS open = ::RegOpenKeyExW(root, subkey.c_str(), 0, KEY_READ | kView, &key);
    if (open != ERROR_SUCCESS) {
        if (open == ERROR_FILE_NOT_FOUND || open == ERROR_PATH_NOT_FOUND) {
            out.exists = false;
            return true;  // absent is a valid state, not an error
        }
        err = "RegOpenKeyExW(" + to_utf8(subkey) + "): " + last_error(static_cast<DWORD>(open));
        return false;
    }

    DWORD type = REG_NONE;
    DWORD size = 0;
    LSTATUS st = ::RegQueryValueExW(key, name.c_str(), nullptr, &type, nullptr, &size);
    if (st == ERROR_FILE_NOT_FOUND) {
        out.exists = false;
        ::RegCloseKey(key);
        return true;
    }
    if (st != ERROR_SUCCESS) {
        err = "RegQueryValueExW size(" + to_utf8(name) + "): " + last_error(static_cast<DWORD>(st));
        ::RegCloseKey(key);
        return false;
    }

    out.data.assign(size, 0);
    st = ::RegQueryValueExW(key, name.c_str(), nullptr, &type, out.data.data(), &size);
    ::RegCloseKey(key);
    if (st != ERROR_SUCCESS) {
        err = "RegQueryValueExW data(" + to_utf8(name) + "): " + last_error(static_cast<DWORD>(st));
        return false;
    }
    out.data.resize(size);
    out.type = type;
    out.exists = true;
    return true;
}

bool reg_write_string(HKEY root, const std::wstring& subkey, const std::wstring& name,
                      const std::wstring& value, std::string& err) {
    HKEY key = nullptr;
    const LSTATUS open = ::RegOpenKeyExW(root, subkey.c_str(), 0, KEY_SET_VALUE | kView, &key);
    if (open != ERROR_SUCCESS) {
        err = "RegOpenKeyExW(write)(" + to_utf8(subkey) + "): " +
              last_error(static_cast<DWORD>(open));
        return false;
    }
    const DWORD bytes = static_cast<DWORD>((value.size() + 1) * sizeof(wchar_t));
    const LSTATUS st = ::RegSetValueExW(key, name.c_str(), 0, REG_SZ,
                                        reinterpret_cast<const BYTE*>(value.c_str()), bytes);
    ::RegCloseKey(key);
    if (st != ERROR_SUCCESS) {
        err = "RegSetValueExW(" + to_utf8(subkey) + "\\" + to_utf8(name) + "): " +
              last_error(static_cast<DWORD>(st));
        return false;
    }
    return true;
}

bool reg_write_dword(HKEY root, const std::wstring& subkey, const std::wstring& name, DWORD value,
                     std::string& err) {
    HKEY key = nullptr;
    const LSTATUS open = ::RegOpenKeyExW(root, subkey.c_str(), 0, KEY_SET_VALUE | kView, &key);
    if (open != ERROR_SUCCESS) {
        err = "RegOpenKeyExW(write)(" + to_utf8(subkey) + "): " +
              last_error(static_cast<DWORD>(open));
        return false;
    }
    const LSTATUS st = ::RegSetValueExW(key, name.c_str(), 0, REG_DWORD,
                                        reinterpret_cast<const BYTE*>(&value), sizeof value);
    ::RegCloseKey(key);
    if (st != ERROR_SUCCESS) {
        err = "RegSetValueExW(" + to_utf8(name) + "): " + last_error(static_cast<DWORD>(st));
        return false;
    }
    return true;
}

bool reg_delete_value(HKEY root, const std::wstring& subkey, const std::wstring& name,
                      std::string& err) {
    HKEY key = nullptr;
    const LSTATUS open = ::RegOpenKeyExW(root, subkey.c_str(), 0, KEY_SET_VALUE | kView, &key);
    if (open != ERROR_SUCCESS) {
        err = "RegOpenKeyExW(delete)(" + to_utf8(subkey) + "): " +
              last_error(static_cast<DWORD>(open));
        return false;
    }
    const LSTATUS st = ::RegDeleteValueW(key, name.c_str());
    ::RegCloseKey(key);
    if (st != ERROR_SUCCESS && st != ERROR_FILE_NOT_FOUND) {
        err = "RegDeleteValueW(" + to_utf8(name) + "): " + last_error(static_cast<DWORD>(st));
        return false;
    }
    return true;
}

std::wstring reg_value_text(const RegValue& v) {
    if (!v.exists) return {};
    if (v.type != REG_SZ && v.type != REG_EXPAND_SZ) return {};
    if (v.data.size() < sizeof(wchar_t)) return {};
    const size_t chars = v.data.size() / sizeof(wchar_t);
    std::wstring s(reinterpret_cast<const wchar_t*>(v.data.data()), chars);
    while (!s.empty() && s.back() == L'\0') s.pop_back();
    return s;
}

}  // namespace hwid::win
