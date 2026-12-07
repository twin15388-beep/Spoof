#include "hwid/win/util.hpp"

#include <cstdio>
#include <iterator>

namespace hwid::win {

std::string to_utf8(const std::wstring& s) {
    if (s.empty()) return {};
    const int need = ::WideCharToMultiByte(CP_UTF8, 0, s.data(), static_cast<int>(s.size()),
                                          nullptr, 0, nullptr, nullptr);
    if (need <= 0) return {};
    std::string out(static_cast<size_t>(need), '\0');
    ::WideCharToMultiByte(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), need,
                          nullptr, nullptr);
    return out;
}

std::wstring to_wide(const std::string& s) {
    if (s.empty()) return {};
    const int need = ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()),
                                          nullptr, 0);
    if (need <= 0) return {};
    std::wstring out(static_cast<size_t>(need), L'\0');
    ::MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), need);
    return out;
}

std::string last_error(DWORD code) {
    if (code == 0) code = ::GetLastError();
    // Wide variant on purpose: FormatMessageA returns text in the system ANSI
    // code page, which comes out as mojibake next to our UTF-8 output.
    wchar_t wbuf[512] = {};
    const DWORD n = ::FormatMessageW(
        FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, code, 0, wbuf,
        static_cast<DWORD>(std::size(wbuf) - 1), nullptr);
    std::string msg = n ? to_utf8(std::wstring(wbuf, n)) : std::string("unknown error");
    while (!msg.empty() && (msg.back() == '\r' || msg.back() == '\n' || msg.back() == ' ')) {
        msg.pop_back();
    }
    char head[32];
    std::snprintf(head, sizeof head, "0x%08lX: ", static_cast<unsigned long>(code));
    return std::string(head) + msg;
}

bool is_elevated() {
    HANDLE token = nullptr;
    if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    TOKEN_ELEVATION elev{};
    DWORD len = 0;
    const BOOL ok = ::GetTokenInformation(token, TokenElevation, &elev, sizeof elev, &len);
    ::CloseHandle(token);
    return ok && elev.TokenIsElevated != 0;
}

bool enable_privilege(const wchar_t* name) {
    HANDLE token = nullptr;
    if (!::OpenProcessToken(::GetCurrentProcess(),
                            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) {
        return false;
    }
    LUID luid{};
    bool ok = false;
    if (::LookupPrivilegeValueW(nullptr, name, &luid)) {
        TOKEN_PRIVILEGES tp{};
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        ok = ::AdjustTokenPrivileges(token, FALSE, &tp, sizeof tp, nullptr, nullptr) != 0 &&
             ::GetLastError() == ERROR_SUCCESS;
    }
    ::CloseHandle(token);
    return ok;
}

}  // namespace hwid::win
