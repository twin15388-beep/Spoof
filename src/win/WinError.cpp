#include "WinError.hpp"

#include "WinHandles.hpp"
#include "spoof/Encoding.hpp"
#include "spoof/Generators.hpp"

#include <cstdio>
#include <limits>
#include <vector>

namespace spoof::win {

namespace {
std::string HexCode32(uint32_t v) {
    char buf[16]{};
    std::snprintf(buf, sizeof(buf), "0x%08lX", static_cast<unsigned long>(v));
    return buf;
}
} // namespace

std::string WideToUtf8(std::wstring_view wide) {
    if (wide.empty()) {
        return {};
    }
    if (wide.size() > static_cast<size_t>(std::numeric_limits<int>::max())) {
        return {};
    }
    const int srcLen = static_cast<int>(wide.size());
    const int needed = ::WideCharToMultiByte(CP_UTF8, 0, wide.data(), srcLen, nullptr, 0, nullptr, nullptr);
    if (needed <= 0) {
        return {};
    }
    std::string out(static_cast<size_t>(needed), '\0');
    const int written = ::WideCharToMultiByte(CP_UTF8, 0, wide.data(), srcLen, out.data(), needed, nullptr, nullptr);
    if (written != needed) {
        return {};
    }
    return out;
}

std::optional<std::wstring> Utf8ToWide(std::string_view utf8) {
    if (utf8.empty()) {
        return std::wstring{};
    }
    if (utf8.size() > static_cast<size_t>(std::numeric_limits<int>::max())) {
        return std::nullopt;
    }
    const int srcLen = static_cast<int>(utf8.size());
    const int needed = ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), srcLen, nullptr, 0);
    if (needed <= 0) {
        return std::nullopt;
    }
    std::wstring out(static_cast<size_t>(needed), L'\0');
    const int written = ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), srcLen, out.data(), needed);
    if (written != needed) {
        return std::nullopt;
    }
    return out;
}

std::string FormatSystemMessage(DWORD code) {
    LPWSTR raw = nullptr;
    const DWORD flags = FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS;
    const DWORD len = ::FormatMessageW(flags, nullptr, code, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
                                       reinterpret_cast<LPWSTR>(&raw), 0, nullptr);
    if (len == 0 || raw == nullptr) {
        return "error " + HexCode32(code);
    }
    LocalFreeBuffer holder(reinterpret_cast<HLOCAL>(raw));
    std::string msg = TrimAscii(WideToUtf8(std::wstring_view(raw, len)));
    if (msg.empty()) {
        msg = "system error " + std::to_string(code);
    }
    return msg;
}

WinError MakeLastError(std::string context, DWORD code) {
    WinError e;
    e.code = static_cast<int64_t>(code);
    e.context = std::move(context);
    e.message = FormatSystemMessage(code);
    return e;
}

WinError MakeHresult(std::string context, HRESULT hr) {
    WinError e;
    e.code = static_cast<int64_t>(hr);
    e.context = std::move(context);
    e.message = FormatSystemMessage(static_cast<DWORD>(hr));
    return e;
}

WinError MakeNtstatus(std::string context, LONG status) {
    WinError e;
    e.code = static_cast<int64_t>(status);
    e.context = std::move(context);
    e.message = "NTSTATUS 0x" + HexEncode(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(&status), 4), true);
    return e;
}

std::string WinError::Describe() const {
    if (code == 0) {
        return context.empty() ? "ok" : context;
    }
    const auto code32 = static_cast<uint32_t>(code);
    const std::string hex = HexCode32(code32);
    if (code > 0 && code <= 0xFFFF) {
        return context + ": " + message + " [Win32 code " + std::to_string(code) + " / " + hex + "]";
    }
    return context + ": " + message + " [" + hex + "]";
}

} // namespace spoof::win
