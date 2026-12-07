#pragma once

#include "WinPrelude.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace spoof::win {

struct WinError {
    int64_t code = 0;
    std::string context;
    std::string message;

    explicit operator bool() const { return code != 0; }
    void Clear() {
        code = 0;
        context.clear();
        message.clear();
    }
    std::string Describe() const;
};

WinError MakeLastError(std::string context, DWORD code = ::GetLastError());
WinError MakeHresult(std::string context, HRESULT hr);
WinError MakeNtstatus(std::string context, LONG status);

std::optional<std::wstring> Utf8ToWide(std::string_view utf8);
std::string WideToUtf8(std::wstring_view wide);
std::string FormatSystemMessage(DWORD code);

} // namespace spoof::win
