#include "CryptoRandom.hpp"

#include <bcrypt.h>

#include <cstdio>
#include <limits>

namespace spoof::win {

bool FillRandomBytes(std::span<uint8_t> out, WinError* err) {
    if (out.size() > static_cast<size_t>(std::numeric_limits<ULONG>::max())) {
        if (err) {
            *err = MakeLastError("BCryptGenRandom size exceeds ULONG", ERROR_INVALID_PARAMETER);
        }
        return false;
    }
    if (out.empty()) {
        return true;
    }
    const NTSTATUS status = ::BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(out.data()),
                                              static_cast<ULONG>(out.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (status < 0) {
        if (err) {
            *err = MakeNtstatus("BCryptGenRandom", status);
        }
        return false;
    }
    return true;
}

std::string GetUtcTimestampIso8601() {
    SYSTEMTIME st{};
    ::GetSystemTime(&st);
    char buf[40]{};
    std::snprintf(buf, sizeof(buf), "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ",
                  st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
    return std::string(buf);
}

} // namespace spoof::win
