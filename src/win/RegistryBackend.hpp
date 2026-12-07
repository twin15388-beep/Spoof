#pragma once

#include "WinError.hpp"
#include "WinHandles.hpp"
#include "spoof/RestorePoint.hpp"

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace spoof::win {

// All access is pinned to the 64-bit registry view (KEY_WOW64_64KEY) so WOW6432Node redirection
// can never split reads and writes across different views.
class RegistryBackend {
public:
    static std::optional<HKEY> ResolveRoot(const std::string& rootUtf8);

    static bool ReadValue(
        const std::string& root,
        const std::string& subkey,
        const std::string& valueName,
        RegistrySnapshot& out,
        WinError& err);

    static bool ValidateValuePayload(uint32_t regType, std::span<const uint8_t> data, std::string& reason);

    static bool WriteValueVerified(
        const RegistrySnapshot& original,
        uint32_t newType,
        std::span<const uint8_t> newData,
        WinError& err);

    static bool RestoreValueVerified(const RegistrySnapshot& original, WinError& err);

    static std::optional<std::vector<std::string>> EnumerateSubkeys(
        const std::string& root,
        const std::string& subkey,
        WinError& err);

private:
    static constexpr DWORD kMaxValueBytes = 16u * 1024u * 1024u;
    static constexpr DWORD kMaxSubkeys = 4096;
};

} // namespace spoof::win
