#include "hwid/win/smbios.hpp"

namespace hwid::win {

bool read_smbios_raw(std::vector<uint8_t>& out, std::string& err) {
    out.clear();
    // Same value MSVC produces for the multichar literal 'RSMB'
    // (0x52534D42); spelled out so the build stays warning-clean.
    constexpr DWORD kProviderRsmb =
        (static_cast<DWORD>('R') << 24) | (static_cast<DWORD>('S') << 16) |
        (static_cast<DWORD>('M') << 8) | static_cast<DWORD>('B');
    const DWORD provider = kProviderRsmb;
    const UINT size = ::GetSystemFirmwareTable(provider, 0, nullptr, 0);
    if (size == 0) {
        err = "GetSystemFirmwareTable(size): " + last_error();
        return false;
    }
    out.assign(size, 0);
    const UINT got = ::GetSystemFirmwareTable(provider, 0, out.data(), size);
    if (got == 0) {
        err = "GetSystemFirmwareTable(data): " + last_error();
        out.clear();
        return false;
    }
    out.resize(got);
    return true;
}

}  // namespace hwid::win
