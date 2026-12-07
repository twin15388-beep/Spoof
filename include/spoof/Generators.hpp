#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace spoof {

using MacAddress = std::array<uint8_t, 6>;

enum class GuidStyle {
    LowerNoBraces,   // MachineGuid, SusClientId: xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
    UpperBraces      // HwProfileGuid, SQM MachineId: {XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}
};

bool IsValidGuid(std::string_view text);
std::optional<std::string> NormalizeGuid(std::string_view text, GuidStyle style);
std::string MakeUuidV4(std::span<const uint8_t, 16> randomBytes, GuidStyle style);

std::optional<MacAddress> ParseMacAddress(std::string_view text);
bool IsUnicastLocallyAdministered(const MacAddress& mac);
std::string FormatMacRegistry(const MacAddress& mac); // 12 uppercase hex chars, no separators
std::string FormatMacColon(const MacAddress& mac);    // AA:BB:CC:DD:EE:FF
MacAddress MakeLocallyAdministeredMac(std::span<const uint8_t, 6> randomBytes);

// Windows ProductId string (NOT DigitalProductId): NNNNN-NNN-NNNNNNN-NNNNN (23 chars).
bool IsValidProductId(std::string_view text);
std::string MakeProductId(std::span<const uint8_t, 20> randomBytes);

// NetBIOS-compatible DNS hostname: 1..15 chars [A-Z0-9-], no leading/trailing '-', not all digits.
// Kept <= MAX_COMPUTERNAME_LENGTH (15) so SetComputerNameExW(ComputerNamePhysicalDnsHostname)
// does not diverge NetBIOS and DNS names (Microsoft Learn SetComputerNameExW).
inline constexpr size_t kMaxComputerNameLength = 15;
bool IsValidComputerName(std::string_view text);
std::string NormalizeComputerName(std::string_view text);
std::string MakeComputerName(std::span<const uint8_t, 8> randomBytes, std::string_view prefix = "DESKTOP-");

struct ParsedVolumeSerial {
    uint32_t serial32 = 0;
    std::optional<uint64_t> serial64;
};

// Accepts "XXXX-XXXX", "XXXXXXXX" (32-bit), or "XXXX-XXXX-XXXX-XXXX" / 16 hex digits (NTFS 64-bit).
std::optional<ParsedVolumeSerial> ParseVolumeSerial(std::string_view text);
std::string FormatVolumeSerial32(uint32_t serial);
std::string FormatVolumeSerial64(uint64_t serial);
uint32_t MakeVolumeSerial32(std::span<const uint8_t, 4> randomBytes);

std::string ToUpperAscii(std::string_view s);
std::string ToLowerAscii(std::string_view s);
std::string TrimAscii(std::string_view s);

} // namespace spoof
