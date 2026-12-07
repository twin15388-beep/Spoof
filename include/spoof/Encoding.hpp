#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace spoof {

// Pure UTF-8 <-> UTF-16LE codecs used by registry REG_SZ / REG_MULTI_SZ snapshots on all hosts.
// Strict validation: unpaired surrogates, odd byte counts, and truncated code points are rejected.
std::optional<std::string> Utf16LeToUtf8(std::span<const uint8_t> bytes);
std::vector<uint8_t> Utf8ToUtf16Le(std::string_view utf8);
bool IsValidUtf8(std::string_view utf8);

// Registry REG_SZ stores a single NUL-terminated UTF-16LE string.
// Registry REG_MULTI_SZ stores a sequence of NUL-terminated UTF-16LE strings ending in an extra NUL.
std::optional<std::string> DecodeRegSz(std::span<const uint8_t> raw);
std::vector<uint8_t> EncodeRegSz(std::string_view utf8);
std::optional<std::vector<std::string>> DecodeRegMultiSz(std::span<const uint8_t> raw);
std::vector<uint8_t> EncodeRegMultiSz(const std::vector<std::string>& items);

std::string HexEncode(std::span<const uint8_t> bytes, bool uppercase = true);
std::optional<std::vector<uint8_t>> HexDecode(std::string_view hex);

// SHA-256 (FIPS 180-4) implemented as a pure function so manifest integrity and profile pinning
// are identical on Windows and on isolated host checks.
std::array<uint8_t, 32> Sha256(std::span<const uint8_t> data);
std::string Sha256Hex(std::string_view text);
std::string Sha256Hex(std::span<const uint8_t> data);

} // namespace spoof
