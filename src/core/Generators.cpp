#include "spoof/Generators.hpp"

#include <algorithm>

namespace spoof {

namespace {

bool IsHexChar(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

int HexValue(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

std::string FormatUuidBytes(std::span<const uint8_t, 16> b, GuidStyle style) {
    static constexpr size_t kHyphenAfter[] = {4, 6, 8, 10};
    const bool upper = (style == GuidStyle::UpperBraces);
    const char* digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    std::string out;
    if (style == GuidStyle::UpperBraces) {
        out.push_back('{');
    }
    for (size_t i = 0; i < b.size(); ++i) {
        for (size_t h : kHyphenAfter) {
            if (i == h) {
                out.push_back('-');
            }
        }
        out.push_back(digits[b[i] >> 4]);
        out.push_back(digits[b[i] & 0x0Fu]);
    }
    if (style == GuidStyle::UpperBraces) {
        out.push_back('}');
    }
    return out;
}

} // namespace

std::string ToUpperAscii(std::string_view s) {
    std::string out(s);
    for (char& c : out) {
        if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
    }
    return out;
}

std::string ToLowerAscii(std::string_view s) {
    std::string out(s);
    for (char& c : out) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return out;
}

std::string TrimAscii(std::string_view s) {
    size_t begin = 0;
    size_t end = s.size();
    while (begin < end && (s[begin] == ' ' || s[begin] == '\t' || s[begin] == '\r' || s[begin] == '\n')) {
        ++begin;
    }
    while (end > begin && (s[end - 1] == ' ' || s[end - 1] == '\t' || s[end - 1] == '\r' || s[end - 1] == '\n')) {
        --end;
    }
    return std::string(s.substr(begin, end - begin));
}

bool IsValidGuid(std::string_view text) {
    std::string_view s = text;
    if (s.size() == 38 && s.front() == '{' && s.back() == '}') {
        s = s.substr(1, 36);
    }
    if (s.size() != 36) {
        return false;
    }
    for (size_t i = 0; i < s.size(); ++i) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (s[i] != '-') return false;
        } else if (!IsHexChar(s[i])) {
            return false;
        }
    }
    return true;
}

std::optional<std::string> NormalizeGuid(std::string_view text, GuidStyle style) {
    if (!IsValidGuid(text)) {
        return std::nullopt;
    }
    std::string_view s = text;
    if (s.size() == 38) {
        s = s.substr(1, 36);
    }
    std::array<uint8_t, 16> bytes{};
    size_t hexIndex = 0;
    for (char c : s) {
        if (c == '-') continue;
        const int v = HexValue(c);
        if ((hexIndex & 1u) == 0) {
            bytes[hexIndex / 2] = static_cast<uint8_t>(v << 4);
        } else {
            bytes[hexIndex / 2] |= static_cast<uint8_t>(v);
        }
        ++hexIndex;
    }
    return FormatUuidBytes(bytes, style);
}

std::string MakeUuidV4(std::span<const uint8_t, 16> randomBytes, GuidStyle style) {
    std::array<uint8_t, 16> b{};
    std::copy(randomBytes.begin(), randomBytes.end(), b.begin());
    // RFC 4122 / RFC 9562 version 4 and variant 10xx.
    b[6] = static_cast<uint8_t>((b[6] & 0x0Fu) | 0x40u);
    b[8] = static_cast<uint8_t>((b[8] & 0x3Fu) | 0x80u);
    return FormatUuidBytes(b, style);
}

std::optional<MacAddress> ParseMacAddress(std::string_view text) {
    std::string compact;
    compact.reserve(12);
    for (char c : TrimAscii(text)) {
        if (c == ':' || c == '-') {
            continue;
        }
        if (!IsHexChar(c)) {
            return std::nullopt;
        }
        compact.push_back(c);
    }
    if (compact.size() != 12) {
        return std::nullopt;
    }
    MacAddress mac{};
    for (size_t i = 0; i < mac.size(); ++i) {
        mac[i] = static_cast<uint8_t>((HexValue(compact[i * 2]) << 4) | HexValue(compact[i * 2 + 1]));
    }
    bool allZero = true;
    bool allFf = true;
    for (uint8_t b : mac) {
        if (b != 0x00u) allZero = false;
        if (b != 0xFFu) allFf = false;
    }
    if (allZero || allFf || (mac[0] & 0x01u) != 0) {
        // Reject all-zero, broadcast, and multicast/group addresses.
        return std::nullopt;
    }
    return mac;
}

bool IsUnicastLocallyAdministered(const MacAddress& mac) {
    return (mac[0] & 0x03u) == 0x02u;
}

std::string FormatMacRegistry(const MacAddress& mac) {
    static constexpr char kDigits[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(12);
    for (uint8_t b : mac) {
        out.push_back(kDigits[b >> 4]);
        out.push_back(kDigits[b & 0x0Fu]);
    }
    return out;
}

std::string FormatMacColon(const MacAddress& mac) {
    const std::string flat = FormatMacRegistry(mac);
    std::string out;
    out.reserve(17);
    for (size_t i = 0; i < mac.size(); ++i) {
        if (i != 0) out.push_back(':');
        out.push_back(flat[i * 2]);
        out.push_back(flat[i * 2 + 1]);
    }
    return out;
}

MacAddress MakeLocallyAdministeredMac(std::span<const uint8_t, 6> randomBytes) {
    MacAddress mac{};
    std::copy(randomBytes.begin(), randomBytes.end(), mac.begin());
    // IEEE 802: U/L bit (0x02) = 1 (locally administered), I/G bit (0x01) = 0 (unicast).
    // Second hex digit is therefore always in {2, 6, A, E}.
    mac[0] = static_cast<uint8_t>((mac[0] & 0xFCu) | 0x02u);
    return mac;
}

bool IsValidProductId(std::string_view text) {
    static constexpr size_t kGroupSizes[] = {5, 3, 7, 5};
    size_t pos = 0;
    for (size_t g = 0; g < 4; ++g) {
        if (g != 0) {
            if (pos >= text.size() || text[pos] != '-') return false;
            ++pos;
        }
        for (size_t i = 0; i < kGroupSizes[g]; ++i) {
            if (pos >= text.size()) return false;
            const char c = text[pos++];
            const bool ok = (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z');
            if (!ok) return false;
        }
    }
    return pos == text.size();
}

std::string MakeProductId(std::span<const uint8_t, 20> randomBytes) {
    // Generate a syntactically valid ProductId-shaped string. Does NOT alter Windows activation
    // or DigitalProductId; documented in RESEARCH.md and the profile.
    static constexpr char kAlphabet[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    static constexpr size_t kGroupSizes[] = {5, 3, 7, 5};
    std::string out;
    size_t idx = 0;
    for (size_t g = 0; g < 4; ++g) {
        if (g != 0) out.push_back('-');
        for (size_t i = 0; i < kGroupSizes[g]; ++i) {
            out.push_back(kAlphabet[randomBytes[idx++] % 36u]);
        }
    }
    return out;
}

bool IsValidComputerName(std::string_view text) {
    if (text.empty() || text.size() > kMaxComputerNameLength) {
        return false;
    }
    if (text.front() == '-' || text.back() == '-') {
        return false;
    }
    bool hasAlpha = false;
    for (char c : text) {
        if (c >= 'A' && c <= 'Z') {
            hasAlpha = true;
        } else if ((c >= '0' && c <= '9') || c == '-') {
            continue;
        } else {
            return false;
        }
    }
    // All-numeric NetBIOS names are ambiguous with IP literals in legacy resolvers.
    return hasAlpha;
}

std::string NormalizeComputerName(std::string_view text) {
    return ToUpperAscii(TrimAscii(text));
}

std::string MakeComputerName(std::span<const uint8_t, 8> randomBytes, std::string_view prefix) {
    std::string p = NormalizeComputerName(prefix);
    if (p.empty() || p.size() >= kMaxComputerNameLength) {
        p = "PC-";
    }
    const size_t suffixLen = kMaxComputerNameLength - p.size();
    static constexpr char kDigits[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    std::string out = p;
    for (size_t i = 0; i < suffixLen; ++i) {
        out.push_back(kDigits[randomBytes[i % randomBytes.size()] % 36u]);
    }
    return out;
}

std::optional<ParsedVolumeSerial> ParseVolumeSerial(std::string_view text) {
    std::string compact;
    for (char c : TrimAscii(text)) {
        if (c == '-' || c == ' ') continue;
        if (!IsHexChar(c)) return std::nullopt;
        compact.push_back(c);
    }
    if (compact.size() != 8 && compact.size() != 16) {
        return std::nullopt;
    }
    uint64_t value = 0;
    for (char c : compact) {
        value = (value << 4) | static_cast<uint64_t>(HexValue(c));
    }
    ParsedVolumeSerial out;
    if (compact.size() == 8) {
        out.serial32 = static_cast<uint32_t>(value & 0xFFFFFFFFull);
        return out;
    }
    out.serial64 = value;
    out.serial32 = static_cast<uint32_t>(value & 0xFFFFFFFFull);
    return out;
}

std::string FormatVolumeSerial32(uint32_t serial) {
    static constexpr char kDigits[] = "0123456789ABCDEF";
    std::string out(9, '0');
    out[4] = '-';
    for (int i = 0; i < 8; ++i) {
        const unsigned shift = static_cast<unsigned>((7 - i) * 4);
        out[static_cast<size_t>(i < 4 ? i : i + 1)] = kDigits[(serial >> shift) & 0xFu];
    }
    return out;
}

std::string FormatVolumeSerial64(uint64_t serial) {
    const uint32_t hi = static_cast<uint32_t>(serial >> 32);
    const uint32_t lo = static_cast<uint32_t>(serial & 0xFFFFFFFFull);
    return FormatVolumeSerial32(hi) + "-" + FormatVolumeSerial32(lo);
}

uint32_t MakeVolumeSerial32(std::span<const uint8_t, 4> randomBytes) {
    const uint32_t v = (static_cast<uint32_t>(randomBytes[0]) << 24) |
                       (static_cast<uint32_t>(randomBytes[1]) << 16) |
                       (static_cast<uint32_t>(randomBytes[2]) << 8) |
                       static_cast<uint32_t>(randomBytes[3]);
    // Avoid 0x00000000 and 0xFFFFFFFF which some licensing checks treat as "unformatted".
    if (v == 0u || v == 0xFFFFFFFFu) {
        return 0x1A2B3C4Du;
    }
    return v;
}

} // namespace spoof
