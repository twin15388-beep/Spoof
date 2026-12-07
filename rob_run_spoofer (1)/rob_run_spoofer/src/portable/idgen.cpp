#include "hwid/portable/idgen.hpp"

#include <cstdio>

namespace hwid {

uint64_t Rng::next() {
    uint64_t z = (state_ += 0x9E3779B97F4A7C15ull);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}

uint32_t Rng::next_u32() { return static_cast<uint32_t>(next() >> 32); }

void Rng::fill(uint8_t* dst, size_t n) {
    size_t i = 0;
    while (i < n) {
        uint64_t v = next();
        for (int b = 0; b < 8 && i < n; ++b, ++i) dst[i] = static_cast<uint8_t>(v >> (8 * b));
    }
}

uint32_t Rng::range(uint32_t lo, uint32_t hi) {
    if (hi <= lo) return lo;
    const uint32_t span = hi - lo + 1;
    if (span == 0) return next_u32();
    const uint32_t limit = 0xFFFFFFFFu - (0xFFFFFFFFu % span);
    uint32_t v = 0;
    do {
        v = next_u32();
    } while (v >= limit);
    return lo + (v % span);
}

std::string hex_upper(const uint8_t* p, size_t n) {
    static const char kHex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) {
        out.push_back(kHex[p[i] >> 4]);
        out.push_back(kHex[p[i] & 0x0F]);
    }
    return out;
}

std::array<uint8_t, 16> make_uuid_v4(Rng& rng) {
    std::array<uint8_t, 16> u{};
    rng.fill(u.data(), u.size());
    // On-disk layout: time_hi_and_version occupies bytes 6..7 little-endian, so
    // the version nibble lands in the high half of byte 7. clock_seq_hi is byte
    // 8 and carries the variant bits in its top two bits.
    u[7] = static_cast<uint8_t>((u[7] & 0x0F) | 0x40);
    u[8] = static_cast<uint8_t>((u[8] & 0x3F) | 0x80);
    return u;
}

std::string format_guid_lower(const std::array<uint8_t, 16>& s) {
    // SMBIOS stores data1/data2/data3 little-endian; the GUID string wants them
    // big-endian, and the last 8 bytes byte-for-byte.
    char buf[37];
    std::snprintf(buf, sizeof buf,
                  "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                  s[3], s[2], s[1], s[0],
                  s[5], s[4],
                  s[7], s[6],
                  s[8], s[9],
                  s[10], s[11], s[12], s[13], s[14], s[15]);
    return std::string(buf);
}

std::string make_serial(Rng& rng, size_t len) {
    static const char kAlphabet[] = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
    if (len == 0) len = 12;
    if (len > 64) len = 64;
    std::string out;
    out.reserve(len);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(kAlphabet[rng.range(0, sizeof(kAlphabet) - 2)]);
    }
    return out;
}

std::string make_mac(Rng& rng, const std::array<uint8_t, 3>& oui) {
    std::array<uint8_t, 6> m{oui[0], oui[1], oui[2], 0, 0, 0};
    m[3] = static_cast<uint8_t>(rng.range(0, 255));
    m[4] = static_cast<uint8_t>(rng.range(0, 255));
    m[5] = static_cast<uint8_t>(rng.range(0, 255));
    // Locally administered, unicast.
    m[0] = static_cast<uint8_t>((m[0] | 0x02) & 0xFE);
    return hex_upper(m.data(), m.size());
}

uint32_t make_volume_serial(Rng& rng) {
    for (;;) {
        uint32_t v = rng.next_u32();
        if (v != 0 && v != 0xFFFFFFFFu) return v;
    }
}

}  // namespace hwid
