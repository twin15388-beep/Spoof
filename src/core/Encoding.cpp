#include "spoof/Encoding.hpp"

#include <cstring>
#include <limits>

namespace spoof {

namespace {

void AppendUtf8(uint32_t cp, std::string& out) {
    if (cp <= 0x7Fu) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FFu) {
        out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0xFFFFu) {
        out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else {
        out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    }
}

uint16_t ReadLe16(const uint8_t* p) {
    return static_cast<uint16_t>(static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8));
}

void AppendLe16(std::vector<uint8_t>& out, uint16_t v) {
    out.push_back(static_cast<uint8_t>(v & 0xFFu));
    out.push_back(static_cast<uint8_t>(v >> 8));
}

int HexDigit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

} // namespace

std::optional<std::string> Utf16LeToUtf8(std::span<const uint8_t> bytes) {
    if (bytes.size() % 2 != 0) {
        return std::nullopt;
    }
    std::string out;
    out.reserve(bytes.size());
    for (size_t i = 0; i < bytes.size(); i += 2) {
        const uint32_t unit = ReadLe16(bytes.data() + i);
        if (unit >= 0xD800u && unit <= 0xDBFFu) {
            if (i + 3 >= bytes.size()) {
                return std::nullopt;
            }
            const uint32_t low = ReadLe16(bytes.data() + i + 2);
            if (low < 0xDC00u || low > 0xDFFFu) {
                return std::nullopt;
            }
            const uint32_t cp = 0x10000u + ((unit - 0xD800u) << 10) + (low - 0xDC00u);
            AppendUtf8(cp, out);
            i += 2;
        } else if (unit >= 0xDC00u && unit <= 0xDFFFu) {
            return std::nullopt;
        } else {
            AppendUtf8(unit, out);
        }
    }
    return out;
}

std::vector<uint8_t> Utf8ToUtf16Le(std::string_view utf8) {
    std::vector<uint8_t> out;
    out.reserve(utf8.size() * 2);
    size_t i = 0;
    while (i < utf8.size()) {
        const auto b0 = static_cast<uint8_t>(utf8[i]);
        uint32_t cp = 0;
        size_t len = 0;
        if (b0 < 0x80u) {
            cp = b0;
            len = 1;
        } else if ((b0 & 0xE0u) == 0xC0u && i + 1 < utf8.size()) {
            cp = static_cast<uint32_t>(b0 & 0x1Fu) << 6;
            cp |= static_cast<uint8_t>(utf8[i + 1]) & 0x3Fu;
            len = 2;
            if (cp < 0x80u) cp = 0xFFFDu;
        } else if ((b0 & 0xF0u) == 0xE0u && i + 2 < utf8.size()) {
            cp = static_cast<uint32_t>(b0 & 0x0Fu) << 12;
            cp |= static_cast<uint32_t>(static_cast<uint8_t>(utf8[i + 1]) & 0x3Fu) << 6;
            cp |= static_cast<uint8_t>(utf8[i + 2]) & 0x3Fu;
            len = 3;
            if (cp < 0x800u || (cp >= 0xD800u && cp <= 0xDFFFu)) cp = 0xFFFDu;
        } else if ((b0 & 0xF8u) == 0xF0u && i + 3 < utf8.size()) {
            cp = static_cast<uint32_t>(b0 & 0x07u) << 18;
            cp |= static_cast<uint32_t>(static_cast<uint8_t>(utf8[i + 1]) & 0x3Fu) << 12;
            cp |= static_cast<uint32_t>(static_cast<uint8_t>(utf8[i + 2]) & 0x3Fu) << 6;
            cp |= static_cast<uint8_t>(utf8[i + 3]) & 0x3Fu;
            len = 4;
            if (cp < 0x10000u || cp > 0x10FFFFu) cp = 0xFFFDu;
        } else {
            cp = 0xFFFDu;
            len = 1;
        }
        if (cp <= 0xFFFFu) {
            AppendLe16(out, static_cast<uint16_t>(cp));
        } else {
            cp -= 0x10000u;
            AppendLe16(out, static_cast<uint16_t>(0xD800u + (cp >> 10)));
            AppendLe16(out, static_cast<uint16_t>(0xDC00u + (cp & 0x3FFu)));
        }
        i += len;
    }
    return out;
}

bool IsValidUtf8(std::string_view utf8) {
    size_t i = 0;
    while (i < utf8.size()) {
        const auto b0 = static_cast<uint8_t>(utf8[i]);
        if (b0 < 0x80u) {
            ++i;
            continue;
        }
        size_t len = 0;
        uint32_t cp = 0;
        if ((b0 & 0xE0u) == 0xC0u) {
            len = 2;
            cp = b0 & 0x1Fu;
        } else if ((b0 & 0xF0u) == 0xE0u) {
            len = 3;
            cp = b0 & 0x0Fu;
        } else if ((b0 & 0xF8u) == 0xF0u) {
            len = 4;
            cp = b0 & 0x07u;
        } else {
            return false;
        }
        if (i + len > utf8.size()) {
            return false;
        }
        for (size_t k = 1; k < len; ++k) {
            const auto bk = static_cast<uint8_t>(utf8[i + k]);
            if ((bk & 0xC0u) != 0x80u) {
                return false;
            }
            cp = (cp << 6) | (bk & 0x3Fu);
        }
        if ((len == 2 && cp < 0x80u) || (len == 3 && cp < 0x800u) || (len == 4 && cp < 0x10000u) ||
            cp > 0x10FFFFu || (cp >= 0xD800u && cp <= 0xDFFFu)) {
            return false;
        }
        i += len;
    }
    return true;
}

std::optional<std::string> DecodeRegSz(std::span<const uint8_t> raw) {
    // Per Microsoft Learn "Registry Value Types", REG_SZ is a NUL-terminated UTF-16LE string.
    // A missing terminator or embedded NUL before the final code unit is malformed and rejected.
    if (raw.size() < 2 || raw.size() % 2 != 0 ||
        raw[raw.size() - 2] != 0 || raw[raw.size() - 1] != 0) {
        return std::nullopt;
    }
    auto decoded = Utf16LeToUtf8(raw.first(raw.size() - 2));
    if (!decoded || decoded->find('\0') != std::string::npos) {
        return std::nullopt;
    }
    return decoded;
}

std::vector<uint8_t> EncodeRegSz(std::string_view utf8) {
    auto bytes = Utf8ToUtf16Le(utf8);
    AppendLe16(bytes, 0);
    return bytes;
}

std::optional<std::vector<std::string>> DecodeRegMultiSz(std::span<const uint8_t> raw) {
    std::vector<std::string> items;
    if (raw.empty()) {
        return items;
    }
    if (raw.size() % 2 != 0 || raw.size() < 4) {
        if (raw.size() == 2 && raw[0] == 0 && raw[1] == 0) {
            return items;
        }
        return std::nullopt;
    }
    size_t pos = 0;
    while (pos + 1 < raw.size()) {
        if (raw[pos] == 0 && raw[pos + 1] == 0) {
            return (pos + 2 == raw.size()) ? std::optional<std::vector<std::string>>(std::move(items))
                                           : std::nullopt;
        }
        size_t end = pos;
        while (end + 1 < raw.size() && !(raw[end] == 0 && raw[end + 1] == 0)) {
            end += 2;
        }
        if (end + 1 >= raw.size()) {
            return std::nullopt;
        }
        auto s = Utf16LeToUtf8(raw.subspan(pos, end - pos));
        if (!s) {
            return std::nullopt;
        }
        items.push_back(std::move(*s));
        pos = end + 2;
    }
    return std::nullopt;
}

std::vector<uint8_t> EncodeRegMultiSz(const std::vector<std::string>& items) {
    std::vector<uint8_t> bytes;
    for (const auto& item : items) {
        // An interior empty string would terminate REG_MULTI_SZ early; skip empty elements.
        if (item.empty()) continue;
        auto part = Utf8ToUtf16Le(item);
        bytes.insert(bytes.end(), part.begin(), part.end());
        AppendLe16(bytes, 0);
    }
    AppendLe16(bytes, 0);
    return bytes;
}

std::string HexEncode(std::span<const uint8_t> bytes, bool uppercase) {
    const char* digits = uppercase ? "0123456789ABCDEF" : "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (uint8_t b : bytes) {
        out.push_back(digits[b >> 4]);
        out.push_back(digits[b & 0x0Fu]);
    }
    return out;
}

std::optional<std::vector<uint8_t>> HexDecode(std::string_view hex) {
    if (hex.size() % 2 != 0) {
        return std::nullopt;
    }
    std::vector<uint8_t> out;
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        const int hi = HexDigit(hex[i]);
        const int lo = HexDigit(hex[i + 1]);
        if (hi < 0 || lo < 0) {
            return std::nullopt;
        }
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return out;
}

namespace {

constexpr std::array<uint32_t, 64> kSha256K = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

constexpr uint32_t RotR(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32u - n));
}

} // namespace

std::array<uint8_t, 32> Sha256(std::span<const uint8_t> data) {
    uint32_t h[8] = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
    };

    const uint64_t bitLen = static_cast<uint64_t>(data.size()) * 8u;
    std::vector<uint8_t> padded(data.begin(), data.end());
    padded.push_back(0x80u);
    while (padded.size() % 64 != 56) {
        padded.push_back(0x00u);
    }
    for (int i = 7; i >= 0; --i) {
        padded.push_back(static_cast<uint8_t>(bitLen >> (i * 8)));
    }

    for (size_t offset = 0; offset < padded.size(); offset += 64) {
        uint32_t w[64]{};
        for (size_t i = 0; i < 16; ++i) {
            const uint8_t* p = padded.data() + offset + i * 4;
            w[i] = (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
                   (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
        }
        for (size_t i = 16; i < 64; ++i) {
            const uint32_t s0 = RotR(w[i - 15], 7) ^ RotR(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const uint32_t s1 = RotR(w[i - 2], 17) ^ RotR(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }

        uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
        for (size_t i = 0; i < 64; ++i) {
            const uint32_t s1 = RotR(e, 6) ^ RotR(e, 11) ^ RotR(e, 25);
            const uint32_t ch = (e & f) ^ ((~e) & g);
            const uint32_t temp1 = hh + s1 + ch + kSha256K[i] + w[i];
            const uint32_t s0 = RotR(a, 2) ^ RotR(a, 13) ^ RotR(a, 22);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t temp2 = s0 + maj;
            hh = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }

    std::array<uint8_t, 32> digest{};
    for (size_t i = 0; i < 8; ++i) {
        digest[i * 4 + 0] = static_cast<uint8_t>(h[i] >> 24);
        digest[i * 4 + 1] = static_cast<uint8_t>(h[i] >> 16);
        digest[i * 4 + 2] = static_cast<uint8_t>(h[i] >> 8);
        digest[i * 4 + 3] = static_cast<uint8_t>(h[i]);
    }
    return digest;
}

std::string Sha256Hex(std::string_view text) {
    return Sha256Hex(std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(text.data()), text.size()));
}

std::string Sha256Hex(std::span<const uint8_t> data) {
    const auto digest = Sha256(data);
    return HexEncode(digest, false);
}

} // namespace spoof
