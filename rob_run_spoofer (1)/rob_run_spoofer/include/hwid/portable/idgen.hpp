// Deterministic identifier generation. Platform independent on purpose: every
// value the spoofer hands out is reproducible from a seed, so a bad set can be
// regenerated and compared without touching the machine again.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

namespace hwid {

// splitmix64. Not cryptographic; we need cheap, seed-reproducible, evenly
// spread bytes, nothing more.
class Rng {
public:
    explicit Rng(uint64_t seed) : state_(seed) {}

    uint64_t next();
    uint32_t next_u32();
    void fill(uint8_t* dst, size_t n);
    // Inclusive range, rejection sampled so there is no modulo bias.
    uint32_t range(uint32_t lo, uint32_t hi);

private:
    uint64_t state_;
};

std::string hex_upper(const uint8_t* p, size_t n);

// 16 bytes laid out exactly as SMBIOS stores a Type 1 UUID: the first three
// fields in little-endian on-disk order and the version/variant nibbles set for
// a v4 UUID. Feed straight into a SMBIOS Type 1 structure at offset 0x08.
std::array<uint8_t, 16> make_uuid_v4(Rng& rng);

// Registry/API form of that same UUID: "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx".
// Swaps the mixed-endian fields, so the string a program reads matches what a
// conformant UUID parser produces from the SMBIOS bytes.
std::string format_guid_lower(const std::array<uint8_t, 16>& smbios_uuid);

// Vendor-plausible serial: uppercase alphanumerics, no ambiguous 0/O/1/I.
std::string make_serial(Rng& rng, size_t len);

// 12 uppercase hex chars, unique/local bit set so the address stays
// administratively assigned and is not treated as a multicast group.
std::string make_mac(Rng& rng, const std::array<uint8_t, 3>& oui);

// Non-zero, non-0xFFFFFFFF volume serial.
uint32_t make_volume_serial(Rng& rng);

}  // namespace hwid
