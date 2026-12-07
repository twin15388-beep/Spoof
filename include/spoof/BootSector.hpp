#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace spoof {

// Field offsets are file/sector layout constants (not Windows-build-dependent).
// Provenance: RESEARCH.md entries R-VOL-02 (NTFS VBR), R-VOL-03 (FAT12/16/32 VBR),
// R-VOL-04 (MS-XFAT exFAT File System Specification).
enum class BootFileSystem {
    Ntfs,
    Fat12Or16,
    Fat32,
    ExFat
};

struct BootSectorInfo {
    BootFileSystem fileSystem = BootFileSystem::Ntfs;
    std::string oemId;
    uint16_t bytesPerSector = 0;
    size_t serialOffset = 0;
    size_t serialSize = 0;
    uint32_t serial32 = 0;
    std::optional<uint64_t> serial64; // std::nullopt for 32-bit-only FAT/exFAT volumes
};

std::string_view ToString(BootFileSystem fs);

// Validates boot signature (0x55AA at 0x1FE), OEM/FS signature, BPB sector size, and serial bounds.
// Partial or unrecognised sectors return std::nullopt rather than guessing an offset.
std::optional<BootSectorInfo> ParseBootSector(std::span<const uint8_t> sector);

// Patches only the volume serial bytes in a validated copy of sector 0.
// NTFS: if serial64 has a value, its low 32 bits must equal serial32; otherwise the original
// upper 32 bits are preserved (Sysinternals VolumeID behaviour for XXXX-XXXX input).
// FAT/exFAT: non-zero upper 32 bits in serial64 are rejected.
std::optional<std::vector<uint8_t>> PatchBootSectorSerial(
    std::span<const uint8_t> sector,
    uint32_t serial32,
    std::optional<uint64_t> serial64,
    std::string* errorOut = nullptr);

} // namespace spoof
