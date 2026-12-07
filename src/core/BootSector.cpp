#include "spoof/BootSector.hpp"

#include <cstring>

namespace spoof {

namespace {

uint16_t ReadLe16(const uint8_t* p) {
    return static_cast<uint16_t>(static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8));
}

uint32_t ReadLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t ReadLe64(const uint8_t* p) {
    return static_cast<uint64_t>(ReadLe32(p)) | (static_cast<uint64_t>(ReadLe32(p + 4)) << 32);
}

void WriteLe32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

void WriteLe64(uint8_t* p, uint64_t v) {
    WriteLe32(p, static_cast<uint32_t>(v & 0xFFFFFFFFull));
    WriteLe32(p + 4, static_cast<uint32_t>(v >> 32));
}

bool IsPlausibleSectorSize(uint16_t bps) {
    return bps == 512 || bps == 1024 || bps == 2048 || bps == 4096;
}

bool MatchesAt(std::span<const uint8_t> s, size_t offset, std::string_view literal) {
    if (offset + literal.size() > s.size()) {
        return false;
    }
    return std::memcmp(s.data() + offset, literal.data(), literal.size()) == 0;
}

} // namespace

std::string_view ToString(BootFileSystem fs) {
    switch (fs) {
    case BootFileSystem::Ntfs: return "NTFS";
    case BootFileSystem::Fat12Or16: return "FAT12/16";
    case BootFileSystem::Fat32: return "FAT32";
    case BootFileSystem::ExFat: return "exFAT";
    }
    return "unknown";
}

std::optional<BootSectorInfo> ParseBootSector(std::span<const uint8_t> sector) {
    if (sector.size() < 512) {
        return std::nullopt;
    }
    if (sector[0x1FE] != 0x55u || sector[0x1FF] != 0xAAu) {
        return std::nullopt;
    }

    const std::string oemId(reinterpret_cast<const char*>(sector.data() + 0x03), 8);
    BootSectorInfo info;
    info.oemId = oemId;

    if (MatchesAt(sector, 0x03, "NTFS    ")) {
        const uint16_t bps = ReadLe16(sector.data() + 0x0B);
        if (!IsPlausibleSectorSize(bps)) {
            return std::nullopt;
        }
        info.fileSystem = BootFileSystem::Ntfs;
        info.bytesPerSector = bps;
        info.serialOffset = 0x48;
        info.serialSize = 8;
        const uint64_t full = ReadLe64(sector.data() + 0x48);
        info.serial64 = full;
        info.serial32 = static_cast<uint32_t>(full & 0xFFFFFFFFull);
        return info;
    }

    if (MatchesAt(sector, 0x03, "EXFAT   ")) {
        const uint8_t shift = sector[0x6C];
        if (shift < 9 || shift > 12) {
            return std::nullopt;
        }
        info.fileSystem = BootFileSystem::ExFat;
        info.bytesPerSector = static_cast<uint16_t>(1u << shift);
        info.serialOffset = 0x64;
        info.serialSize = 4;
        info.serial32 = ReadLe32(sector.data() + 0x64);
        return info;
    }

    const uint16_t bps = ReadLe16(sector.data() + 0x0B);
    if (!IsPlausibleSectorSize(bps)) {
        return std::nullopt;
    }

    if (MatchesAt(sector, 0x52, "FAT32   ")) {
        // FAT32 BPB zeroes SectorsPerFAT16 (0x16) and uses SectorsPerFAT32 (0x24).
        if (ReadLe16(sector.data() + 0x16) != 0 || ReadLe32(sector.data() + 0x24) == 0) {
            return std::nullopt;
        }
        info.fileSystem = BootFileSystem::Fat32;
        info.bytesPerSector = bps;
        info.serialOffset = 0x43;
        info.serialSize = 4;
        info.serial32 = ReadLe32(sector.data() + 0x43);
        return info;
    }

    if (MatchesAt(sector, 0x36, "FAT12   ") || MatchesAt(sector, 0x36, "FAT16   ") ||
        MatchesAt(sector, 0x36, "FAT     ")) {
        if (ReadLe16(sector.data() + 0x16) == 0) {
            return std::nullopt;
        }
        info.fileSystem = BootFileSystem::Fat12Or16;
        info.bytesPerSector = bps;
        info.serialOffset = 0x27;
        info.serialSize = 4;
        info.serial32 = ReadLe32(sector.data() + 0x27);
        return info;
    }

    return std::nullopt;
}

std::optional<std::vector<uint8_t>> PatchBootSectorSerial(
    std::span<const uint8_t> sector,
    uint32_t serial32,
    std::optional<uint64_t> serial64,
    std::string* errorOut) {
    auto setError = [&](const char* msg) {
        if (errorOut) *errorOut = msg;
        return std::optional<std::vector<uint8_t>>{};
    };

    const auto info = ParseBootSector(sector);
    if (!info) {
        return setError("boot sector failed signature/BPB validation");
    }
    if (info->serialOffset + info->serialSize > sector.size()) {
        return setError("serial field lies outside provided sector buffer");
    }

    std::vector<uint8_t> patched(sector.begin(), sector.end());
    if (info->fileSystem == BootFileSystem::Ntfs) {
        uint64_t full = 0;
        if (serial64.has_value()) {
            if (static_cast<uint32_t>(*serial64 & 0xFFFFFFFFull) != serial32) {
                return setError("serial64 low 32 bits do not match serial32");
            }
            full = *serial64;
        } else {
            const uint64_t upper = info->serial64.value_or(0) & 0xFFFFFFFF00000000ull;
            full = upper | static_cast<uint64_t>(serial32);
        }
        WriteLe64(patched.data() + info->serialOffset, full);
    } else {
        if (serial64.has_value() && (*serial64 >> 32) != 0) {
            return setError("64-bit serial cannot be stored on a FAT/exFAT volume");
        }
        WriteLe32(patched.data() + info->serialOffset, serial32);
    }

    const auto reparsed = ParseBootSector(patched);
    if (!reparsed || reparsed->serial32 != serial32) {
        return setError("post-patch boot sector readback mismatch");
    }
    return patched;
}

} // namespace spoof
