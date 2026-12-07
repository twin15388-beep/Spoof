#include "hwid/portable/volume_detect.hpp"

#include <cstring>

namespace volume {
namespace {

uint16_t rd16(const uint8_t* s, size_t off) {
    return static_cast<uint16_t>(s[off] | (s[off + 1] << 8));
}

uint32_t rd32(const uint8_t* s, size_t off) {
    return static_cast<uint32_t>(s[off]) | (static_cast<uint32_t>(s[off + 1]) << 8) |
           (static_cast<uint32_t>(s[off + 2]) << 16) | (static_cast<uint32_t>(s[off + 3]) << 24);
}

uint64_t rd64(const uint8_t* s, size_t off) {
    return static_cast<uint64_t>(rd32(s, off)) | (static_cast<uint64_t>(rd32(s, off + 4)) << 32);
}

// FAT12/16/32 share one BPB; the cluster count decides which of the three.
Fs fat_type(const uint8_t* s, size_t len) {
    if (len < 512) return Fs::Unknown;
    if (rd16(s, 510) != 0xAA55) return Fs::Unknown;
    if (!(s[0] == 0xE9 || (s[0] == 0xEB && s[2] == 0x90))) return Fs::Unknown;

    const uint16_t bytes_per_sector = rd16(s, 11);
    const uint8_t sectors_per_cluster = s[13];
    const uint16_t reserved = rd16(s, 14);
    const uint8_t num_fats = s[16];
    const uint16_t root_entries = rd16(s, 17);
    const uint16_t total16 = rd16(s, 19);
    const uint8_t media = s[21];
    const uint16_t fat_sz16 = rd16(s, 22);
    const uint32_t total32 = rd32(s, 32);

    if (bytes_per_sector == 0 || sectors_per_cluster == 0 || num_fats < 1) return Fs::Unknown;
    if (!(media == 0xF0 || media >= 0xF8)) return Fs::Unknown;
    if (fat_sz16 == 0 && root_entries != 0) return Fs::Unknown;
    if ((total16 == 0) == (total32 == 0)) return Fs::Unknown;

    const uint32_t total = total16 != 0 ? total16 : total32;
    uint32_t fat_sz = fat_sz16;
    if (fat_sz16 == 0) fat_sz = rd32(s, 36);
    if (fat_sz == 0) return Fs::Unknown;

    const uint32_t root_dir_sectors =
        (32u * root_entries + bytes_per_sector - 1) / bytes_per_sector;
    const uint32_t data_start = reserved + fat_sz * num_fats + root_dir_sectors;
    if (total <= data_start) return Fs::Unknown;
    const uint32_t clusters = (total - data_start) / sectors_per_cluster;

    if (clusters < 4085) return Fs::Fat12;
    if (clusters < 65525) return Fs::Fat16;
    return Fs::Fat32;
}

}  // namespace

const char* fs_name(Fs fs) {
    switch (fs) {
        case Fs::Ntfs: return "NTFS";
        case Fs::Fat12: return "FAT12";
        case Fs::Fat16: return "FAT16";
        case Fs::Fat32: return "FAT32";
        case Fs::ExFat: return "exFAT";
        default: return "unknown";
    }
}

Slot detect(const uint8_t* sector, size_t len) {
    Slot slot;
    if (sector == nullptr || len < 512) return slot;

    slot.sector_size = rd16(sector, 11);
    if (slot.sector_size != 512 && slot.sector_size != 1024 && slot.sector_size != 2048 &&
        slot.sector_size != 4096) {
        slot.sector_size = 512;
    }
    if (slot.sector_size > len) slot.sector_size = 512;

    if (len >= 11 && std::memcmp(sector + 3, "NTFS    ", 8) == 0) {
        slot.fs = Fs::Ntfs;
        slot.offset = 0x48;
        slot.size = 8;
        slot.writable = true;
    } else if (len >= 11 && std::memcmp(sector + 3, "EXFAT   ", 8) == 0) {
        slot.fs = Fs::ExFat;
        slot.offset = 0x64;
        slot.size = 4;
        slot.writable = false;
    } else {
        switch (fat_type(sector, len)) {
            case Fs::Fat12:
            case Fs::Fat16:
                slot.fs = fat_type(sector, len);
                slot.offset = 0x27;
                slot.size = 4;
                slot.writable = true;
                break;
            case Fs::Fat32:
                slot.fs = Fs::Fat32;
                slot.offset = 0x43;
                slot.size = 4;
                slot.writable = true;
                break;
            default:
                break;
        }
    }

    if (static_cast<size_t>(slot.offset) + slot.size <= len) {
        if (slot.size == 8) {
            slot.value = rd64(sector, slot.offset);
        } else if (slot.size == 4) {
            slot.value = rd32(sector, slot.offset);
        }
    } else {
        slot.fs = Fs::Unknown;
        slot.offset = slot.size = 0;
        slot.value = 0;
        slot.writable = false;
    }
    return slot;
}

void store(uint8_t* sector, const Slot& slot, uint64_t value) {
    if (sector == nullptr || slot.size == 0) return;
    for (uint32_t i = 0; i < slot.size; ++i) {
        sector[slot.offset + i] = static_cast<uint8_t>((value >> (8 * i)) & 0xFF);
    }
}

}  // namespace volume
