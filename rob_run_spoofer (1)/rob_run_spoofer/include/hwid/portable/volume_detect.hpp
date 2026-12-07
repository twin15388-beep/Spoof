// Boot-sector layout knowledge: where the volume serial lives for each
// filesystem, and how to read/replace it in a raw sector image.
//
// Platform independent so the offsets can be checked against synthetic sectors
// instead of against a live machine. Offsets:
//   NTFS        8 bytes at 0x48   ($Boot, per the NTFS layout)
//   FAT12/16    4 bytes at 0x27   (BPB_VolID)
//   FAT32       4 bytes at 0x43   (BPB_VolID, extended BPB)
//   exFAT       4 bytes at 0x64   (VolumeSerialNumber, covered by a checksum)
#pragma once

#include <cstddef>
#include <cstdint>

namespace volume {

enum class Fs { Unknown, Ntfs, Fat12, Fat16, Fat32, ExFat };

const char* fs_name(Fs fs);

struct Slot {
    Fs fs = Fs::Unknown;
    uint32_t offset = 0;
    uint32_t size = 0;
    uint32_t sector_size = 0;
    uint64_t value = 0;
    // exFAT's serial sits in the main boot region, protected by a checksum that
    // also has to be copied into the backup boot region. Writing offset 0x64
    // alone produces a volume with a bad checksum, so this build refuses.
    bool writable = false;
};

// `len` is however many bytes of sector 0 were read; at least 512 are needed.
Slot detect(const uint8_t* sector, size_t len);

// Writes the serial little-endian into the field described by `slot`. Caller
// guarantees the buffer is at least slot.offset + slot.size long.
void store(uint8_t* sector, const Slot& slot, uint64_t value);

}  // namespace volume
