// Physical disks as the storage stack reports them.
//
// This exists to make the biggest remaining hole visible instead of theoretical:
// the serial below is the one baked into the drive firmware, and it is exactly
// what IOCTL_STORAGE_QUERY_PROPERTY hands out to anyone, no admin needed. It is
// also the same field EAC reads. Nothing in user mode changes it.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace hwid::win {

struct DiskInfo {
    uint32_t index = 0;
    std::string vendor;
    std::string model;
    std::string serial;
    std::string bus;       // "NVMe", "SATA", "USB", ...
    uint64_t size_bytes = 0;
    bool opened = false;   // did the handle open at all
};

// PhysicalDrive0..15, skipping the ones that do not exist.
std::vector<DiskInfo> storage_disks();

}  // namespace hwid::win
