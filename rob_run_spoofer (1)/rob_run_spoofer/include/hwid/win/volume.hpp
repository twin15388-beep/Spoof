#pragma once

#include "hwid/portable/volume_detect.hpp"
#include "hwid/win/util.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace hwid::win {

// Mounted fixed volumes as "C:\\", "D:\\", ...
std::vector<std::wstring> volume_list();

// Low 32 bits as the filesystem reports them through GetVolumeInformationW.
// This is the value every checker that goes through the API sees.
bool volume_serial(const std::wstring& root, DWORD& out, std::string& err);

// Layout knowledge (offsets, FAT/NTFS/exFAT detection) lives in the portable
// detector so it can be tested against synthetic sectors.
using VolumeFs = volume::Fs;
using VolumeSerialSlot = volume::Slot;
inline const char* fs_name(VolumeFs fs) { return volume::fs_name(fs); }

// Reads sector 0 through the raw volume handle and locates the serial field.
// This is the authoritative on-disk value; GetVolumeInformation only exposes the
// low DWORD and only reflects what the filesystem cached at mount time.
bool volume_boot_serial(const std::wstring& root, VolumeSerialSlot& out, std::string& err);

// Writes the serial into the boot sector and reads sector 0 back to confirm the
// bytes changed on disk.
//
// exFAT is refused on purpose: its serial lives in the main boot region, covered
// by a checksum that has to be recomputed and copied into the backup boot region
// (sectors 11, 12 and 23). Writing only offset 0x64 leaves the volume with a bad
// checksum, which is worse than not changing it.
//
// After this returns true, GetVolumeInformation may still report the old value:
// NTFS/FAT cache the volume ID in their in-core volume control block at mount
// time. That is expected and is reported by the caller, not hidden here.
bool volume_set_boot_serial(const std::wstring& root, uint64_t value, std::string& err);

}  // namespace hwid::win
