#pragma once

#include "hwid/win/util.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace hwid::win {

// Raw SMBIOS table exactly as the firmware laid it out, via
// GetSystemFirmwareTable('RSMB'). This is the same buffer WMI and every
// NtQuerySystemInformation(FirmwareTableInformation) caller sees, so it is the
// right thing to analyse and the right thing for a driver to replace.
bool read_smbios_raw(std::vector<uint8_t>& out, std::string& err);

}  // namespace hwid::win
