// Computer name. It is one of the identifiers a checker can read from user mode
// without any driver, and it is the one users forget: MachineGuid changes, the
// host name stays MALINKACH and gives the whole thing away.
#pragma once

#include <cstdint>
#include <string>

namespace hwid::win {

// Current NetBIOS / DNS host name.
std::wstring computer_name();

// SetComputerNameExW(ComputerNamePhysicalDnsHostname). Takes effect after a
// reboot. Rules: 1..15 characters, letters, digits and '-', not all digits.
bool rename_computer(const std::string& new_name, std::string& err);

// "DESKTOP-" plus seven uppercase letters/digits, the shape Windows itself uses.
std::string generate_computer_name(uint64_t seed);

}  // namespace hwid::win
