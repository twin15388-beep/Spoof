#pragma once

#include "hwid/win/util.hpp"

#include <string>
#include <vector>

namespace hwid::win {

struct Adapter {
    std::wstring class_subkey;   // HKLM\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-...}\0001
    std::wstring instance_id;    // NetCfgInstanceId, "{GUID}"
    std::wstring description;    // DriverDesc
    std::wstring current_mac;    // NetworkAddress if set, otherwise empty
    bool looks_virtual = false;
};

// Physical NICs only are worth spoofing; virtual adapters either ignore
// NetworkAddress or get their own address from the hypervisor anyway.
bool adapter_list(std::vector<Adapter>& out, std::string& err);

bool adapter_set_network_address(const Adapter& a, const std::wstring& mac12, std::string& err);

// Cycles the miniport so the driver picks up NetworkAddress without a reboot.
// Falls back to disable+enable, which is what Device Manager does.
bool adapter_restart(const Adapter& a, std::string& err);

}  // namespace hwid::win
