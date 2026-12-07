// Anti-cheat and Xbox handling: stop what has to be stopped before the apply,
// and optionally remove the EasyAntiCheat and Xbox leftovers.
//
// Order matters and is not cosmetic: EAC's driver reads HWID at boot and keeps it
// in its own memory. Changing registry values under a running EAC driver is
// pointless - it already has the old numbers.
#pragma once

#include <string>
#include <vector>

namespace hwid::win {

struct ActionItem {
    std::string what;     // "service EasyAntiCheat", "process EasyAntiCheat.exe"
    bool found = false;   // was it there at all
    bool acted = false;   // did the action succeed
    std::string note;
};

// sc stop / taskkill for EasyAntiCheat, EasyAntiCheat_EOS, BattlEye, Vanguard,
// Ricochet. Processes that do not exist are reported as not found, not as
// failures.
bool stop_anticheats(std::vector<ActionItem>& items, std::string& err);

// Removes the EasyAntiCheat registry branches and folders. The game will
// reinstall EAC on next launch - that is the price of this option, and it is why
// it is not part of the default apply.
bool purge_eac(std::vector<ActionItem>& items, std::string& err);

// Disables the four Xbox services. `remove_appx` additionally removes the Xbox
// appx packages through PowerShell with -ExecutionPolicy Bypass, which is what
// the commercial tools do; it is heavier and harder to undo.
bool unlink_xbox(std::vector<ActionItem>& items, bool remove_appx, std::string& err);

}  // namespace hwid::win
