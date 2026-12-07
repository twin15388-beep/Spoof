// hosts file block for Xbox/Live domains.
//
// Reality check: hosts has no wildcards. Tools that claim to block "all Xbox
// domains" are either listing them one by one or quietly doing nothing for
// subdomains they forgot. The list below is explicit and short for that reason.
#pragma once

#include <string>
#include <vector>

namespace hwid::win {

// Adds (or refreshes) the marked block in
// C:\Windows\System32\drivers\etc\hosts. The original file is copied to hosts.bak
// next to it before the first write.
bool hosts_apply_xbox_block(std::vector<std::string>& lines_added, std::string& err);

// Removes the marked block, leaving everything else in hosts untouched.
bool hosts_remove_block(bool& found, std::string& err);

}  // namespace hwid::win
