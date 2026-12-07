// Network reset: DNS cache, ARP table, routes, Winsock, TCP/IP stack, firewall.
//
// Worth knowing before running it: this does not change the MAC and does not
// change any HWID. What it does is drop everything the machine remembered about
// the network, which is what makes a new MAC look like a new machine to DHCP and
// to anything counting sessions. Winsock and the IP stack only take effect after
// a reboot.
#pragma once

#include <string>
#include <vector>

namespace hwid::win {

struct NetStep {
    std::string cmd;
    unsigned long exit_code = 0;
    bool ok = true;
    std::string output;
};

// release_ip: also drop the DHCP lease and ask for a new one. Off by default:
// if the router is picky, the machine can end up without an address until a
// reboot, and that looks like the tool broke the network.
bool net_reset(std::vector<NetStep>& steps, bool release_ip, bool reset_firewall,
               std::string& err);

}  // namespace hwid::win
