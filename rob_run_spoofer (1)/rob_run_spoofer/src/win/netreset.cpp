#include "hwid/win/netreset.hpp"

#include "hwid/win/syscmd.hpp"
#include "hwid/win/util.hpp"

namespace hwid::win {
namespace {

void step(std::vector<NetStep>& steps, const wchar_t* cmd) {
    NetStep s;
    s.cmd = to_utf8(cmd);
    CmdResult res;
    std::string err;
    if (!run(cmd, res, err)) {
        s.ok = false;
        s.output = err;
        steps.push_back(s);
        return;
    }
    // netsh writes its "Ok." to stdout and errors to stderr; both matter when a
    // step refuses because the stack is already in that state.
    s.exit_code = res.exit_code;
    s.ok = res.exit_code == 0;
    steps.push_back(s);
}

void step_capture(std::vector<NetStep>& steps, const wchar_t* cmd) {
    NetStep s;
    s.cmd = to_utf8(cmd);
    CmdResult res;
    std::string err;
    if (!run_capture(cmd, res, err)) {
        s.ok = false;
        s.output = err;
        steps.push_back(s);
        return;
    }
    s.exit_code = res.exit_code;
    s.ok = res.exit_code == 0;
    s.output = res.output;
    steps.push_back(s);
}

}  // namespace

bool net_reset(std::vector<NetStep>& steps, bool release_ip, bool reset_firewall,
               std::string& err) {
    (void)err;
    steps.clear();

    step(steps, L"ipconfig /flushdns");
    step(steps, L"nbtstat -R");
    step_capture(steps, L"arp -d *");
    step_capture(steps, L"route -f");

    if (release_ip) {
        step_capture(steps, L"ipconfig /release");
        step_capture(steps, L"ipconfig /renew");
    }

    step(steps, L"netsh int ip reset");
    step(steps, L"netsh int ipv6 reset");
    step(steps, L"netsh winsock reset");

    if (reset_firewall) {
        // Drops every custom rule, including ones the user made on purpose.
        step(steps, L"netsh advfirewall reset");
    }

    step(steps, L"ipconfig /registerdns");
    return true;
}

}  // namespace hwid::win
