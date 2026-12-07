// Trace cleanup: temp files, event logs, browser cookies/history, leave-behind
// logs from games and anti-cheats.
//
// This is the part of a "full spoofer" that has nothing to do with HWID. It does
// not change a single identifier - it removes things that were written while the
// old identifiers were in use. Worth doing, but never confuse it with spoofing.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace hwid::win {

struct CleanupItem {
    std::string what;
    size_t files = 0;
    size_t skipped = 0;  // in use by a running process - expected, not a failure
    uint64_t bytes = 0;
    bool ok = true;
    std::string note;
};

struct CleanupReport {
    std::vector<CleanupItem> items;
    uint64_t total_bytes() const;
    size_t total_files() const;
};

// %TEMP%, C:\Windows\Temp, Prefetch, Windows Update download cache.
bool clean_temp(CleanupReport& rep, std::string& err);

// Every log in the Windows event log store: wevtutil el, then wevtutil cl.
bool clean_event_logs(CleanupReport& rep, std::string& err);

// Cookies and history of Chrome, Edge, Firefox. NOT part of the default clean:
// it logs the user out of everything and buys nothing for HWID. Files in use are
// counted as skipped, not as a failure: closing the browser first is the caller's job.
bool clean_browsers(CleanupReport& rep, std::string& err);

// Steam logs and http cache, EasyAntiCheat logs, BattlEye logs.
bool clean_traces(CleanupReport& rep, std::string& err);

// Deeper history: Amcache (what was executed), the SRUM database (network and
// energy usage per app) and the USB storage history in the registry.
//
// The USB part is the only one that can bite: Enum\USBSTOR entries are rebuilt
// on the next plug-in, so external drives get "new device" treatment. That is
// the point, but it is why this is not part of the default clean.
bool clean_deep(CleanupReport& rep, std::string& err);

}  // namespace hwid::win
