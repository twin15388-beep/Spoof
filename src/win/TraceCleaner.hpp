#pragma once

#include "WinError.hpp"
#include "spoof/TraceCleanup.hpp"

#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace spoof::win {

struct CleanupTargetDescription {
    CleanupTarget target = CleanupTarget::UserTemp;
    std::string labelRu;
    std::string hintRu;
    std::vector<std::string> resolvedPaths; // UTF-8 OS-resolved paths (or HKCU\... / all fixed drives)
    bool requiresElevation = false;
    bool defaultEnabled = false;
};

// Optional OS usage-trace / temporary-file cleaner.
// Hard boundaries:
//   * paths come ONLY from SHGetKnownFolderPath / GetWindowsDirectoryW / GetTempPathW / fixed HKCU MRU keys;
//   * UNC/network roots, drive roots, %WINDIR%/System32 roots and ProgramData\Spoof / exe / config dirs are refused;
//   * reparse points (junctions/symlinks) are never followed or unlinked;
//   * busy/locked files are skipped, handles are never force-closed, explorer.exe and services (SysMain/WerSvc)
//     are never stopped or killed; Windows Event Logs, Defender, game and anti-cheat files are never touched;
//   * no shell commands (cmd / del / rd) and no network calls.
class TraceCleaner {
public:
    using ProgressFn = std::function<void(const CleanupItemResult&)>;

    static std::vector<CleanupTargetDescription> DescribeTargets();

    // Read-only scan: counts candidate files/bytes; never deletes files, keys, or writes audit logs.
    static CleanupReport Scan(const CleanupSelection& selection, const ProgressFn& onItem = {});

    // Irreversible cleanup serialized under the same TransactionLock as Apply/Restore/Recover.
    // Persists an ACL-restricted JSON audit log under %ProgramData%\Spoof\CleanupLogs\<runId>.json.
    static CleanupReport Execute(const CleanupSelection& selection, const ProgressFn& onItem = {});

    static std::string SerializeReportJson(const CleanupReport& report);
    static std::optional<std::filesystem::path> CleanupLogsRoot(WinError& err, bool create);
};

} // namespace spoof::win
