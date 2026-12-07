#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace spoof {

// Optional Windows usage-trace / temporary-file cleanup. Deliberately separate from the
// SHA-256 restore-point transaction: deleted temporary files are NOT restorable.
// Targets are resolved exclusively from OS known-folder/system APIs in src/win/TraceCleaner.cpp;
// arbitrary user-supplied paths are never accepted for deletion.
enum class CleanupTarget {
    UserTemp,
    WindowsTemp,
    RecentJumpLists,
    Prefetch,
    ExplorerMru,
    WerReports,
    RecycleBin
};

struct CleanupSelection {
    bool userTemp = true;
    bool windowsTemp = true;
    bool recentJumpLists = true;
    bool prefetch = true;
    bool explorerMru = true;
    bool werReports = false;   // opt-in
    bool recycleBin = false;   // opt-in: permanently destroys user's deleted files

    static CleanupSelection Default();
    static CleanupSelection None();
    static CleanupSelection All();

    bool Any() const;
    bool Enabled(CleanupTarget t) const;
    void Set(CleanupTarget t, bool enabled);
};

const std::vector<CleanupTarget>& AllCleanupTargets();
std::string_view ToString(CleanupTarget t);
std::optional<CleanupTarget> CleanupTargetFromString(std::string_view s);
std::string_view CleanupTargetLabelRu(CleanupTarget t);
std::string_view CleanupTargetHintRu(CleanupTarget t);

// Accepts comma/semicolon-separated target ids, "default", "all", or "none" (first token only).
bool ParseCleanupTargetList(std::string_view csv, CleanupSelection& out, std::string& error);
std::string FormatCleanupSelectionCsv(const CleanupSelection& sel);

// --- Pure Win32 path policy (no OS calls; unit-tested on every host) ---

// Converts '/' -> '\', strips a "\\?\" prefix (and "\\?\UNC\" -> "\\"), collapses duplicate
// separators, drops literal "." components while keeping ".." visible, trims trailing '\'
// except on drive roots, and ASCII-lowercases every component (including the drive letter).
// Does not resolve symlinks (reparse points are never followed).
std::wstring NormalizeWinPathForCompare(std::wstring_view path);

// True for local fixed-drive absolute paths like C:\... (not UNC / device namespaces / relative paths).
bool IsLocalAbsoluteDrivePath(std::wstring_view normalized);
bool IsDriveRootPath(std::wstring_view normalized);

// Component-boundary containment on already-normalized paths:
// base=c:\windows\temp contains c:\windows\temp\a, NOT c:\windows\tempevil.
bool IsPathWithinNormalized(std::wstring_view normalizedBase, std::wstring_view normalizedCandidate);
std::wstring JoinNormalizedChild(std::wstring_view normalizedParent, std::wstring_view childName);
bool HasCaseInsensitiveExtension(std::wstring_view fileName, std::wstring_view extWithDot);

enum class CleanupPathAction {
    DeleteFile,
    RecurseDirectory,
    SkipDotEntry,
    SkipInvalidName,
    SkipReparsePoint,
    SkipFilteredOut,
    SkipProtected,
    SkipDepthLimit
};

struct CleanupWalkPolicy {
    std::wstring root; // normalized local allowlisted root (children only; root itself is kept)
    std::vector<std::wstring> expectedRoots; // normalized allowlist; root must equal one of these
    std::vector<std::wstring> protectedPaths; // never delete these or their ancestors (ProgramData\Spoof, exeDir, ...)
    std::vector<std::wstring> forbiddenRoots; // drive roots, %WINDIR%, System32, user profile root, ...
    bool prefetchPfOnly = false;       // top-level regular *.pf only; no recursion, no Layout.ini/*.db
    bool removeEmptyChildDirs = true;  // false for Recent so AutomaticDestinations/CustomDestinations folders stay
    size_t maxDepth = 64;
};

bool ValidateCleanupRoot(const CleanupWalkPolicy& policy, std::string& reason);

CleanupPathAction ClassifyChildEntry(
    const CleanupWalkPolicy& policy,
    std::wstring_view normalizedParent,
    std::wstring_view entryName,
    bool isDirectory,
    bool isReparsePoint,
    size_t childDepth);

// --- Results shared by UI, CLI and JSON audit log ---

struct CleanupItemResult {
    CleanupTarget target = CleanupTarget::UserTemp;
    std::string rootDisplay;
    bool present = false;
    bool executed = false;
    uint64_t candidateFiles = 0;
    uint64_t candidateBytes = 0;
    uint64_t deletedFiles = 0;
    uint64_t deletedBytes = 0;
    uint64_t removedDirs = 0;
    uint64_t registryKeysCleared = 0;
    uint64_t registryValuesCleared = 0;
    uint64_t skippedLocked = 0;
    uint64_t skippedReparse = 0;
    uint64_t skippedProtected = 0;
    uint64_t failed = 0;
    std::vector<std::string> samples; // capped per-item examples
    std::vector<std::string> errors;  // capped per-item unexpected errors
    std::string note;
};

struct CleanupReport {
    std::string runId;
    std::string createdUtc;
    bool dryRun = true;
    bool ok = false;
    bool capReached = false;
    uint64_t totalCandidateFiles = 0;
    uint64_t totalCandidateBytes = 0;
    uint64_t totalDeletedFiles = 0;
    uint64_t totalDeletedBytes = 0;
    uint64_t totalSkippedLocked = 0;
    uint64_t totalFailed = 0;
    std::vector<CleanupItemResult> items;
    std::string logPath;
    std::string logError;
    std::string summary;
};

void FinalizeCleanupReport(CleanupReport& report);
std::string FormatBytesHuman(uint64_t bytes);

} // namespace spoof
