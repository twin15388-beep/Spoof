#pragma once

#include "WinError.hpp"
#include "WinHandles.hpp"
#include "spoof/RestorePoint.hpp"
#include "spoof/TransactionPlanner.hpp"

#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace spoof::win {

struct RestorePointSummary {
    std::string restorePointId;
    std::string createdUtc;
    std::string profileName;
    std::string computerName;
    ManifestState state = ManifestState::Prepared;
    bool rebootRequired = false;
    bool integrityOk = false;
    std::filesystem::path directory;
    std::string error;
};

class TransactionLock {
public:
    TransactionLock() = default;
    ~TransactionLock() = default;
    TransactionLock(const TransactionLock&) = delete;
    TransactionLock& operator=(const TransactionLock&) = delete;
    TransactionLock(TransactionLock&&) noexcept = default;
    TransactionLock& operator=(TransactionLock&&) noexcept = default;

    static std::optional<TransactionLock> Acquire(DWORD timeoutMs, bool& abandonedByCrash, WinError& err);

private:
    UniqueMutex mutex_;
};

class FileJournal {
public:
    static std::optional<std::filesystem::path> ResolveRestorePointsRoot(WinError& err);
    static bool EnsureRestrictedDirectory(const std::filesystem::path& dir, WinError& err);

    static std::optional<std::filesystem::path> CreateRestorePointDirectory(
        const std::string& restorePointId,
        WinError& err);

    static bool SaveRestorePointAtomic(
        const std::filesystem::path& restorePointDir,
        const RestorePoint& rp,
        WinError& err);

    // Durable Administrators/SYSTEM-only UTF-8 file write (tmp + FlushFileBuffers + atomic rename).
    // Reused for cleanup audit logs under %ProgramData%\Spoof\CleanupLogs.
    static bool WriteRestrictedUtf8FileAtomic(
        const std::filesystem::path& path,
        std::string_view utf8Content,
        WinError& err);

    static bool AppendWal(
        const std::filesystem::path& restorePointDir,
        const JournalEntry& entry,
        WinError& err);

    static bool ReadWal(
        const std::filesystem::path& restorePointDir,
        std::vector<JournalEntry>& out,
        bool& droppedTornTail,
        WinError& err);

    static std::optional<RestorePoint> LoadRestorePointVerified(
        const std::filesystem::path& restorePointDir,
        WinError& err);

    static std::optional<std::vector<RestorePointSummary>> ListRestorePoints(WinError& err);
    static std::optional<std::vector<RestorePointSummary>> FindInFlightRestorePoints(WinError& err);

    static bool ExportRestorePoint(
        const std::filesystem::path& sourceDir,
        const std::filesystem::path& destinationDir,
        WinError& err);

    static std::filesystem::path ManifestPath(const std::filesystem::path& dir);
    static std::filesystem::path WalPath(const std::filesystem::path& dir);
};

} // namespace spoof::win
