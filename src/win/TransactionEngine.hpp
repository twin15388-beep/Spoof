#pragma once

#include "FileJournal.hpp"
#include "Inspectors.hpp"
#include "WinError.hpp"
#include "spoof/IdentifierCatalog.hpp"
#include "spoof/Profile.hpp"
#include "spoof/RestorePoint.hpp"
#include "spoof/Types.hpp"

#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace spoof::win {

using StepProgressFn = std::function<void(const StepLog&)>;

struct EngineOptions {
    bool allowDomainJoinedComputerRename = false;
    bool allowStackedApply = false;
    StepProgressFn onStep;
};

struct PreflightResult {
    bool ok = false;
    std::vector<std::string> errors;
    std::vector<std::string> warnings;
    std::optional<RestorePoint> plan; // state == Prepared when ok
};

struct LoadedProfileBundle {
    ProfileLoadResult result;
    std::filesystem::path resolvedPath;
};

class TransactionEngine {
public:
    // Resolves `nameOrPath` against configDir/profiles if it is not an existing file path.
    static LoadedProfileBundle LoadAndMaterializeProfile(
        const std::string& nameOrPath,
        const std::filesystem::path& configDir,
        const CatalogLoadResult& catalog);

    // Read-only plan construction for UI preview; does not acquire the transaction mutex.
    static PreflightResult PreviewPlan(
        const Profile& materializedProfile,
        const CatalogLoadResult& catalog,
        const EngineOptions& opts = {});

    // Atomic apply: preflight under exclusive mutex -> durable Prepared backup -> WAL ->
    // per-step verified mutation -> commit, or reverse-order verified rollback on any failure.
    static TransactionReport ApplyMaterialized(
        const Profile& materializedProfile,
        const CatalogLoadResult& catalog,
        const EngineOptions& opts = {});

    // Restores a specific restore point ID, or the newest Applied/partial restore point if empty.
    static TransactionReport Restore(
        const std::string& restorePointIdOrEmpty,
        const EngineOptions& opts = {});

    // Recovers every interrupted (Applying / RollingBack / Restoring / Partial*) restore point.
    static std::vector<TransactionReport> RecoverInterrupted(const EngineOptions& opts = {});

    static std::string MakeRestorePointId(std::string_view profileName);
};

} // namespace spoof::win
