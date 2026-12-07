#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace spoof {

// Registry value type tags per Microsoft Learn "Registry Value Types".
// src/win/RegistryBackend.cpp static_asserts each tag against the Windows SDK <winreg.h>.
inline constexpr uint32_t kRegNone = 0;
inline constexpr uint32_t kRegSz = 1;
inline constexpr uint32_t kRegExpandSz = 2;
inline constexpr uint32_t kRegBinary = 3;
inline constexpr uint32_t kRegDword = 4;
inline constexpr uint32_t kRegMultiSz = 7;
inline constexpr uint32_t kRegQword = 11;

enum class IdentifierCategory {
    RegistryMachineGuid,
    RegistryProductId,
    RegistryComputerName,
    RegistryHardwareProfile,
    RegistrySqmMachineId,
    RegistryWindowsUpdateClientId,
    RegistrySystemInformation,
    VolumeSerial,
    MacAddress,
    Smbios,
    StorageHwid,
    GpuIdentity,
    EfiVariables,
    MonitorEdid,
    TpmIdentity,
    CustomRegistry
};

enum class SupportStatus {
    Supported,
    SupportedRequiresReboot,
    SupportedSessionOnly,
    NotSupportedOnPlatform,
    RequiresKernelDriver,
    BlockedOnlineSystemVolume,
    NotPresentOnMachine,
    Unverified
};

enum class StepKind {
    RegistryValueWrite,
    ComputerNameRename,
    MacAddressOverride,
    VolumeSerialPatch,
    InspectOnlyBackup
};

enum class StepPhase {
    Planned,
    Prepared,
    Applying,
    Applied,
    Verified,
    RollingBack,
    RolledBack,
    Failed,
    RollbackFailed,
    SkippedUnsupported,
    Restored,
    RestoreFailed
};

enum class TransactionOutcome {
    Success,
    SuccessPendingReboot,
    FailedCleanRollback,
    FailedPartialRollback,
    RefusedPreflight,
    NothingToRestore,
    Restored,
    RestoredPendingReboot,
    RestorePartialFailure,
    RecoveredAfterCrash,
    RecoveryPartialFailure
};

enum class ManifestState {
    Prepared,
    Applying,
    RollingBack,
    PartialRollback,
    Applied,
    Restoring,
    RestorePartialFailure,
    RolledBack,
    Restored
};

struct StepLog {
    std::string stepId;
    std::string category;
    StepPhase phase = StepPhase::Planned;
    std::string message;
    std::optional<int64_t> nativeErrorCode;
    bool requiresReboot = false;
};

struct TransactionReport {
    TransactionOutcome outcome = TransactionOutcome::RefusedPreflight;
    std::string restorePointId;
    std::string restorePointDir;
    std::vector<StepLog> steps;
    bool rebootRequired = false;
    std::string summary;
};

std::string_view ToString(IdentifierCategory v);
std::string_view ToString(SupportStatus v);
std::string_view ToString(StepKind v);
std::string_view ToString(StepPhase v);
std::string_view ToString(TransactionOutcome v);
std::string_view ToString(ManifestState v);

IdentifierCategory IdentifierCategoryFromString(std::string_view s);
SupportStatus SupportStatusFromString(std::string_view s);
StepKind StepKindFromString(std::string_view s);
StepPhase StepPhaseFromString(std::string_view s);
ManifestState ManifestStateFromString(std::string_view s);

bool IsMutableStep(StepKind kind);
bool IsInFlightManifest(ManifestState state);
bool IsActiveManifest(ManifestState state);

} // namespace spoof
