#include "spoof/Types.hpp"

#include <utility>

namespace spoof {

std::string_view ToString(IdentifierCategory v) {
    switch (v) {
    case IdentifierCategory::RegistryMachineGuid: return "registry.machine_guid";
    case IdentifierCategory::RegistryProductId: return "registry.product_id";
    case IdentifierCategory::RegistryComputerName: return "registry.computer_name";
    case IdentifierCategory::RegistryHardwareProfile: return "registry.hw_profile_guid";
    case IdentifierCategory::RegistrySqmMachineId: return "registry.sqm_machine_id";
    case IdentifierCategory::RegistryWindowsUpdateClientId: return "registry.sus_client_id";
    case IdentifierCategory::RegistrySystemInformation: return "registry.system_information";
    case IdentifierCategory::VolumeSerial: return "volume.serial";
    case IdentifierCategory::MacAddress: return "network.mac_address";
    case IdentifierCategory::Smbios: return "smbios";
    case IdentifierCategory::StorageHwid: return "storage.hwid";
    case IdentifierCategory::GpuIdentity: return "gpu.identity";
    case IdentifierCategory::EfiVariables: return "efi.variables";
    case IdentifierCategory::MonitorEdid: return "monitor.edid";
    case IdentifierCategory::TpmIdentity: return "tpm.identity";
    case IdentifierCategory::CustomRegistry: return "registry.custom";
    }
    return "unknown";
}

std::string_view ToString(SupportStatus v) {
    switch (v) {
    case SupportStatus::Supported: return "supported";
    case SupportStatus::SupportedRequiresReboot: return "supported_requires_reboot";
    case SupportStatus::SupportedSessionOnly: return "supported_session_only";
    case SupportStatus::NotSupportedOnPlatform: return "not_supported_on_this_platform";
    case SupportStatus::RequiresKernelDriver: return "requires_kernel_driver";
    case SupportStatus::BlockedOnlineSystemVolume: return "blocked_online_system_volume";
    case SupportStatus::NotPresentOnMachine: return "not_present_on_machine";
    case SupportStatus::Unverified: return "unverified";
    }
    return "unverified";
}

std::string_view ToString(StepKind v) {
    switch (v) {
    case StepKind::RegistryValueWrite: return "registry_value_write";
    case StepKind::ComputerNameRename: return "computer_name_rename";
    case StepKind::MacAddressOverride: return "mac_address_override";
    case StepKind::VolumeSerialPatch: return "volume_serial_patch";
    case StepKind::InspectOnlyBackup: return "inspect_only_backup";
    }
    return "unknown";
}

std::string_view ToString(StepPhase v) {
    switch (v) {
    case StepPhase::Planned: return "planned";
    case StepPhase::Prepared: return "prepared";
    case StepPhase::Applying: return "applying";
    case StepPhase::Applied: return "applied";
    case StepPhase::Verified: return "verified";
    case StepPhase::RollingBack: return "rolling_back";
    case StepPhase::RolledBack: return "rolled_back";
    case StepPhase::Failed: return "failed";
    case StepPhase::RollbackFailed: return "rollback_failed";
    case StepPhase::SkippedUnsupported: return "skipped_unsupported";
    case StepPhase::Restored: return "restored";
    case StepPhase::RestoreFailed: return "restore_failed";
    }
    return "unknown";
}

std::string_view ToString(TransactionOutcome v) {
    switch (v) {
    case TransactionOutcome::Success: return "success";
    case TransactionOutcome::SuccessPendingReboot: return "success_pending_reboot";
    case TransactionOutcome::FailedCleanRollback: return "failed_clean_rollback";
    case TransactionOutcome::FailedPartialRollback: return "failed_partial_rollback";
    case TransactionOutcome::RefusedPreflight: return "refused_preflight";
    case TransactionOutcome::NothingToRestore: return "nothing_to_restore";
    case TransactionOutcome::Restored: return "restored";
    case TransactionOutcome::RestoredPendingReboot: return "restored_pending_reboot";
    case TransactionOutcome::RestorePartialFailure: return "restore_partial_failure";
    case TransactionOutcome::RecoveredAfterCrash: return "recovered_after_crash";
    case TransactionOutcome::RecoveryPartialFailure: return "recovery_partial_failure";
    }
    return "unknown";
}

std::string_view ToString(ManifestState v) {
    switch (v) {
    case ManifestState::Prepared: return "prepared";
    case ManifestState::Applying: return "applying";
    case ManifestState::RollingBack: return "rolling_back";
    case ManifestState::PartialRollback: return "partial_rollback";
    case ManifestState::Applied: return "applied";
    case ManifestState::Restoring: return "restoring";
    case ManifestState::RestorePartialFailure: return "restore_partial_failure";
    case ManifestState::RolledBack: return "rolled_back";
    case ManifestState::Restored: return "restored";
    }
    return "unknown";
}

namespace {
template <typename Enum, size_t N>
Enum FromTable(std::string_view s, const std::pair<Enum, std::string_view> (&table)[N], Enum fallback) {
    for (const auto& [value, name] : table) {
        if (name == s) {
            return value;
        }
    }
    return fallback;
}
} // namespace

IdentifierCategory IdentifierCategoryFromString(std::string_view s) {
    static constexpr std::pair<IdentifierCategory, std::string_view> kTable[] = {
        {IdentifierCategory::RegistryMachineGuid, "registry.machine_guid"},
        {IdentifierCategory::RegistryProductId, "registry.product_id"},
        {IdentifierCategory::RegistryComputerName, "registry.computer_name"},
        {IdentifierCategory::RegistryHardwareProfile, "registry.hw_profile_guid"},
        {IdentifierCategory::RegistrySqmMachineId, "registry.sqm_machine_id"},
        {IdentifierCategory::RegistryWindowsUpdateClientId, "registry.sus_client_id"},
        {IdentifierCategory::RegistrySystemInformation, "registry.system_information"},
        {IdentifierCategory::VolumeSerial, "volume.serial"},
        {IdentifierCategory::MacAddress, "network.mac_address"},
        {IdentifierCategory::Smbios, "smbios"},
        {IdentifierCategory::StorageHwid, "storage.hwid"},
        {IdentifierCategory::GpuIdentity, "gpu.identity"},
        {IdentifierCategory::EfiVariables, "efi.variables"},
        {IdentifierCategory::MonitorEdid, "monitor.edid"},
        {IdentifierCategory::TpmIdentity, "tpm.identity"},
        {IdentifierCategory::CustomRegistry, "registry.custom"},
    };
    return FromTable(s, kTable, IdentifierCategory::CustomRegistry);
}

SupportStatus SupportStatusFromString(std::string_view s) {
    static constexpr std::pair<SupportStatus, std::string_view> kTable[] = {
        {SupportStatus::Supported, "supported"},
        {SupportStatus::SupportedRequiresReboot, "supported_requires_reboot"},
        {SupportStatus::SupportedSessionOnly, "supported_session_only"},
        {SupportStatus::NotSupportedOnPlatform, "not_supported_on_this_platform"},
        {SupportStatus::RequiresKernelDriver, "requires_kernel_driver"},
        {SupportStatus::BlockedOnlineSystemVolume, "blocked_online_system_volume"},
        {SupportStatus::NotPresentOnMachine, "not_present_on_machine"},
        {SupportStatus::Unverified, "unverified"},
    };
    return FromTable(s, kTable, SupportStatus::Unverified);
}

StepKind StepKindFromString(std::string_view s) {
    static constexpr std::pair<StepKind, std::string_view> kTable[] = {
        {StepKind::RegistryValueWrite, "registry_value_write"},
        {StepKind::ComputerNameRename, "computer_name_rename"},
        {StepKind::MacAddressOverride, "mac_address_override"},
        {StepKind::VolumeSerialPatch, "volume_serial_patch"},
        {StepKind::InspectOnlyBackup, "inspect_only_backup"},
    };
    return FromTable(s, kTable, StepKind::InspectOnlyBackup);
}

StepPhase StepPhaseFromString(std::string_view s) {
    static constexpr std::pair<StepPhase, std::string_view> kTable[] = {
        {StepPhase::Planned, "planned"},
        {StepPhase::Prepared, "prepared"},
        {StepPhase::Applying, "applying"},
        {StepPhase::Applied, "applied"},
        {StepPhase::Verified, "verified"},
        {StepPhase::RollingBack, "rolling_back"},
        {StepPhase::RolledBack, "rolled_back"},
        {StepPhase::Failed, "failed"},
        {StepPhase::RollbackFailed, "rollback_failed"},
        {StepPhase::SkippedUnsupported, "skipped_unsupported"},
        {StepPhase::Restored, "restored"},
        {StepPhase::RestoreFailed, "restore_failed"},
    };
    return FromTable(s, kTable, StepPhase::Failed);
}

ManifestState ManifestStateFromString(std::string_view s) {
    static constexpr std::pair<ManifestState, std::string_view> kTable[] = {
        {ManifestState::Prepared, "prepared"},
        {ManifestState::Applying, "applying"},
        {ManifestState::RollingBack, "rolling_back"},
        {ManifestState::PartialRollback, "partial_rollback"},
        {ManifestState::Applied, "applied"},
        {ManifestState::Restoring, "restoring"},
        {ManifestState::RestorePartialFailure, "restore_partial_failure"},
        {ManifestState::RolledBack, "rolled_back"},
        {ManifestState::Restored, "restored"},
    };
    return FromTable(s, kTable, ManifestState::Prepared);
}

bool IsMutableStep(StepKind kind) {
    return kind != StepKind::InspectOnlyBackup;
}

bool IsInFlightManifest(ManifestState state) {
    return state == ManifestState::Prepared || state == ManifestState::Applying ||
           state == ManifestState::RollingBack || state == ManifestState::Restoring;
}

bool IsActiveManifest(ManifestState state) {
    return state != ManifestState::RolledBack && state != ManifestState::Restored;
}

} // namespace spoof
