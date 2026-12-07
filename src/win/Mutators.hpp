#pragma once

#include "WinError.hpp"
#include "spoof/RestorePoint.hpp"

#include <optional>
#include <string>

namespace spoof::win {

struct ComputerNameState {
    std::string activeName;
    std::string pendingName;
    bool renamePendingReboot = false;
};

ComputerNameState InspectComputerNameState();

// Dispatches one prepared mutable step and verifies post-conditions by independent readback.
// InspectOnlyBackup steps succeed immediately without side effects.
bool ApplyStep(const BackupStep& step, WinError& err, bool* outRequiresReboot = nullptr);
bool RevertStep(const BackupStep& step, WinError& err, bool* outRequiresReboot = nullptr);

bool SetAdapterMacOverride(
    const MacSnapshot& original,
    const std::optional<MacAddress>& targetOverride,
    bool checkConcurrentRegistryEdit,
    WinError& err);

bool WriteVolumeSerialVerified(
    const VolumeSnapshot& original,
    uint32_t targetSerial32,
    std::optional<uint64_t> targetSerial64,
    bool restoreExactOriginalSector,
    bool* outRequiresReboot,
    WinError& err);

} // namespace spoof::win
