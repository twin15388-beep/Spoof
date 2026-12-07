#pragma once

#include "WinError.hpp"
#include "spoof/BootSector.hpp"
#include "spoof/IdentifierCatalog.hpp"
#include "spoof/RestorePoint.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace spoof::win {

struct HostPlatformInfo {
    bool elevated = false;
    bool domainJoined = false;
    std::string domainName;
    std::string computerName;
    uint32_t osMajor = 0;
    uint32_t osMinor = 0;
    uint32_t osBuild = 0;
    std::optional<uint32_t> osUbr; // std::nullopt == unset, distinct from 0
    bool secureBootKnown = false;
    bool secureBootEnabled = false;
    bool uefiMode = false;
    std::string platformNote;
};

struct AdapterInspection {
    std::string netCfgInstanceId;
    std::string classSubkey;
    std::string friendlyName;
    std::string driverDesc;
    std::string deviceInstanceId;
    uint32_t ifType = 0;
    uint32_t ifIndex = 0;
    uint64_t ifLuid = 0;
    bool isUp = false;
    bool looksPhysical = false;
    MacAddress activeMac{};
    RegistrySnapshot networkAddressValue;
    std::optional<MacAddress> configuredOverride;
};

struct VolumeInspection {
    VolumeSnapshot snapshot;
    std::optional<BootSectorInfo> bootInfo;
    std::string volumeLabel;
    std::string deviceName;
    std::vector<uint32_t> diskNumbers;
    SupportStatus support = SupportStatus::Supported;
    std::string blockReason; // empty when serial patch is permitted
    bool bitLockerListedByProvider = false;
    std::optional<uint32_t> bitLockerProtectionStatus;
    std::optional<uint32_t> storageBusType;
};

struct FullInspection {
    HostPlatformInfo host;
    std::vector<std::pair<std::string, RegistrySnapshot>> registryValues;
    std::vector<AdapterInspection> adapters;
    std::vector<VolumeInspection> volumes;
    std::vector<std::pair<IdentifierCategory, OpaqueInspectionBackup>> opaqueGroups;
    std::vector<std::string> warnings;
};

HostPlatformInfo InspectHostPlatform();
std::optional<std::vector<AdapterInspection>> InspectNetworkAdapters(WinError& err);
std::vector<VolumeInspection> InspectVolumes(std::vector<std::string>& warnings);

OpaqueInspectionBackup CaptureSmbiosBackup(std::vector<std::string>& warnings);
OpaqueInspectionBackup CaptureStorageBackup(const std::vector<VolumeInspection>& volumes,
                                            std::vector<std::string>& warnings);
OpaqueInspectionBackup CaptureGpuBackup(std::vector<std::string>& warnings);
OpaqueInspectionBackup CaptureEdidBackup(std::vector<std::string>& warnings);
OpaqueInspectionBackup CaptureTpmBackup(std::vector<std::string>& warnings);
OpaqueInspectionBackup CaptureEfiBackup(std::vector<std::string>& warnings);
OpaqueInspectionBackup CaptureSystemInformationBackup(std::vector<std::string>& warnings);

FullInspection InspectEverything(const CatalogLoadResult& catalog);

} // namespace spoof::win
