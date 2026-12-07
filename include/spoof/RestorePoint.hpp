#pragma once

#include "spoof/Generators.hpp"
#include "spoof/SmbiosParser.hpp"
#include "spoof/Types.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace spoof {

inline constexpr std::string_view kRestorePointSchemaVersion = "1.0.0";
inline constexpr size_t kMaxRestoreManifestBytes = 64u * 1024u * 1024u;

struct RegistrySnapshot {
    std::string root = "HKLM";
    std::string subkey;
    std::string valueName;
    bool keyExisted = false;
    bool existed = false;
    uint32_t regType = kRegNone;
    std::vector<uint8_t> rawData;
};

struct VolumeSnapshot {
    std::string rootPath;          // e.g. "D:\\"
    std::string volumeGuidPath;    // e.g. "\\\\?\\Volume{...}\\"
    std::string fileSystem;
    uint32_t serial32 = 0;
    std::optional<uint64_t> serial64;
    uint16_t bytesPerSector = 0;
    bool bootSectorCaptured = false;
    std::vector<uint8_t> bootSector;
    bool isSystemVolume = false;
    bool isBootVolume = false;
    bool hasPageFile = false;
    bool bitLockerProtected = false;
    bool bitLockerStatusKnown = false;
};

struct MacSnapshot {
    std::string netCfgInstanceId;
    std::string classSubkey;
    std::string driverDesc;
    std::string deviceInstanceId;
    MacAddress currentMac{};
    bool adapterStarted = false;
    RegistrySnapshot networkAddressValue;
};

struct OpaqueInspectionBackup {
    // Raw RSMB blob, storage/GPU/EDID/TPM JSON snapshots preserved verbatim for audit & comparison.
    std::string summaryJson;
    std::vector<uint8_t> rawBlob;
};

struct BackupStep {
    std::string stepId;
    IdentifierCategory category = IdentifierCategory::CustomRegistry;
    StepKind kind = StepKind::InspectOnlyBackup;
    SupportStatus support = SupportStatus::Unverified;
    StepPhase phase = StepPhase::Planned;
    std::string readPath;
    std::string writePath;
    std::vector<std::string> sourceIds;
    bool requiresReboot = false;

    std::optional<RegistrySnapshot> registry;
    std::optional<VolumeSnapshot> volume;
    std::optional<MacSnapshot> mac;
    std::optional<OpaqueInspectionBackup> inspection;

    uint32_t plannedRegType = kRegNone;
    std::vector<uint8_t> plannedRawData;
    std::string plannedText; // e.g. new computer name for SetComputerNameExW
    std::string displayOriginal;
    std::string displayPlanned;
    std::optional<int64_t> lastError;
    std::string detail;
};

struct RestorePoint {
    std::string schemaVersion = std::string(kRestorePointSchemaVersion);
    std::string restorePointId;
    std::string createdUtc;
    std::string profileName;
    std::string profileSha256;
    std::string computerName;
    uint32_t osMajor = 0;
    uint32_t osMinor = 0;
    uint32_t osBuild = 0;
    std::optional<uint32_t> osUbr; // nullopt == unset, distinct from 0
    bool secureBootKnown = false;
    bool secureBootEnabled = false;
    std::string platformNote;
    ManifestState state = ManifestState::Prepared;
    size_t currentStepIndex = 0;
    bool rebootRequired = false;
    std::vector<BackupStep> steps;
    std::string manifestSha256; // SHA-256 over canonical JSON with manifest_sha256 omitted
};

struct ManifestParseResult {
    std::optional<RestorePoint> restorePoint;
    std::vector<std::string> errors;
};

std::string SerializeRestorePointJson(const RestorePoint& rp, bool includeIntegrityHash = true);
std::string ComputeRestorePointDigest(const RestorePoint& rp);
ManifestParseResult ParseRestorePointJson(std::string_view jsonText, bool verifyIntegrity = true);
ManifestParseResult LoadRestorePointFile(const std::string& path, bool verifyIntegrity = true);

std::string DescribeRegistrySnapshot(const RegistrySnapshot& snap);

} // namespace spoof
