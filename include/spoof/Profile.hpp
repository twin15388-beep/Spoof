#pragma once

#include "spoof/Generators.hpp"
#include "spoof/IdentifierCatalog.hpp"
#include "spoof/Types.hpp"

#include <functional>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace spoof {

enum class ValueMode {
    KeepUnchanged,
    Explicit,
    GenerateRandom
};

enum class UnsupportedPolicy {
    SkipAndRecord,
    AbortApply
};

std::string_view ToString(ValueMode mode);
std::string_view ToString(UnsupportedPolicy policy);

struct ProfileRegistryItem {
    bool enabled = false;
    ValueMode mode = ValueMode::GenerateRandom;
    std::string value; // required when mode == Explicit
};

struct ProfileComputerNameItem {
    bool enabled = false;
    ValueMode mode = ValueMode::GenerateRandom;
    std::string value;
    std::string prefix = "DESKTOP-";
};

struct ProfileVolumeItem {
    bool enabled = false;
    std::string target = "all_non_system"; // "all_non_system" or a drive root such as "D:\\"
    ValueMode mode = ValueMode::GenerateRandom;
    std::string value;
};

struct ProfileMacItem {
    bool enabled = false;
    std::string adapterMatch = "all_physical"; // "all_physical" | NetCfgInstanceId | description substring
    ValueMode mode = ValueMode::GenerateRandom;
    std::string value;
    bool requireLocallyAdministered = true;
};

struct ProfileInspectGroup {
    bool enabled = false;
};

struct CustomRegistryItem {
    bool enabled = true;
    std::string id;
    std::string root = "HKLM";
    std::string subkey;
    std::string valueName;
    uint32_t regType = kRegSz;
    std::string value; // UTF-8 for REG_SZ, hex for REG_BINARY / REG_DWORD (8 hex digits)
    std::string provenanceSourceId;
};

struct Profile {
    std::string schemaVersion = "1.0.0";
    std::string name;
    std::string description;
    UnsupportedPolicy onUnsupported = UnsupportedPolicy::SkipAndRecord;

    ProfileRegistryItem machineGuid;
    ProfileRegistryItem productId;
    ProfileRegistryItem hwProfileGuid;
    ProfileRegistryItem sqmMachineId;
    ProfileRegistryItem susClientId;
    ProfileComputerNameItem computerName;
    std::vector<ProfileVolumeItem> volumes;
    std::vector<ProfileMacItem> macAddresses;

    ProfileInspectGroup smbios;
    ProfileInspectGroup storageHwid;
    ProfileInspectGroup gpuIdentity;
    ProfileInspectGroup efiVariables;
    ProfileInspectGroup monitorEdid;
    ProfileInspectGroup tpmIdentity;
    ProfileInspectGroup systemInformation;

    std::vector<CustomRegistryItem> customRegistry;

    std::string canonicalJson;
    std::string sha256;
};

struct ProfileLoadResult {
    std::optional<Profile> profile;
    std::vector<std::string> errors;
    std::vector<std::string> warnings;
};

using RandomFillFn = std::function<bool(std::span<uint8_t>)>;

ProfileLoadResult ParseProfileJson(std::string_view jsonText, const CatalogLoadResult& catalog);
ProfileLoadResult LoadProfileFile(const std::string& path, const CatalogLoadResult& catalog);
std::string SerializeProfileJson(const Profile& profile);
std::vector<std::string> ValidateProfile(const Profile& profile, const CatalogLoadResult& catalog);

// Replaces GenerateRandom entries with concrete validated values using a CSPRNG at the OS boundary.
// Deterministic and side-effect-free; returns false if RNG fails or generated values fail validation.
bool MaterializeProfileRandomValues(Profile& profile, const RandomFillFn& rng, std::string* errorOut = nullptr);

// Custom registry paths may never target security software, boot configuration, logon persistence,
// credential hives, or IFEO/debugger hijacks.
bool IsAllowedCustomRegistryPath(const std::string& root, const std::string& subkey, std::string* reasonOut = nullptr);

} // namespace spoof
