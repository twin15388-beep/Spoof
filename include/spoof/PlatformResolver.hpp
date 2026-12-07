#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace spoof {

enum class ValueAddressKind {
    Unset,
    SpecConstant,   // DMTF / MS-XFAT / RFC / IEEE constant (build-independent)
    FileOffset,     // Offset inside a file or on-disk sector
    Rva,            // Relative virtual address inside a specific PE image
    RuntimeVa,      // Measured runtime virtual address (ASLR-dependent)
    RegistryPath
};

std::string_view ToString(ValueAddressKind kind);

// `value` == std::nullopt is "unset" and is never conflated with a measured 0.
struct BuildScopedValue {
    std::optional<uint64_t> value;
    ValueAddressKind kind = ValueAddressKind::Unset;
    uint32_t measuredOnBuild = 0; // 0 == not measured on a Windows build
    std::string moduleName;
    std::optional<uint64_t> moduleSize;
    std::string sourceId;
    std::string note;
};

struct PlatformResolverConfig {
    std::string schemaVersion = "1.0.0";
    std::map<std::string, BuildScopedValue> values;
};

struct OsBuildInfo {
    uint32_t major = 0;
    uint32_t minor = 0;
    uint32_t build = 0;
    std::optional<uint32_t> ubr;
};

struct ResolverLoadResult {
    PlatformResolverConfig config;
    std::vector<std::string> errors;
    bool ok = false;
};

ResolverLoadResult ParsePlatformResolverJson(std::string_view jsonText);
ResolverLoadResult LoadPlatformResolverFile(const std::string& path);
std::string SerializePlatformResolverJson(const PlatformResolverConfig& cfg);

// Validates module identity/range expectations for any build-scoped RVA/VA entry.
// Unset values are allowed and reported as unset; a set RVA on a different build or outside
// [0, moduleSize) is rejected with an explicit error string.
std::vector<std::string> ValidateResolverForHost(const PlatformResolverConfig& cfg, const OsBuildInfo& host);

} // namespace spoof
