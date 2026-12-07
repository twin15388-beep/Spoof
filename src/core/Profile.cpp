#include "spoof/Profile.hpp"

#include "JsonUtil.hpp"

#include <algorithm>
#include <array>
#include <cctype>

namespace spoof {

std::string_view ToString(ValueMode mode) {
    switch (mode) {
    case ValueMode::KeepUnchanged: return "keep_unchanged";
    case ValueMode::Explicit: return "explicit";
    case ValueMode::GenerateRandom: return "generate_random";
    }
    return "generate_random";
}

std::string_view ToString(UnsupportedPolicy policy) {
    switch (policy) {
    case UnsupportedPolicy::SkipAndRecord: return "skip_and_record";
    case UnsupportedPolicy::AbortApply: return "abort_apply";
    }
    return "skip_and_record";
}

namespace {

using jsonutil::Json;

std::optional<ValueMode> ParseMode(const std::string& s) {
    if (s == "keep_unchanged") return ValueMode::KeepUnchanged;
    if (s == "explicit") return ValueMode::Explicit;
    if (s == "generate_random") return ValueMode::GenerateRandom;
    return std::nullopt;
}

ProfileRegistryItem ParseRegItem(const Json& parent, const char* key, const std::string& ctx, std::vector<std::string>& errors) {
    ProfileRegistryItem item;
    if (!parent.contains(key)) {
        return item;
    }
    const auto& j = parent[key];
    if (!j.is_object()) {
        errors.push_back(ctx + "." + key + ": must be an object");
        return item;
    }
    const std::string c = ctx + "." + key;
    item.enabled = jsonutil::OptBool(j, "enabled", false, c, errors);
    const auto modeStr = jsonutil::OptString(j, "mode", "generate_random", c, errors);
    const auto mode = ParseMode(modeStr);
    if (!mode) {
        errors.push_back(c + ": invalid mode '" + modeStr + "'");
    } else {
        item.mode = *mode;
    }
    item.value = jsonutil::OptString(j, "value", "", c, errors);
    return item;
}

ProfileInspectGroup ParseInspectGroup(const Json& parent, const char* key, const std::string& ctx, std::vector<std::string>& errors) {
    ProfileInspectGroup g;
    if (!parent.contains(key)) {
        return g;
    }
    if (!parent[key].is_object()) {
        errors.push_back(ctx + "." + key + ": must be an object");
        return g;
    }
    g.enabled = jsonutil::OptBool(parent[key], "enabled", false, ctx + "." + key, errors);
    return g;
}

Json SerializeRegItem(const ProfileRegistryItem& item) {
    Json j = Json::object();
    j["enabled"] = item.enabled;
    j["mode"] = ToString(item.mode);
    if (!item.value.empty()) {
        j["value"] = item.value;
    }
    return j;
}

std::optional<std::string> NormalizeRegItemValue(
    IdentifierCategory cat,
    ProfileRegistryItem& item,
    const CatalogLoadResult& catalog,
    std::vector<std::string>& errors) {
    if (!item.enabled || item.mode != ValueMode::Explicit) {
        return std::nullopt;
    }
    const std::string trimmed = TrimAscii(item.value);
    switch (cat) {
    case IdentifierCategory::RegistryMachineGuid:
    case IdentifierCategory::RegistryWindowsUpdateClientId: {
        auto norm = NormalizeGuid(trimmed, GuidStyle::LowerNoBraces);
        if (!norm) {
            errors.push_back(std::string(ToString(cat)) + ": invalid GUID '" + trimmed + "'");
            return std::nullopt;
        }
        item.value = *norm;
        return item.value;
    }
    case IdentifierCategory::RegistryHardwareProfile:
    case IdentifierCategory::RegistrySqmMachineId: {
        auto norm = NormalizeGuid(trimmed, GuidStyle::UpperBraces);
        if (!norm) {
            errors.push_back(std::string(ToString(cat)) + ": invalid GUID '" + trimmed + "'");
            return std::nullopt;
        }
        item.value = *norm;
        return item.value;
    }
    case IdentifierCategory::RegistryProductId: {
        const auto upper = ToUpperAscii(trimmed);
        if (!IsValidProductId(upper)) {
            errors.push_back("registry.product_id: expected NNNNN-NNN-NNNNNNN-NNNNN (uppercase alphanumeric)");
            return std::nullopt;
        }
        item.value = upper;
        return item.value;
    }
    default:
        break;
    }
    if (catalog.Find(cat) == nullptr) {
        errors.push_back(std::string(ToString(cat)) + ": missing from identifier catalog");
    }
    item.value = trimmed;
    return item.value;
}

bool IsDriveRootTarget(const std::string& t) {
    if (t == "all_non_system") {
        return true;
    }
    return t.size() == 3 && ((t[0] >= 'A' && t[0] <= 'Z') || (t[0] >= 'a' && t[0] <= 'z')) &&
           t[1] == ':' && t[2] == '\\';
}

uint32_t ParseRegTypeName(const std::string& s, bool* ok) {
    *ok = true;
    if (s == "REG_SZ") return kRegSz;
    if (s == "REG_DWORD") return kRegDword;
    if (s == "REG_BINARY") return kRegBinary;
    *ok = false;
    return kRegNone;
}

std::string RegTypeName(uint32_t t) {
    if (t == kRegSz) return "REG_SZ";
    if (t == kRegDword) return "REG_DWORD";
    if (t == kRegBinary) return "REG_BINARY";
    return "UNKNOWN";
}

} // namespace

bool IsAllowedCustomRegistryPath(const std::string& root, const std::string& subkey, std::string* reasonOut) {
    auto deny = [&](const char* msg) {
        if (reasonOut) *reasonOut = msg;
        return false;
    };

    const std::string r = ToUpperAscii(TrimAscii(root));
    if (r != "HKLM" && r != "HKEY_LOCAL_MACHINE" && r != "HKCU" && r != "HKEY_CURRENT_USER") {
        return deny("only HKLM and HKCU roots are permitted");
    }
    if (subkey.empty() || subkey.size() > 1024) {
        return deny("subkey must be 1..1024 characters");
    }
    if (subkey.front() == '\\' || subkey.back() == '\\' || subkey.find("\\\\") != std::string::npos ||
        subkey.find("..") != std::string::npos) {
        return deny("subkey contains empty or parent segments");
    }
    for (unsigned char c : subkey) {
        if (c < 0x20u) {
            return deny("subkey contains control characters");
        }
    }

    const bool hklm = (r == "HKLM" || r == "HKEY_LOCAL_MACHINE");
    std::string norm = ToUpperAscii(subkey);
    if (hklm) {
        // Normalize ControlSet001 / CurrentControlSet so aliases cannot bypass policy.
        if (norm.rfind("SYSTEM\\CONTROLSET", 0) == 0) {
            const auto pos = norm.find('\\', 19);
            norm = (pos == std::string::npos) ? "SYSTEM\\CURRENTCONTROLSET" : "SYSTEM\\CURRENTCONTROLSET" + norm.substr(pos);
        }
        static constexpr std::string_view kBlockedPrefixes[] = {
            "SAM",
            "SECURITY",
            "BCD00000000",
            "HARDWARE",
            "SYSTEM\\CURRENTCONTROLSET\\SERVICES",
            "SYSTEM\\CURRENTCONTROLSET\\ENUM",
            "SYSTEM\\CURRENTCONTROLSET\\CONTROL\\SECUREBOOT",
            "SYSTEM\\CURRENTCONTROLSET\\CONTROL\\LSA",
            "SYSTEM\\CURRENTCONTROLSET\\CONTROL\\COMPUTERNAME",
            "SYSTEM\\CURRENTCONTROLSET\\CONTROL\\CLASS\\{4D36E972-E325-11CE-BFC1-08002BE10318}",
            "SOFTWARE\\MICROSOFT\\WINDOWS DEFENDER",
            "SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\RUN",
            "SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\WINLOGON",
            "SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\POLICIES",
            "SOFTWARE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\IMAGE FILE EXECUTION OPTIONS",
            "SOFTWARE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\WINLOGON",
            "SOFTWARE\\MICROSOFT\\CRYPTOGRAPHY",
            "SOFTWARE\\POLICIES",
            "SOFTWARE\\WOW6432NODE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\RUN",
        };
        for (auto blocked : kBlockedPrefixes) {
            if (norm == blocked || (norm.size() > blocked.size() && norm.compare(0, blocked.size(), blocked) == 0 &&
                                    norm[blocked.size()] == '\\')) {
                return deny("path targets a protected or security-critical branch managed elsewhere");
            }
        }
    } else {
        static constexpr std::string_view kBlockedUserPrefixes[] = {
            "SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\RUN",
            "SOFTWARE\\MICROSOFT\\WINDOWS\\CURRENTVERSION\\POLICIES",
            "SOFTWARE\\MICROSOFT\\WINDOWS NT\\CURRENTVERSION\\WINLOGON",
            "SOFTWARE\\POLICIES",
            "ENVIRONMENT",
        };
        for (auto blocked : kBlockedUserPrefixes) {
            if (norm == blocked || (norm.size() > blocked.size() && norm.compare(0, blocked.size(), blocked) == 0 &&
                                    norm[blocked.size()] == '\\')) {
                return deny("path targets logon persistence or policy configuration");
            }
        }
    }
    return true;
}

std::vector<std::string> ValidateProfile(const Profile& profile, const CatalogLoadResult& catalog) {
    std::vector<std::string> errors;
    if (!catalog.ok) {
        errors.push_back("identifier catalog is not valid");
    }
    if (profile.schemaVersion != "1.0.0") {
        errors.push_back("unsupported profile schema_version '" + profile.schemaVersion + "'");
    }
    if (TrimAscii(profile.name).empty() || profile.name.size() > 128) {
        errors.push_back("profile.name must be 1..128 characters");
    }

    Profile copy = profile;
    NormalizeRegItemValue(IdentifierCategory::RegistryMachineGuid, copy.machineGuid, catalog, errors);
    NormalizeRegItemValue(IdentifierCategory::RegistryProductId, copy.productId, catalog, errors);
    NormalizeRegItemValue(IdentifierCategory::RegistryHardwareProfile, copy.hwProfileGuid, catalog, errors);
    NormalizeRegItemValue(IdentifierCategory::RegistrySqmMachineId, copy.sqmMachineId, catalog, errors);
    NormalizeRegItemValue(IdentifierCategory::RegistryWindowsUpdateClientId, copy.susClientId, catalog, errors);

    if (copy.computerName.enabled && copy.computerName.mode == ValueMode::Explicit) {
        const auto name = NormalizeComputerName(copy.computerName.value);
        if (!IsValidComputerName(name)) {
            errors.push_back("registry.computer_name: must be 1..15 chars [A-Z0-9-], not leading/trailing '-', not all digits");
        }
    }
    if (copy.computerName.enabled && copy.computerName.mode == ValueMode::GenerateRandom) {
        const auto prefix = NormalizeComputerName(copy.computerName.prefix);
        if (prefix.empty() || prefix.size() >= kMaxComputerNameLength || prefix.front() == '-') {
            errors.push_back("registry.computer_name: invalid prefix '" + copy.computerName.prefix + "'");
        }
    }

    if (copy.volumes.size() > 64) {
        errors.push_back("volume.serial: at most 64 volume entries");
    }
    for (size_t i = 0; i < copy.volumes.size(); ++i) {
        const auto& v = copy.volumes[i];
        if (!v.enabled) continue;
        if (!IsDriveRootTarget(v.target)) {
            errors.push_back("volume.serial[" + std::to_string(i) + "]: target must be 'all_non_system' or 'X:\\'");
        }
        if (v.mode == ValueMode::Explicit && !ParseVolumeSerial(v.value)) {
            errors.push_back("volume.serial[" + std::to_string(i) + "]: invalid volume serial '" + v.value + "'");
        }
    }

    if (copy.macAddresses.size() > 64) {
        errors.push_back("network.mac_address: at most 64 adapter entries");
    }
    for (size_t i = 0; i < copy.macAddresses.size(); ++i) {
        const auto& m = copy.macAddresses[i];
        if (!m.enabled) continue;
        if (m.adapterMatch.empty() || m.adapterMatch.size() > 256) {
            errors.push_back("network.mac_address[" + std::to_string(i) + "]: adapter_match must be 1..256 chars");
        }
        if (m.mode == ValueMode::Explicit) {
            const auto mac = ParseMacAddress(m.value);
            if (!mac) {
                errors.push_back("network.mac_address[" + std::to_string(i) + "]: invalid unicast MAC '" + m.value + "'");
            } else if (m.requireLocallyAdministered && !IsUnicastLocallyAdministered(*mac)) {
                errors.push_back("network.mac_address[" + std::to_string(i) +
                                 "]: MAC must be locally administered unicast (second hex digit in 2/6/A/E)");
            }
        }
    }

    if (copy.customRegistry.size() > 64) {
        errors.push_back("registry.custom: at most 64 custom registry entries");
    }
    for (size_t i = 0; i < copy.customRegistry.size(); ++i) {
        const auto& c = copy.customRegistry[i];
        if (!c.enabled) continue;
        const std::string ctx = "registry.custom[" + std::to_string(i) + "]";
        std::string reason;
        if (!IsAllowedCustomRegistryPath(c.root, c.subkey, &reason)) {
            errors.push_back(ctx + ": " + reason);
        }
        if (c.provenanceSourceId.empty() || catalog.FindSource(c.provenanceSourceId) == nullptr) {
            errors.push_back(ctx + ": provenance_source_id must reference a source in identifier_catalog.json");
        }
        if (c.regType == kRegSz) {
            if (c.value.size() > 32767 || c.value.find('\0') != std::string::npos || !IsValidUtf8(c.value)) {
                errors.push_back(ctx + ": REG_SZ value invalid or exceeds 32767 UTF-8 bytes");
            }
        } else if (c.regType == kRegDword) {
            auto bytes = HexDecode(TrimAscii(c.value));
            if (!bytes || bytes->size() != 4) {
                errors.push_back(ctx + ": REG_DWORD value must be exactly 8 hex digits (little-endian bytes)");
            }
        } else if (c.regType == kRegBinary) {
            auto bytes = HexDecode(TrimAscii(c.value));
            if (!bytes || bytes->size() > 65536) {
                errors.push_back(ctx + ": REG_BINARY value must be even-length hex up to 65536 bytes");
            }
        } else {
            errors.push_back(ctx + ": unsupported custom reg_type");
        }
    }
    return errors;
}

ProfileLoadResult ParseProfileJson(std::string_view jsonText, const CatalogLoadResult& catalog) {
    using namespace jsonutil;
    ProfileLoadResult out;
    Json root = Json::parse(jsonText, nullptr, false);
    if (root.is_discarded() || !root.is_object()) {
        out.errors.push_back("profile: invalid JSON object");
        return out;
    }

    Profile p;
    p.schemaVersion = ReqString(root, "schema_version", "profile", out.errors);
    p.name = ReqString(root, "name", "profile", out.errors);
    p.description = OptString(root, "description", "", "profile", out.errors);
    const auto pol = OptString(root, "on_unsupported", "skip_and_record", "profile", out.errors);
    if (pol == "skip_and_record") {
        p.onUnsupported = UnsupportedPolicy::SkipAndRecord;
    } else if (pol == "abort_apply") {
        p.onUnsupported = UnsupportedPolicy::AbortApply;
    } else {
        out.errors.push_back("profile: invalid on_unsupported '" + pol + "'");
    }

    if (root.contains("identifiers") && root["identifiers"].is_object()) {
        const auto& ids = root["identifiers"];
        p.machineGuid = ParseRegItem(ids, "registry.machine_guid", "identifiers", out.errors);
        p.productId = ParseRegItem(ids, "registry.product_id", "identifiers", out.errors);
        p.hwProfileGuid = ParseRegItem(ids, "registry.hw_profile_guid", "identifiers", out.errors);
        p.sqmMachineId = ParseRegItem(ids, "registry.sqm_machine_id", "identifiers", out.errors);
        p.susClientId = ParseRegItem(ids, "registry.sus_client_id", "identifiers", out.errors);

        if (ids.contains("registry.computer_name") && ids["registry.computer_name"].is_object()) {
            const auto& jc = ids["registry.computer_name"];
            const std::string ctx = "identifiers.registry.computer_name";
            p.computerName.enabled = OptBool(jc, "enabled", false, ctx, out.errors);
            const auto modeStr = OptString(jc, "mode", "generate_random", ctx, out.errors);
            const auto mode = ParseMode(modeStr);
            if (!mode) {
                out.errors.push_back(ctx + ": invalid mode '" + modeStr + "'");
            } else {
                p.computerName.mode = *mode;
            }
            p.computerName.value = OptString(jc, "value", "", ctx, out.errors);
            p.computerName.prefix = OptString(jc, "prefix", "DESKTOP-", ctx, out.errors);
        }

        if (ids.contains("volume.serial") && ids["volume.serial"].is_array() && ids["volume.serial"].size() <= 64) {
            size_t i = 0;
            for (const auto& jv : ids["volume.serial"]) {
                const std::string ctx = "identifiers.volume.serial[" + std::to_string(i++) + "]";
                if (!jv.is_object()) {
                    out.errors.push_back(ctx + ": must be an object");
                    continue;
                }
                ProfileVolumeItem v;
                v.enabled = OptBool(jv, "enabled", false, ctx, out.errors);
                v.target = OptString(jv, "target", "all_non_system", ctx, out.errors);
                const auto modeStr = OptString(jv, "mode", "generate_random", ctx, out.errors);
                const auto mode = ParseMode(modeStr);
                if (!mode) {
                    out.errors.push_back(ctx + ": invalid mode '" + modeStr + "'");
                } else {
                    v.mode = *mode;
                }
                v.value = OptString(jv, "value", "", ctx, out.errors);
                p.volumes.push_back(std::move(v));
            }
        }

        if (ids.contains("network.mac_address") && ids["network.mac_address"].is_array() && ids["network.mac_address"].size() <= 64) {
            size_t i = 0;
            for (const auto& jm : ids["network.mac_address"]) {
                const std::string ctx = "identifiers.network.mac_address[" + std::to_string(i++) + "]";
                if (!jm.is_object()) {
                    out.errors.push_back(ctx + ": must be an object");
                    continue;
                }
                ProfileMacItem m;
                m.enabled = OptBool(jm, "enabled", false, ctx, out.errors);
                m.adapterMatch = OptString(jm, "adapter_match", "all_physical", ctx, out.errors);
                const auto modeStr = OptString(jm, "mode", "generate_random", ctx, out.errors);
                const auto mode = ParseMode(modeStr);
                if (!mode) {
                    out.errors.push_back(ctx + ": invalid mode '" + modeStr + "'");
                } else {
                    m.mode = *mode;
                }
                m.value = OptString(jm, "value", "", ctx, out.errors);
                m.requireLocallyAdministered = OptBool(jm, "require_locally_administered", true, ctx, out.errors);
                p.macAddresses.push_back(std::move(m));
            }
        }

        p.smbios = ParseInspectGroup(ids, "smbios", "identifiers", out.errors);
        p.storageHwid = ParseInspectGroup(ids, "storage.hwid", "identifiers", out.errors);
        p.gpuIdentity = ParseInspectGroup(ids, "gpu.identity", "identifiers", out.errors);
        p.efiVariables = ParseInspectGroup(ids, "efi.variables", "identifiers", out.errors);
        p.monitorEdid = ParseInspectGroup(ids, "monitor.edid", "identifiers", out.errors);
        p.tpmIdentity = ParseInspectGroup(ids, "tpm.identity", "identifiers", out.errors);
        p.systemInformation = ParseInspectGroup(ids, "registry.system_information", "identifiers", out.errors);

        if (ids.contains("registry.custom") && ids["registry.custom"].is_array() && ids["registry.custom"].size() <= 64) {
            size_t i = 0;
            for (const auto& jcr : ids["registry.custom"]) {
                const std::string ctx = "identifiers.registry.custom[" + std::to_string(i++) + "]";
                if (!jcr.is_object()) {
                    out.errors.push_back(ctx + ": must be an object");
                    continue;
                }
                CustomRegistryItem c;
                c.enabled = OptBool(jcr, "enabled", true, ctx, out.errors);
                c.id = OptString(jcr, "id", "custom_" + std::to_string(i - 1), ctx, out.errors);
                c.root = OptString(jcr, "root", "HKLM", ctx, out.errors);
                c.subkey = ReqString(jcr, "subkey", ctx, out.errors);
                c.valueName = OptString(jcr, "value_name", "", ctx, out.errors);
                bool typeOk = false;
                c.regType = ParseRegTypeName(OptString(jcr, "reg_type", "REG_SZ", ctx, out.errors), &typeOk);
                if (!typeOk) {
                    out.errors.push_back(ctx + ": reg_type must be REG_SZ, REG_DWORD, or REG_BINARY");
                }
                c.value = ReqString(jcr, "value", ctx, out.errors);
                c.provenanceSourceId = ReqString(jcr, "provenance_source_id", ctx, out.errors);
                p.customRegistry.push_back(std::move(c));
            }
        }
    }

    auto validationErrors = ValidateProfile(p, catalog);
    out.errors.insert(out.errors.end(), validationErrors.begin(), validationErrors.end());

    if (!out.errors.empty()) {
        return out;
    }

    // Normalize explicit values into canonical representation before hashing/serializing.
    NormalizeRegItemValue(IdentifierCategory::RegistryMachineGuid, p.machineGuid, catalog, out.warnings);
    NormalizeRegItemValue(IdentifierCategory::RegistryProductId, p.productId, catalog, out.warnings);
    NormalizeRegItemValue(IdentifierCategory::RegistryHardwareProfile, p.hwProfileGuid, catalog, out.warnings);
    NormalizeRegItemValue(IdentifierCategory::RegistrySqmMachineId, p.sqmMachineId, catalog, out.warnings);
    NormalizeRegItemValue(IdentifierCategory::RegistryWindowsUpdateClientId, p.susClientId, catalog, out.warnings);
    if (p.computerName.enabled && p.computerName.mode == ValueMode::Explicit) {
        p.computerName.value = NormalizeComputerName(p.computerName.value);
    }
    for (auto& m : p.macAddresses) {
        if (m.enabled && m.mode == ValueMode::Explicit) {
            if (auto mac = ParseMacAddress(m.value)) {
                m.value = FormatMacColon(*mac);
            }
        }
    }
    for (auto& v : p.volumes) {
        if (v.enabled && v.mode == ValueMode::Explicit) {
            if (auto vs = ParseVolumeSerial(v.value)) {
                v.value = vs->serial64 ? FormatVolumeSerial64(*vs->serial64) : FormatVolumeSerial32(vs->serial32);
            }
        }
        if (v.target.size() == 3 && v.target[0] >= 'a' && v.target[0] <= 'z') {
            v.target[0] = static_cast<char>(v.target[0] - 'a' + 'A');
        }
    }

    p.canonicalJson = SerializeProfileJson(p);
    p.sha256 = Sha256Hex(p.canonicalJson);
    out.profile = std::move(p);
    return out;
}

ProfileLoadResult LoadProfileFile(const std::string& path, const CatalogLoadResult& catalog) {
    ProfileLoadResult out;
    std::string text;
    std::string error;
    if (!jsonutil::ReadTextFileBounded(path, 2u * 1024u * 1024u, text, error)) {
        out.errors.push_back(error);
        return out;
    }
    return ParseProfileJson(text, catalog);
}

std::string SerializeProfileJson(const Profile& p) {
    Json root = Json::object();
    root["schema_version"] = "1.0.0";
    root["name"] = p.name;
    root["description"] = p.description;
    root["on_unsupported"] = ToString(p.onUnsupported);

    Json ids = Json::object();
    ids["registry.machine_guid"] = SerializeRegItem(p.machineGuid);
    ids["registry.product_id"] = SerializeRegItem(p.productId);
    ids["registry.hw_profile_guid"] = SerializeRegItem(p.hwProfileGuid);
    ids["registry.sqm_machine_id"] = SerializeRegItem(p.sqmMachineId);
    ids["registry.sus_client_id"] = SerializeRegItem(p.susClientId);

    Json cn = Json::object();
    cn["enabled"] = p.computerName.enabled;
    cn["mode"] = ToString(p.computerName.mode);
    if (p.computerName.mode == ValueMode::Explicit) {
        cn["value"] = p.computerName.value;
    } else {
        cn["prefix"] = p.computerName.prefix;
    }
    ids["registry.computer_name"] = std::move(cn);

    Json vols = Json::array();
    for (const auto& v : p.volumes) {
        Json jv = Json::object();
        jv["enabled"] = v.enabled;
        jv["target"] = v.target;
        jv["mode"] = ToString(v.mode);
        if (!v.value.empty()) jv["value"] = v.value;
        vols.push_back(std::move(jv));
    }
    ids["volume.serial"] = std::move(vols);

    Json macs = Json::array();
    for (const auto& m : p.macAddresses) {
        Json jm = Json::object();
        jm["enabled"] = m.enabled;
        jm["adapter_match"] = m.adapterMatch;
        jm["mode"] = ToString(m.mode);
        if (!m.value.empty()) jm["value"] = m.value;
        jm["require_locally_administered"] = m.requireLocallyAdministered;
        macs.push_back(std::move(jm));
    }
    ids["network.mac_address"] = std::move(macs);

    auto inspectGroup = [](bool enabled) {
        Json j = Json::object();
        j["enabled"] = enabled;
        return j;
    };
    ids["smbios"] = inspectGroup(p.smbios.enabled);
    ids["storage.hwid"] = inspectGroup(p.storageHwid.enabled);
    ids["gpu.identity"] = inspectGroup(p.gpuIdentity.enabled);
    ids["efi.variables"] = inspectGroup(p.efiVariables.enabled);
    ids["monitor.edid"] = inspectGroup(p.monitorEdid.enabled);
    ids["tpm.identity"] = inspectGroup(p.tpmIdentity.enabled);
    ids["registry.system_information"] = inspectGroup(p.systemInformation.enabled);

    Json custom = Json::array();
    for (const auto& c : p.customRegistry) {
        Json jc = Json::object();
        jc["enabled"] = c.enabled;
        jc["id"] = c.id;
        jc["root"] = c.root;
        jc["subkey"] = c.subkey;
        jc["value_name"] = c.valueName;
        jc["reg_type"] = RegTypeName(c.regType);
        jc["value"] = c.value;
        jc["provenance_source_id"] = c.provenanceSourceId;
        custom.push_back(std::move(jc));
    }
    ids["registry.custom"] = std::move(custom);

    root["identifiers"] = std::move(ids);
    return root.dump(2);
}

bool MaterializeProfileRandomValues(Profile& p, const RandomFillFn& rng, std::string* errorOut) {
    auto fail = [&](const char* msg) {
        if (errorOut) *errorOut = msg;
        return false;
    };
    if (!rng) {
        return fail("no CSPRNG callback provided");
    }

    auto randomGuid = [&](GuidStyle style, std::string& out) -> bool {
        std::array<uint8_t, 16> bytes{};
        if (!rng(bytes)) return false;
        out = MakeUuidV4(bytes, style);
        return true;
    };

    auto materializeGuid = [&](ProfileRegistryItem& item, GuidStyle style) -> bool {
        if (item.enabled && item.mode == ValueMode::GenerateRandom) {
            if (!randomGuid(style, item.value)) return false;
            item.mode = ValueMode::Explicit;
        }
        return true;
    };

    if (!materializeGuid(p.machineGuid, GuidStyle::LowerNoBraces) ||
        !materializeGuid(p.hwProfileGuid, GuidStyle::UpperBraces) ||
        !materializeGuid(p.sqmMachineId, GuidStyle::UpperBraces) ||
        !materializeGuid(p.susClientId, GuidStyle::LowerNoBraces)) {
        return fail("CSPRNG failed while generating GUID");
    }

    if (p.productId.enabled && p.productId.mode == ValueMode::GenerateRandom) {
        std::array<uint8_t, 20> bytes{};
        if (!rng(bytes)) return fail("CSPRNG failed while generating ProductId");
        p.productId.value = MakeProductId(bytes);
        p.productId.mode = ValueMode::Explicit;
    }

    if (p.computerName.enabled && p.computerName.mode == ValueMode::GenerateRandom) {
        std::array<uint8_t, 8> bytes{};
        if (!rng(bytes)) return fail("CSPRNG failed while generating ComputerName");
        p.computerName.value = MakeComputerName(bytes, p.computerName.prefix);
        p.computerName.mode = ValueMode::Explicit;
    }

    for (auto& v : p.volumes) {
        if (v.enabled && v.mode == ValueMode::GenerateRandom) {
            std::array<uint8_t, 4> bytes{};
            if (!rng(bytes)) return fail("CSPRNG failed while generating volume serial");
            v.value = FormatVolumeSerial32(MakeVolumeSerial32(bytes));
            v.mode = ValueMode::Explicit;
        }
    }

    for (auto& m : p.macAddresses) {
        if (m.enabled && m.mode == ValueMode::GenerateRandom) {
            std::array<uint8_t, 6> bytes{};
            if (!rng(bytes)) return fail("CSPRNG failed while generating MAC address");
            m.value = FormatMacColon(MakeLocallyAdministeredMac(bytes));
            m.mode = ValueMode::Explicit;
        }
    }

    p.canonicalJson = SerializeProfileJson(p);
    p.sha256 = Sha256Hex(p.canonicalJson);
    return true;
}

} // namespace spoof
