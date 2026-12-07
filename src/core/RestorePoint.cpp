#include "spoof/RestorePoint.hpp"

#include "JsonUtil.hpp"
#include "spoof/BootSector.hpp"
#include "spoof/Encoding.hpp"

#include <algorithm>

namespace spoof {

namespace {

using jsonutil::Json;

std::string RegTypeToString(uint32_t t) {
    switch (t) {
    case kRegNone: return "REG_NONE";
    case kRegSz: return "REG_SZ";
    case kRegExpandSz: return "REG_EXPAND_SZ";
    case kRegBinary: return "REG_BINARY";
    case kRegDword: return "REG_DWORD";
    case kRegMultiSz: return "REG_MULTI_SZ";
    case kRegQword: return "REG_QWORD";
    default: return "REG_UNKNOWN_" + std::to_string(t);
    }
}

uint32_t RegTypeFromString(const std::string& s, bool& ok) {
    ok = true;
    if (s == "REG_NONE") return kRegNone;
    if (s == "REG_SZ") return kRegSz;
    if (s == "REG_EXPAND_SZ") return kRegExpandSz;
    if (s == "REG_BINARY") return kRegBinary;
    if (s == "REG_DWORD") return kRegDword;
    if (s == "REG_MULTI_SZ") return kRegMultiSz;
    if (s == "REG_QWORD") return kRegQword;
    ok = false;
    return kRegNone;
}

std::string BytesToHex(const std::vector<uint8_t>& v) {
    return HexEncode(v, true);
}

std::vector<uint8_t> HexToBytes(const std::string& s, const std::string& ctx, std::vector<std::string>& errors, size_t maxBytes) {
    if (s.size() > maxBytes * 2) {
        errors.push_back(ctx + ": hex payload exceeds bound");
        return {};
    }
    auto decoded = HexDecode(s);
    if (!decoded) {
        errors.push_back(ctx + ": invalid hex payload");
        return {};
    }
    return std::move(*decoded);
}

Json SerializeRegistry(const RegistrySnapshot& r) {
    Json j = Json::object();
    j["root"] = r.root;
    j["subkey"] = r.subkey;
    j["value_name"] = r.valueName;
    j["key_existed"] = r.keyExisted;
    j["existed"] = r.existed;
    j["reg_type"] = RegTypeToString(r.regType);
    j["raw_data_hex"] = BytesToHex(r.rawData);
    return j;
}

std::optional<RegistrySnapshot> ParseRegistry(const Json& j, const std::string& ctx, std::vector<std::string>& errors) {
    if (!j.is_object()) {
        errors.push_back(ctx + ": expected object");
        return std::nullopt;
    }
    RegistrySnapshot r;
    r.root = jsonutil::ReqString(j, "root", ctx, errors);
    r.subkey = jsonutil::ReqString(j, "subkey", ctx, errors);
    r.valueName = jsonutil::OptString(j, "value_name", "", ctx, errors);
    r.keyExisted = jsonutil::OptBool(j, "key_existed", false, ctx, errors);
    r.existed = jsonutil::OptBool(j, "existed", false, ctx, errors);
    bool typeOk = false;
    r.regType = RegTypeFromString(jsonutil::ReqString(j, "reg_type", ctx, errors), typeOk);
    if (!typeOk) {
        errors.push_back(ctx + ": unknown reg_type");
    }
    r.rawData = HexToBytes(jsonutil::OptString(j, "raw_data_hex", "", ctx, errors), ctx + ".raw_data_hex", errors, 4u * 1024u * 1024u);
    if (r.existed && r.regType == kRegDword && r.rawData.size() != 4) {
        errors.push_back(ctx + ": REG_DWORD original data must be 4 bytes");
    }
    if (r.existed && r.regType == kRegSz && !DecodeRegSz(r.rawData)) {
        errors.push_back(ctx + ": REG_SZ original data is not valid UTF-16LE");
    }
    return r;
}

Json ToJsonInternal(const RestorePoint& rp, bool includeIntegrityHash) {
    Json j = Json::object();
    j["schema_version"] = rp.schemaVersion;
    j["restore_point_id"] = rp.restorePointId;
    j["created_utc"] = rp.createdUtc;
    j["profile_name"] = rp.profileName;
    j["profile_sha256"] = rp.profileSha256;
    j["computer_name_at_backup"] = rp.computerName;

    Json os = Json::object();
    os["major"] = rp.osMajor;
    os["minor"] = rp.osMinor;
    os["build"] = rp.osBuild;
    if (rp.osUbr.has_value()) {
        os["ubr"] = *rp.osUbr;
    } else {
        os["ubr"] = "unset";
    }
    j["os"] = std::move(os);

    Json sb = Json::object();
    sb["known"] = rp.secureBootKnown;
    sb["enabled"] = rp.secureBootEnabled ? Json(true) : (rp.secureBootKnown ? Json(false) : Json("unset"));
    j["secure_boot"] = std::move(sb);
    j["platform_note"] = rp.platformNote;
    j["state"] = ToString(rp.state);
    j["current_step_index"] = rp.currentStepIndex;
    j["reboot_required"] = rp.rebootRequired;

    Json steps = Json::array();
    for (const auto& s : rp.steps) {
        Json js = Json::object();
        js["step_id"] = s.stepId;
        js["category"] = ToString(s.category);
        js["kind"] = ToString(s.kind);
        js["support_status"] = ToString(s.support);
        js["phase"] = ToString(s.phase);
        js["read_path"] = s.readPath;
        js["write_path"] = s.writePath;
        js["source_ids"] = s.sourceIds;
        js["requires_reboot"] = s.requiresReboot;
        js["display_original"] = s.displayOriginal;
        js["display_planned"] = s.displayPlanned;
        js["detail"] = s.detail;
        if (s.lastError.has_value()) {
            js["last_error"] = *s.lastError;
        } else {
            js["last_error"] = nullptr;
        }

        if (s.registry.has_value()) {
            js["registry"] = SerializeRegistry(*s.registry);
        }
        if (s.volume.has_value()) {
            const auto& v = *s.volume;
            Json jv = Json::object();
            jv["root_path"] = v.rootPath;
            jv["volume_guid_path"] = v.volumeGuidPath;
            jv["file_system"] = v.fileSystem;
            jv["serial32"] = v.serial32;
            jv["serial32_display"] = FormatVolumeSerial32(v.serial32);
            if (v.serial64.has_value()) {
                jv["serial64"] = *v.serial64;
                jv["serial64_display"] = FormatVolumeSerial64(*v.serial64);
            } else {
                jv["serial64"] = "unset";
            }
            jv["bytes_per_sector"] = v.bytesPerSector;
            jv["boot_sector_captured"] = v.bootSectorCaptured;
            jv["boot_sector_hex"] = BytesToHex(v.bootSector);
            jv["is_system_volume"] = v.isSystemVolume;
            jv["is_boot_volume"] = v.isBootVolume;
            jv["has_page_file"] = v.hasPageFile;
            jv["bitlocker_protected"] = v.bitLockerProtected;
            jv["bitlocker_status_known"] = v.bitLockerStatusKnown;
            js["volume"] = std::move(jv);
        }
        if (s.mac.has_value()) {
            const auto& m = *s.mac;
            Json jm = Json::object();
            jm["net_cfg_instance_id"] = m.netCfgInstanceId;
            jm["class_subkey"] = m.classSubkey;
            jm["driver_desc"] = m.driverDesc;
            jm["device_instance_id"] = m.deviceInstanceId;
            jm["current_mac"] = FormatMacColon(m.currentMac);
            jm["adapter_started"] = m.adapterStarted;
            jm["network_address_value"] = SerializeRegistry(m.networkAddressValue);
            js["mac"] = std::move(jm);
        }
        if (s.inspection.has_value()) {
            Json ji = Json::object();
            ji["summary_json"] = s.inspection->summaryJson;
            ji["raw_blob_hex"] = BytesToHex(s.inspection->rawBlob);
            js["inspection"] = std::move(ji);
        }

        js["planned_reg_type"] = RegTypeToString(s.plannedRegType);
        js["planned_raw_data_hex"] = BytesToHex(s.plannedRawData);
        js["planned_text"] = s.plannedText;
        steps.push_back(std::move(js));
    }
    j["steps"] = std::move(steps);

    if (includeIntegrityHash) {
        j["manifest_sha256"] = rp.manifestSha256;
    }
    return j;
}

bool IsValidRestorePointId(const std::string& id) {
    if (id.empty() || id.size() > 80) return false;
    for (char c : id) {
        const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
        if (!ok) return false;
    }
    return true;
}

} // namespace

std::string SerializeRestorePointJson(const RestorePoint& rp, bool includeIntegrityHash) {
    if (includeIntegrityHash) {
        RestorePoint copy = rp;
        copy.manifestSha256 = ComputeRestorePointDigest(rp);
        return ToJsonInternal(copy, true).dump(2);
    }
    return ToJsonInternal(rp, false).dump(2);
}

std::string ComputeRestorePointDigest(const RestorePoint& rp) {
    // nlohmann::json orders object keys deterministically (std::map).
    return Sha256Hex(ToJsonInternal(rp, false).dump());
}

ManifestParseResult ParseRestorePointJson(std::string_view jsonText, bool verifyIntegrity) {
    using namespace jsonutil;
    ManifestParseResult out;
    if (jsonText.size() > kMaxRestoreManifestBytes) {
        out.errors.push_back("manifest exceeds maximum size");
        return out;
    }
    Json root = Json::parse(jsonText, nullptr, false);
    if (root.is_discarded() || !root.is_object()) {
        out.errors.push_back("manifest: invalid JSON object");
        return out;
    }

    RestorePoint rp;
    rp.schemaVersion = ReqString(root, "schema_version", "manifest", out.errors);
    if (rp.schemaVersion != kRestorePointSchemaVersion) {
        out.errors.push_back("manifest: unsupported schema_version");
    }
    rp.restorePointId = ReqString(root, "restore_point_id", "manifest", out.errors);
    if (!IsValidRestorePointId(rp.restorePointId)) {
        out.errors.push_back("manifest: invalid restore_point_id");
    }
    rp.createdUtc = ReqString(root, "created_utc", "manifest", out.errors);
    rp.profileName = ReqString(root, "profile_name", "manifest", out.errors);
    rp.profileSha256 = ReqString(root, "profile_sha256", "manifest", out.errors);
    rp.computerName = OptString(root, "computer_name_at_backup", "", "manifest", out.errors);

    if (root.contains("os") && root["os"].is_object()) {
        const auto& jo = root["os"];
        rp.osMajor = OptU32(jo, "major", "manifest.os", out.errors).value_or(0);
        rp.osMinor = OptU32(jo, "minor", "manifest.os", out.errors).value_or(0);
        rp.osBuild = OptU32(jo, "build", "manifest.os", out.errors).value_or(0);
        rp.osUbr = OptU32(jo, "ubr", "manifest.os", out.errors);
    }

    if (root.contains("secure_boot") && root["secure_boot"].is_object()) {
        const auto& jb = root["secure_boot"];
        rp.secureBootKnown = OptBool(jb, "known", false, "manifest.secure_boot", out.errors);
        if (rp.secureBootKnown) {
            rp.secureBootEnabled = OptBool(jb, "enabled", false, "manifest.secure_boot", out.errors);
        }
    }

    rp.platformNote = OptString(root, "platform_note", "", "manifest", out.errors);
    const auto stateStr = ReqString(root, "state", "manifest", out.errors);
    rp.state = ManifestStateFromString(stateStr);
    if (stateStr != ToString(rp.state)) {
        out.errors.push_back("manifest: unknown state '" + stateStr + "'");
    }
    const auto idx = OptU32(root, "current_step_index", "manifest", out.errors);
    rp.currentStepIndex = static_cast<size_t>(idx.value_or(0));
    rp.rebootRequired = OptBool(root, "reboot_required", false, "manifest", out.errors);

    if (!root.contains("steps") || !root["steps"].is_array() || root["steps"].size() > 1024) {
        out.errors.push_back("manifest.steps: missing or unbounded array");
        return out;
    }

    size_t i = 0;
    for (const auto& js : root["steps"]) {
        const std::string ctx = "manifest.steps[" + std::to_string(i++) + "]";
        if (!js.is_object()) {
            out.errors.push_back(ctx + ": expected object");
            continue;
        }
        BackupStep s;
        s.stepId = ReqString(js, "step_id", ctx, out.errors);
        const auto catStr = ReqString(js, "category", ctx, out.errors);
        s.category = IdentifierCategoryFromString(catStr);
        const auto kindStr = ReqString(js, "kind", ctx, out.errors);
        s.kind = StepKindFromString(kindStr);
        if (kindStr != ToString(s.kind)) {
            out.errors.push_back(ctx + ": unknown kind");
        }
        s.support = SupportStatusFromString(ReqString(js, "support_status", ctx, out.errors));
        s.phase = StepPhaseFromString(ReqString(js, "phase", ctx, out.errors));
        s.readPath = OptString(js, "read_path", "", ctx, out.errors);
        s.writePath = OptString(js, "write_path", "", ctx, out.errors);
        s.sourceIds = OptStringArray(js, "source_ids", ctx, out.errors);
        s.requiresReboot = OptBool(js, "requires_reboot", false, ctx, out.errors);
        s.displayOriginal = OptString(js, "display_original", "", ctx, out.errors);
        s.displayPlanned = OptString(js, "display_planned", "", ctx, out.errors);
        s.detail = OptString(js, "detail", "", ctx, out.errors);
        if (js.contains("last_error") && js["last_error"].is_number_integer()) {
            s.lastError = js["last_error"].get<int64_t>();
        }

        if (js.contains("registry") && !js["registry"].is_null()) {
            s.registry = ParseRegistry(js["registry"], ctx + ".registry", out.errors);
        }
        if (js.contains("volume") && js["volume"].is_object()) {
            const auto& jv = js["volume"];
            const std::string vc = ctx + ".volume";
            VolumeSnapshot v;
            v.rootPath = ReqString(jv, "root_path", vc, out.errors);
            v.volumeGuidPath = OptString(jv, "volume_guid_path", "", vc, out.errors);
            v.fileSystem = ReqString(jv, "file_system", vc, out.errors);
            v.serial32 = OptU32(jv, "serial32", vc, out.errors).value_or(0);
            v.serial64 = OptU64(jv, "serial64", vc, out.errors);
            v.bytesPerSector = static_cast<uint16_t>(OptU32(jv, "bytes_per_sector", vc, out.errors).value_or(0));
            v.bootSectorCaptured = OptBool(jv, "boot_sector_captured", false, vc, out.errors);
            v.bootSector = HexToBytes(OptString(jv, "boot_sector_hex", "", vc, out.errors), vc + ".boot_sector_hex", out.errors, 4096);
            v.isSystemVolume = OptBool(jv, "is_system_volume", false, vc, out.errors);
            v.isBootVolume = OptBool(jv, "is_boot_volume", false, vc, out.errors);
            v.hasPageFile = OptBool(jv, "has_page_file", false, vc, out.errors);
            v.bitLockerProtected = OptBool(jv, "bitlocker_protected", false, vc, out.errors);
            v.bitLockerStatusKnown = OptBool(jv, "bitlocker_status_known", false, vc, out.errors);
            if (v.bootSectorCaptured) {
                const auto parsedBoot = ParseBootSector(v.bootSector);
                if (!parsedBoot || parsedBoot->serial32 != v.serial32) {
                    out.errors.push_back(vc + ": boot_sector_hex does not validate or serial32 mismatches");
                }
            } else if (!v.bootSector.empty()) {
                out.errors.push_back(vc + ": boot_sector_hex present while boot_sector_captured is false");
            }
            s.volume = std::move(v);
        }
        if (js.contains("mac") && js["mac"].is_object()) {
            const auto& jm = js["mac"];
            const std::string mc = ctx + ".mac";
            MacSnapshot m;
            m.netCfgInstanceId = ReqString(jm, "net_cfg_instance_id", mc, out.errors);
            m.classSubkey = ReqString(jm, "class_subkey", mc, out.errors);
            m.driverDesc = OptString(jm, "driver_desc", "", mc, out.errors);
            m.deviceInstanceId = OptString(jm, "device_instance_id", "", mc, out.errors);
            const auto mac = ParseMacAddress(ReqString(jm, "current_mac", mc, out.errors));
            if (!mac) {
                out.errors.push_back(mc + ": invalid current_mac");
            } else {
                m.currentMac = *mac;
            }
            m.adapterStarted = OptBool(jm, "adapter_started", false, mc, out.errors);
            if (!jm.contains("network_address_value")) {
                out.errors.push_back(mc + ": missing network_address_value");
            } else {
                m.networkAddressValue = ParseRegistry(jm["network_address_value"], mc + ".network_address_value", out.errors).value_or(RegistrySnapshot{});
            }
            s.mac = std::move(m);
        }
        if (js.contains("inspection") && js["inspection"].is_object()) {
            const auto& ji = js["inspection"];
            OpaqueInspectionBackup b;
            b.summaryJson = OptString(ji, "summary_json", "{}", ctx + ".inspection", out.errors);
            b.rawBlob = HexToBytes(OptString(ji, "raw_blob_hex", "", ctx + ".inspection", out.errors),
                                   ctx + ".inspection.raw_blob_hex", out.errors, kMaxSmbiosBlobBytes);
            s.inspection = std::move(b);
        }

        bool plannedTypeOk = false;
        s.plannedRegType = RegTypeFromString(OptString(js, "planned_reg_type", "REG_NONE", ctx, out.errors), plannedTypeOk);
        if (!plannedTypeOk) {
            out.errors.push_back(ctx + ": unknown planned_reg_type");
        }
        s.plannedRawData = HexToBytes(OptString(js, "planned_raw_data_hex", "", ctx, out.errors),
                                      ctx + ".planned_raw_data_hex", out.errors, 1024u * 1024u);
        s.plannedText = OptString(js, "planned_text", "", ctx, out.errors);

        if (IsMutableStep(s.kind)) {
            if (s.kind == StepKind::RegistryValueWrite && !s.registry.has_value()) {
                out.errors.push_back(ctx + ": mutable registry step lacks original registry snapshot");
            }
            if (s.kind == StepKind::ComputerNameRename && (!s.registry.has_value() || !IsValidComputerName(s.plannedText))) {
                out.errors.push_back(ctx + ": computer_name step lacks original snapshot or valid planned_text");
            }
            if (s.kind == StepKind::VolumeSerialPatch && (!s.volume.has_value() || !s.volume->bootSectorCaptured || s.volume->bootSector.empty())) {
                out.errors.push_back(ctx + ": volume step lacks boot sector backup");
            }
            if (s.kind == StepKind::MacAddressOverride && !s.mac.has_value()) {
                out.errors.push_back(ctx + ": MAC step lacks adapter snapshot");
            }
        }
        rp.steps.push_back(std::move(s));
    }

    if (rp.currentStepIndex > rp.steps.size()) {
        out.errors.push_back("manifest: current_step_index exceeds steps size");
    }

    rp.manifestSha256 = OptString(root, "manifest_sha256", "", "manifest", out.errors);
    if (verifyIntegrity) {
        if (rp.manifestSha256.size() != 64) {
            out.errors.push_back("manifest: missing manifest_sha256");
        } else {
            const auto expected = ComputeRestorePointDigest(rp);
            if (expected != rp.manifestSha256) {
                out.errors.push_back("manifest: integrity digest mismatch (expected " + expected + ", file has " + rp.manifestSha256 + ")");
            }
        }
    }

    if (out.errors.empty()) {
        out.restorePoint = std::move(rp);
    }
    return out;
}

ManifestParseResult LoadRestorePointFile(const std::string& path, bool verifyIntegrity) {
    ManifestParseResult out;
    std::string text;
    std::string error;
    if (!jsonutil::ReadTextFileBounded(path, kMaxRestoreManifestBytes, text, error)) {
        out.errors.push_back(error);
        return out;
    }
    return ParseRestorePointJson(text, verifyIntegrity);
}

std::string DescribeRegistrySnapshot(const RegistrySnapshot& snap) {
    if (!snap.existed) {
        return "<value not present>";
    }
    if (snap.regType == kRegSz || snap.regType == kRegExpandSz) {
        if (auto s = DecodeRegSz(snap.rawData)) {
            return *s;
        }
        return "<invalid UTF-16LE>";
    }
    if (snap.regType == kRegDword && snap.rawData.size() == 4) {
        const uint32_t v = static_cast<uint32_t>(snap.rawData[0]) |
                           (static_cast<uint32_t>(snap.rawData[1]) << 8) |
                           (static_cast<uint32_t>(snap.rawData[2]) << 16) |
                           (static_cast<uint32_t>(snap.rawData[3]) << 24);
        return std::to_string(v) + " (0x" + HexEncode(snap.rawData, true) + " LE)";
    }
    if (snap.regType == kRegMultiSz) {
        if (auto items = DecodeRegMultiSz(snap.rawData)) {
            std::string joined;
            for (size_t i = 0; i < items->size(); ++i) {
                if (i != 0) joined += "; ";
                joined += (*items)[i];
            }
            return joined;
        }
    }
    return RegTypeToString(snap.regType) + " (" + std::to_string(snap.rawData.size()) + " bytes): " +
           HexEncode(std::span<const uint8_t>(snap.rawData).first(std::min<size_t>(snap.rawData.size(), 32)), true) +
           (snap.rawData.size() > 32 ? "..." : "");
}

} // namespace spoof
