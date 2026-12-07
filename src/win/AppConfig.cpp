#include "AppConfig.hpp"

#include "WinHandles.hpp"
#include "spoof/Encoding.hpp"
#include "spoof/RestorePoint.hpp"

#include <nlohmann/json.hpp>

#include <algorithm>

namespace spoof::win {

namespace {
using nlohmann::json;
}

std::filesystem::path GetExecutableDirectory() {
    std::vector<wchar_t> buf(512);
    for (size_t attempt = 0; attempt < 6; ++attempt) {
        ::SetLastError(ERROR_SUCCESS);
        const DWORD len = ::GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
        if (len == 0) return std::filesystem::current_path();
        if (len < buf.size() - 1) {
            return std::filesystem::path(std::wstring(buf.data(), len)).parent_path();
        }
        buf.resize(buf.size() * 2);
    }
    return std::filesystem::current_path();
}

std::filesystem::path ResolveConfigDir(const std::filesystem::path& overrideDir) {
    std::error_code ec;
    if (!overrideDir.empty()) {
        return overrideDir;
    }
    const auto besideExe = GetExecutableDirectory() / L"config";
    if (std::filesystem::is_regular_file(besideExe / L"identifier_catalog.json", ec)) {
        return besideExe;
    }
    ec.clear();
    const auto cwdConfig = std::filesystem::current_path(ec) / L"config";
    if (!ec && std::filesystem::is_regular_file(cwdConfig / L"identifier_catalog.json", ec)) {
        return cwdConfig;
    }
    return besideExe;
}

RuntimeConfig LoadRuntimeConfig(const std::filesystem::path& overrideDir, const HostPlatformInfo& host) {
    RuntimeConfig rc;
    rc.configDir = ResolveConfigDir(overrideDir);
    const auto catPath = rc.configDir / L"identifier_catalog.json";
    const auto resPath = rc.configDir / L"platform_resolver.json";
    rc.catalog = LoadIdentifierCatalogFile(WideToUtf8(catPath.wstring()));
    rc.resolver = LoadPlatformResolverFile(WideToUtf8(resPath.wstring()));

    if (rc.resolver.ok) {
        rc.resolverHostNotes = ValidateResolverForHost(rc.resolver.config, OsBuildInfo{
            host.osMajor, host.osMinor, host.osBuild, host.osUbr});

        // For any set RVA/VA targeting a System32 module, verify actual on-disk image size before trusting range.
        wchar_t sysDir[MAX_PATH + 1]{};
        if (::GetSystemDirectoryW(sysDir, static_cast<UINT>(std::size(sysDir))) > 0) {
            for (const auto& [key, val] : rc.resolver.config.values) {
                if (!val.value || val.moduleName.empty() ||
                    (val.kind != ValueAddressKind::Rva && val.kind != ValueAddressKind::RuntimeVa)) {
                    continue;
                }
                const auto wName = Utf8ToWide(val.moduleName);
                if (!wName || wName->find_first_of(L"\\/") != std::wstring::npos) {
                    rc.resolverHostNotes.push_back(key + ": invalid module_name");
                    continue;
                }
                std::error_code ec;
                const auto modPath = std::filesystem::path(sysDir) / *wName;
                const auto diskSize = std::filesystem::file_size(modPath, ec);
                if (ec) {
                    rc.resolverHostNotes.push_back(key + ": module not found on host: " + val.moduleName);
                } else if (val.moduleSize && *val.moduleSize != diskSize) {
                    rc.resolverHostNotes.push_back(key + ": REJECTED on-disk " + val.moduleName + " size " +
                        std::to_string(diskSize) + " != resolver module_size " + std::to_string(*val.moduleSize));
                } else if (*val.value >= diskSize) {
                    rc.resolverHostNotes.push_back(key + ": REJECTED offset outside on-disk image bounds");
                }
            }
        }
        for (const auto& [key, val] : rc.resolver.config.values) {
            if (!val.value) {
                rc.resolverHostNotes.push_back(key + ": UNSET (kind=unset; not zero; manual measurement required)");
            }
        }
    }
    rc.ok = rc.catalog.ok && rc.resolver.ok;
    return rc;
}

std::vector<std::filesystem::path> ListProfileFiles(const std::filesystem::path& configDir) {
    std::vector<std::filesystem::path> files;
    const auto dir = configDir / L"profiles";
    std::error_code ec;
    if (!std::filesystem::is_directory(dir, ec)) return files;
    std::filesystem::directory_iterator it(dir, ec), end;
    while (!ec && it != end) {
        if (it->is_regular_file(ec) && ToLowerAscii(WideToUtf8(it->path().extension().wstring())) == ".json") {
            files.push_back(it->path());
        }
        it.increment(ec);
        if (files.size() >= 256) break;
    }
    std::sort(files.begin(), files.end());
    return files;
}

std::string SerializeFullInspectionJson(
    const FullInspection& inspection,
    const CatalogLoadResult& catalog,
    const ResolverLoadResult& resolver,
    const std::vector<std::string>& resolverNotes) {
    json root = json::object();
    const auto& h = inspection.host;
    root["host"] = {
        {"elevated", h.elevated},
        {"computer_name", h.computerName},
        {"domain_joined", h.domainJoined},
        {"domain_name", h.domainName},
        {"os_major", h.osMajor},
        {"os_minor", h.osMinor},
        {"os_build", h.osBuild},
        {"os_ubr", h.osUbr ? json(*h.osUbr) : json("unset")},
        {"uefi_mode", h.uefiMode},
        {"secure_boot_known", h.secureBootKnown},
        {"secure_boot_enabled", h.secureBootEnabled},
        {"platform_note", h.platformNote}
    };

    json reg = json::object();
    for (const auto& [cat, snap] : inspection.registryValues) {
        reg[cat] = {
            {"subkey", snap.subkey},
            {"value", snap.valueName},
            {"existed", snap.existed},
            {"reg_type", snap.regType},
            {"display", DescribeRegistrySnapshot(snap)},
            {"sha256", snap.existed ? Sha256Hex(snap.rawData) : ""}
        };
    }
    root["registry_identities"] = std::move(reg);

    json ads = json::array();
    for (const auto& a : inspection.adapters) {
        ads.push_back({
            {"net_cfg_instance_id", a.netCfgInstanceId},
            {"friendly_name", a.friendlyName},
            {"driver_desc", a.driverDesc},
            {"pnp_device_id", a.deviceInstanceId},
            {"class_subkey", a.classSubkey},
            {"if_type", a.ifType},
            {"oper_status_up", a.isUp},
            {"looks_physical_heuristic", a.looksPhysical},
            {"active_mac", FormatMacColon(a.activeMac)},
            {"configured_override", a.configuredOverride ? json(FormatMacColon(*a.configuredOverride)) : json(nullptr)}
        });
    }
    root["network_adapters"] = std::move(ads);

    json vols = json::array();
    for (const auto& v : inspection.volumes) {
        vols.push_back({
            {"root_path", v.snapshot.rootPath},
            {"volume_guid_path", v.snapshot.volumeGuidPath},
            {"label", v.volumeLabel},
            {"file_system", v.snapshot.fileSystem},
            {"serial32", FormatVolumeSerial32(v.snapshot.serial32)},
            {"serial64", v.snapshot.serial64 ? json(FormatVolumeSerial64(*v.snapshot.serial64)) : json(nullptr)},
            {"device_name", v.deviceName},
            {"disk_numbers", v.diskNumbers},
            {"boot_sector_captured", v.snapshot.bootSectorCaptured},
            {"is_system_volume", v.snapshot.isSystemVolume},
            {"is_boot_or_esp", v.snapshot.isBootVolume},
            {"has_page_file", v.snapshot.hasPageFile},
            {"bitlocker_known", v.snapshot.bitLockerStatusKnown},
            {"bitlocker_protected", v.snapshot.bitLockerProtected},
            {"bitlocker_listed_by_provider", v.bitLockerListedByProvider},
            {"bitlocker_protection_status", v.bitLockerProtectionStatus ? json(*v.bitLockerProtectionStatus) : json(nullptr)},
            {"storage_bus_type", v.storageBusType ? json(*v.storageBusType) : json(nullptr)},
            {"support_status", ToString(v.support)},
            {"block_reason", v.blockReason}
        });
    }
    root["volumes"] = std::move(vols);

    json groups = json::object();
    for (const auto& [cat, backup] : inspection.opaqueGroups) {
        json parsed = json::parse(backup.summaryJson, nullptr, false);
        if (parsed.is_discarded()) parsed = json{{"raw_summary", backup.summaryJson}};
        if (!backup.rawBlob.empty()) {
            parsed["captured_raw_blob_bytes"] = backup.rawBlob.size();
            parsed["captured_raw_blob_sha256"] = Sha256Hex(backup.rawBlob);
        }
        groups[std::string(ToString(cat))] = std::move(parsed);
    }
    root["inspection_groups"] = std::move(groups);

    json matrix = json::array();
    for (const auto& e : catalog.entries) {
        matrix.push_back({
            {"category", ToString(e.category)},
            {"display_name", e.displayName},
            {"support_status", ToString(e.defaultSupport)},
            {"verification_status", e.verificationStatus},
            {"read_path", e.readPath},
            {"write_path", e.writePath},
            {"read_sources", e.readSourceIds},
            {"write_sources", e.writeSourceIds},
            {"manual_verification_recipe", e.manualVerificationRecipe},
            {"notes", e.notes}
        });
    }
    root["support_matrix"] = std::move(matrix);
    root["warnings"] = inspection.warnings;
    root["platform_resolver"] = {
        {"loaded_ok", resolver.ok},
        {"errors", resolver.errors},
        {"host_notes", resolverNotes}
    };
    return root.dump(2);
}

bool WriteUtf8TextFile(const std::filesystem::path& path, std::string_view content, WinError& err) {
    err.Clear();
    UniqueHandle h(::CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_ALWAYS,
                                 FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!h) {
        err = MakeLastError("CreateFileW(" + WideToUtf8(path.wstring()) + ")", ::GetLastError());
        return false;
    }
    size_t off = 0;
    while (off < content.size()) {
        const DWORD chunk = static_cast<DWORD>(std::min<size_t>(content.size() - off, 1u << 20));
        DWORD written = 0;
        if (!::WriteFile(h.Get(), content.data() + off, chunk, &written, nullptr) || written != chunk) {
            err = MakeLastError("WriteFile(" + WideToUtf8(path.wstring()) + ")", ::GetLastError());
            return false;
        }
        off += written;
    }
    return true;
}

void WriteConsoleUtf8(DWORD stdHandle, std::string_view utf8) {
    HANDLE h = ::GetStdHandle(stdHandle);
    if (h == nullptr || h == INVALID_HANDLE_VALUE) return;
    DWORD mode = 0;
    const auto wide = Utf8ToWide(utf8);
    if (::GetConsoleMode(h, &mode) && wide) {
        size_t off = 0;
        while (off < wide->size()) {
            const DWORD chunk = static_cast<DWORD>(std::min<size_t>(wide->size() - off, 16384));
            DWORD written = 0;
            if (!::WriteConsoleW(h, wide->data() + off, chunk, &written, nullptr) || written == 0) break;
            off += written;
        }
    } else {
        size_t off = 0;
        while (off < utf8.size()) {
            const DWORD chunk = static_cast<DWORD>(std::min<size_t>(utf8.size() - off, 65536));
            DWORD written = 0;
            if (!::WriteFile(h, utf8.data() + off, chunk, &written, nullptr) || written == 0) break;
            off += written;
        }
    }
}

} // namespace spoof::win
