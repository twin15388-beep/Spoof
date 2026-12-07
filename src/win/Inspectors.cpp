#include "Inspectors.hpp"

#include "Privileges.hpp"
#include "RegistryBackend.hpp"
#include "WinHandles.hpp"
#include "spoof/Encoding.hpp"
#include "spoof/Generators.hpp"

#include <nlohmann/json.hpp>

#include <winioctl.h>
#include <cfgmgr32.h>
#include <devguid.h>
#include <dxgi1_2.h>
#include <iphlpapi.h>
#include <objbase.h>
#include <setupapi.h>
#include <wbemidl.h>
#include <winsock2.h>
#include <ws2tcpip.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <map>
#include <set>

namespace spoof::win {

namespace {

using nlohmann::json;

static constexpr wchar_t kNetClassSubkey[] =
    L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}";

// MS Learn RAW_SMBIOS_DATA: 4 BYTEs + DWORD Length, followed immediately by SMBIOSTableData at offset 8.
// In the MSVC SDK, sizeof(RAW_SMBIOS_DATA) includes ANYSIZE_ARRAY padding, so offset (not sizeof) is 8.
struct RawSmbiosWirePrefix {
    uint8_t used20CallingMethod;
    uint8_t majorVersion;
    uint8_t minorVersion;
    uint8_t dmiRevision;
    uint32_t length;
};
static_assert(sizeof(RawSmbiosWirePrefix) == kRawSmbiosHeaderSize);
static_assert(offsetof(RawSmbiosWirePrefix, majorVersion) == 1);
static_assert(offsetof(RawSmbiosWirePrefix, length) == 4);

struct ScopedFindVolume {
    HANDLE h = INVALID_HANDLE_VALUE;
    ~ScopedFindVolume() {
        if (h != INVALID_HANDLE_VALUE) ::FindVolumeClose(h);
    }
};

std::string TrimInquiryString(const char* data, size_t len) {
    std::string s;
    s.reserve(len);
    for (size_t i = 0; i < len; ++i) {
        const unsigned char c = static_cast<unsigned char>(data[i]);
        if (c == 0) break;
        // Inquiry fields are ASCII; replace non-printable bytes with '?'.
        s.push_back((c >= 0x20 && c <= 0x7E) ? static_cast<char>(c) : '?');
    }
    return TrimAscii(s);
}

bool ReadRegDwordU32(const char* subkey, const char* value, std::optional<uint32_t>& out) {
    RegistrySnapshot snap;
    WinError err;
    if (!RegistryBackend::ReadValue("HKLM", subkey, value, snap, err) || !snap.existed || snap.regType != kRegDword) {
        out = std::nullopt;
        return false;
    }
    uint32_t v = static_cast<uint32_t>(snap.rawData[0]) |
                 (static_cast<uint32_t>(snap.rawData[1]) << 8) |
                 (static_cast<uint32_t>(snap.rawData[2]) << 16) |
                 (static_cast<uint32_t>(snap.rawData[3]) << 24);
    out = v;
    return true;
}

std::string LowerDrivePrefix(const std::wstring& root) {
    if (root.size() < 2 || root[1] != L':') return {};
    std::string p = WideToUtf8(root.substr(0, 2));
    return ToLowerAscii(p);
}

json RegistrySnapshotToJson(const RegistrySnapshot& s) {
    json j = json::object();
    j["root"] = s.root;
    j["subkey"] = s.subkey;
    j["value"] = s.valueName;
    j["key_existed"] = s.keyExisted;
    j["existed"] = s.existed;
    if (s.existed) {
        j["reg_type"] = s.regType;
        j["raw_hex"] = HexEncode(s.rawData);
        j["sha256"] = Sha256Hex(s.rawData);
        if (s.regType == kRegSz) {
            const auto text = DecodeRegSz(s.rawData);
            if (text) j["text"] = *text;
        } else if (s.regType == kRegMultiSz) {
            const auto items = DecodeRegMultiSz(s.rawData);
            if (items) j["multi_text"] = *items;
        } else if (s.regType == kRegDword && s.rawData.size() == 4) {
            j["dword"] = static_cast<uint32_t>(s.rawData[0]) |
                         (static_cast<uint32_t>(s.rawData[1]) << 8) |
                         (static_cast<uint32_t>(s.rawData[2]) << 16) |
                         (static_cast<uint32_t>(s.rawData[3]) << 24);
        }
    }
    return j;
}

// Executes a read-only WQL query in an already-initialized COM apartment and serializes primitive
// CIM types. Max 512 result rows and 256 KiB per property; failures are surfaced in `error`.
json RunWmiQuery(const wchar_t* wmiNamespace, const wchar_t* wql, std::string& error) {
    error.clear();
    json rows = json::array();

    ComPtr<IWbemLocator> locator;
    HRESULT hr = ::CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER,
                                    IID_IWbemLocator, locator.PutVoid());
    if (FAILED(hr)) {
        error = MakeHresult("CoCreateInstance(CLSID_WbemLocator)", hr).Describe();
        return rows;
    }

    ComPtr<IWbemServices> services;
    BSTR ns = ::SysAllocString(wmiNamespace);
    if (ns == nullptr) {
        error = "SysAllocString(namespace) failed";
        return rows;
    }
    hr = locator->ConnectServer(ns, nullptr, nullptr, nullptr, 0, nullptr, nullptr, services.Put());
    ::SysFreeString(ns);
    if (FAILED(hr)) {
        error = MakeHresult("IWbemLocator::ConnectServer", hr).Describe();
        return rows;
    }

    hr = ::CoSetProxyBlanket(services.Get(), RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr,
                             RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);
    if (FAILED(hr)) {
        error = MakeHresult("CoSetProxyBlanket", hr).Describe();
        return rows;
    }

    BSTR lang = ::SysAllocString(L"WQL");
    BSTR query = ::SysAllocString(wql);
    ComPtr<IEnumWbemClassObject> enumerator;
    if (lang != nullptr && query != nullptr) {
        hr = services->ExecQuery(lang, query, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
                                 nullptr, enumerator.Put());
    } else {
        hr = E_OUTOFMEMORY;
    }
    if (lang) ::SysFreeString(lang);
    if (query) ::SysFreeString(query);
    if (FAILED(hr)) {
        error = MakeHresult("IWbemServices::ExecQuery", hr).Describe();
        return rows;
    }

    const auto enumDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
    for (size_t rowIdx = 0; rowIdx < 512; ++rowIdx) {
        ComPtr<IWbemClassObject> obj;
        ULONG returned = 0;
        // Dynamic providers (notably fvewmi Win32_EncryptableVolume probing each volume) can exceed a single
        // 2s Next() slice. WBEM_S_TIMEDOUT (0x00040004) has SUCCEEDED()==true with returned==0; treating it as
        // end-of-enumeration silently truncated rows. Retry within a bounded 15s budget, else fail explicitly.
        for (;;) {
            hr = enumerator->Next(2000, 1, obj.Put(), &returned);
            if (hr != WBEM_S_TIMEDOUT || returned != 0) break;
            if (std::chrono::steady_clock::now() >= enumDeadline) {
                error = "IEnumWbemClassObject::Next timed out after 15s (results incomplete; treated as error)";
                return rows;
            }
        }
        if (hr == WBEM_S_FALSE) {
            break;
        }
        if (FAILED(hr)) {
            error = MakeHresult("IEnumWbemClassObject::Next", hr).Describe();
            break;
        }
        if (returned == 0) {
            break;
        }
        json row = json::object();
        if (FAILED(obj->BeginEnumeration(WBEM_FLAG_NONSYSTEM_ONLY))) {
            continue;
        }
        for (size_t propIdx = 0; propIdx < 128; ++propIdx) {
            BSTR propName = nullptr;
            VariantGuard val;
            CIMTYPE cimType = CIM_EMPTY;
            LONG flavor = 0;
            hr = obj->Next(0, &propName, val.Put(), &cimType, &flavor);
            if (hr == WBEM_S_NO_MORE_DATA) break;
            if (FAILED(hr) || propName == nullptr) {
                if (propName) ::SysFreeString(propName);
                break;
            }
            const std::string key = WideToUtf8(propName);
            ::SysFreeString(propName);
            const VARIANT& v = val.Get();
            if ((v.vt & VT_ARRAY) != 0) {
                if ((v.vt & VT_TYPEMASK) == VT_UI1 && v.parray != nullptr &&
                    ::SafeArrayGetDim(v.parray) == 1) {
                    LONG lo = 0, hi = -1;
                    if (SUCCEEDED(::SafeArrayGetLBound(v.parray, 1, &lo)) &&
                        SUCCEEDED(::SafeArrayGetUBound(v.parray, 1, &hi)) && hi >= lo &&
                        static_cast<int64_t>(hi) - lo + 1 <= 262144) {
                        const size_t count = static_cast<size_t>(hi - lo + 1);
                        std::vector<uint8_t> bytes(count);
                        void* data = nullptr;
                        if (SUCCEEDED(::SafeArrayAccessData(v.parray, &data))) {
                            std::memcpy(bytes.data(), data, count);
                            ::SafeArrayUnaccessData(v.parray);
                            row[key] = json{{"type", "uint16_array_hex"}, {"hex", HexEncode(bytes)}};
                        }
                    }
                } else {
                    row[key] = json{{"type", "array"}, {"vt", v.vt}};
                }
            } else {
                switch (v.vt) {
                case VT_EMPTY:
                case VT_NULL:
                    row[key] = nullptr;
                    break;
                case VT_BSTR:
                    row[key] = v.bstrVal ? WideToUtf8(v.bstrVal) : std::string{};
                    break;
                case VT_I2:
                    row[key] = v.iVal;
                    break;
                case VT_I4:
                    row[key] = v.lVal;
                    break;
                case VT_UI1:
                    row[key] = v.bVal;
                    break;
                case VT_UI2:
                    row[key] = v.uiVal;
                    break;
                case VT_UI4:
                    row[key] = v.ulVal;
                    break;
                case VT_BOOL:
                    row[key] = (v.boolVal == VARIANT_TRUE);
                    break;
                case VT_I8:
                    row[key] = std::to_string(v.llVal);
                    break;
                case VT_UI8:
                    row[key] = std::to_string(v.ullVal);
                    break;
                default:
                    row[key] = json{{"type", "other"}, {"vt", v.vt}};
                    break;
                }
            }
        }
        obj->EndEnumeration();
        rows.push_back(std::move(row));
    }
    return rows;
}

json QuerySingleWmiRow(const wchar_t* ns, const wchar_t* wql, std::string& error) {
    const json rows = RunWmiQuery(ns, wql, error);
    if (!rows.empty()) {
        return rows[0];
    }
    return json::object();
}

std::string StorageBusName(uint32_t bus) {
    switch (bus) {
    case 6: return "FibreChannel";
    case 7: return "USB";
    case 8: return "RAID";
    case 10: return "SAS";
    case 11: return "SATA";
    case 14: return "Virtual(VHD)";
    case 15: return "FileBackedVirtual(VHD/VHDX)";
    case 16: return "StorageSpaces";
    case 17: return "NVMe";
    default: return "type=" + std::to_string(bus);
    }
}

// Read-only topology summary used when BitLocker WMI omits a volume so the refusal states concrete facts.
std::string DescribeVolumeTopology(const VolumeInspection& vi) {
    const std::string devUpper = ToUpperAscii(vi.deviceName);
    const bool harddiskDev = devUpper.rfind("\\DEVICE\\HARDDISKVOLUME", 0) == 0;
    std::string s = harddiskDev && vi.diskNumbers.size() == 1 ? "single-disk"
                    : vi.diskNumbers.size() > 1                 ? "multi-disk"
                    : !harddiskDev                              ? "non-HarddiskVolume-device"
                    : vi.diskNumbers.empty()                    ? "no-disk-extents"
                                                                : "basic-layout";
    s += "; dev=" + (vi.deviceName.empty() ? std::string("<unknown>") : vi.deviceName) + "; disks=[";
    for (size_t i = 0; i < vi.diskNumbers.size(); ++i) {
        if (i) s += ",";
        s += std::to_string(vi.diskNumbers[i]);
    }
    s += "]; bus=" + (vi.storageBusType ? StorageBusName(*vi.storageBusType) : std::string("<unread>"));
    return s;
}

bool IsFveDriverPresent() {
    UniqueScHandle scm(::OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
    if (!scm) return false;
    UniqueScHandle svc(::OpenServiceW(scm.Get(), L"fvevol", SERVICE_QUERY_STATUS));
    return static_cast<bool>(svc);
}

std::wstring StripTrailingBackslash(std::wstring s) {
    if (!s.empty() && s.back() == L'\\') s.pop_back();
    return s;
}

std::wstring GuidVolumeToDosUnc(const std::wstring& volumeGuidPath) {
    // "\\?\Volume{GUID}\" -> "\\.\Volume{GUID}" (no trailing backslash for raw handle open).
    std::wstring s = volumeGuidPath;
    if (s.rfind(L"\\\\?\\", 0) == 0) {
        s.replace(0, 4, L"\\\\.\\");
    }
    return StripTrailingBackslash(s);
}

void ReadVolumeBootSector(const std::wstring& rawPath, VolumeSnapshot& snap,
                          std::optional<BootSectorInfo>& info) {
    UniqueHandle h(::CreateFileW(rawPath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                 nullptr, OPEN_EXISTING, 0, nullptr));
    if (!h) {
        return;
    }
    std::vector<uint8_t> first(512, 0);
    DWORD got = 0;
    if (!::ReadFile(h.Get(), first.data(), 512, &got, nullptr) || got != 512) {
        return;
    }
    auto parsed = ParseBootSector(first);
    if (!parsed) {
        return;
    }
    if (parsed->bytesPerSector > first.size()) {
        first.resize(parsed->bytesPerSector, 0);
        LARGE_INTEGER zero{};
        if (!::SetFilePointerEx(h.Get(), zero, nullptr, FILE_BEGIN)) {
            return;
        }
        got = 0;
        if (!::ReadFile(h.Get(), first.data(), static_cast<DWORD>(first.size()), &got, nullptr) ||
            got != first.size()) {
            return;
        }
        parsed = ParseBootSector(first);
        if (!parsed) {
            return;
        }
    }
    first.resize(parsed->bytesPerSector);
    snap.serial32 = parsed->serial32; // VBR low 32 bits are ground truth for exact-sector restore validation
    snap.bytesPerSector = parsed->bytesPerSector;
    snap.bootSector = std::move(first);
    snap.bootSectorCaptured = true;
    snap.serial64 = parsed->serial64;
    info = parsed;
}

} // namespace

HostPlatformInfo InspectHostPlatform() {
    HostPlatformInfo info;
    info.elevated = IsProcessElevated();
    QueryDomainMembership(info.domainJoined, info.domainName);

    wchar_t nameBuf[256]{};
    DWORD nameLen = static_cast<DWORD>(std::size(nameBuf));
    if (::GetComputerNameExW(ComputerNamePhysicalDnsHostname, nameBuf, &nameLen) && nameLen < std::size(nameBuf)) {
        info.computerName = WideToUtf8(std::wstring_view(nameBuf, nameLen));
    }

    // RtlGetVersion (documented in WDK wdm.h) reports true version regardless of app compatibility shims.
    using RtlGetVersionFn = LONG(WINAPI*)(PRTL_OSVERSIONINFOW);
    const HMODULE ntdll = ::GetModuleHandleW(L"ntdll.dll");
    const FARPROC proc = ntdll ? ::GetProcAddress(ntdll, "RtlGetVersion") : nullptr;
    RtlGetVersionFn rtlGetVersion = nullptr;
    static_assert(sizeof(rtlGetVersion) == sizeof(proc));
    if (proc != nullptr) {
        std::memcpy(&rtlGetVersion, &proc, sizeof(proc));
    }
    if (rtlGetVersion != nullptr) {
        RTL_OSVERSIONINFOW vi{};
        vi.dwOSVersionInfoSize = sizeof(vi);
        if (rtlGetVersion(&vi) == 0) { // STATUS_SUCCESS == 0
            info.osMajor = vi.dwMajorVersion;
            info.osMinor = vi.dwMinorVersion;
            info.osBuild = vi.dwBuildNumber;
        }
    }
    std::optional<uint32_t> ubr;
    if (ReadRegDwordU32("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "UBR", ubr)) {
        info.osUbr = ubr;
    } else {
        info.osUbr = std::nullopt;
    }

    // GetFirmwareType (MS Learn, kernel32, Win8+) reliably distinguishes UEFI vs Legacy BIOS without privileges.
    FIRMWARE_TYPE fwType = FirmwareTypeUnknown;
    const bool fwKnown = (::GetFirmwareType(&fwType) != FALSE);
    if (fwKnown) {
        info.uefiMode = (fwType == FirmwareTypeUefi);
    }

    // UEFI global variable namespace GUID (UEFI Specification 2.x): 8BE4DF61-93CA-11D2-AA0D-00E098032B8C.
    // Reading NVRAM variables requires SE_SYSTEM_ENVIRONMENT_NAME even for elevated Administrators.
    static constexpr wchar_t kEfiGlobalGuid[] = L"{8be4df61-93ca-11d2-aa0d-00e098032b8c}";
    {
        ScopedPrivilege sysEnv(SE_SYSTEM_ENVIRONMENT_NAME);
        uint8_t secureBoot = 0;
        DWORD attr = 0;
        ::SetLastError(ERROR_SUCCESS);
        const DWORD got = ::GetFirmwareEnvironmentVariableExW(L"SecureBoot", kEfiGlobalGuid, &secureBoot,
                                                              sizeof(secureBoot), &attr);
        if (got == sizeof(secureBoot)) {
            info.uefiMode = true;
            info.secureBootKnown = true;
            info.secureBootEnabled = (secureBoot != 0);
        } else {
            const DWORD code = ::GetLastError();
            if (!fwKnown && code == ERROR_INVALID_FUNCTION) {
                info.uefiMode = false; // Legacy BIOS / CSM: firmware variables unsupported by OS
            }
        }
    }

    if (!info.uefiMode) {
        info.platformNote = "Legacy BIOS / CSM boot: UEFI variable inspection unavailable; kernel-only items remain unsupported.";
    } else if (info.secureBootKnown && info.secureBootEnabled) {
        info.platformNote = "UEFI + Secure Boot enabled: unsigned/filterless kernel ID spoofing is blocked; user-mode items only.";
    } else if (info.secureBootKnown) {
        info.platformNote = "UEFI boot with Secure Boot disabled: kernel track is still out of scope for this build.";
    } else {
        info.platformNote = info.elevated
            ? "UEFI boot: SecureBoot NVRAM variable unreadable (restricted by firmware/policy); user-mode items only."
            : "UEFI state unknown without elevation; run as Administrator for full inspection.";
    }
    return info;
}

std::optional<std::vector<AdapterInspection>> InspectNetworkAdapters(WinError& err) {
    err.Clear();
    ULONG flags = GAA_FLAG_INCLUDE_PREFIX;
    ULONG bufLen = 16384;
    std::vector<uint8_t> buffer(bufLen);
    ULONG ret = ::GetAdaptersAddresses(AF_UNSPEC, flags, nullptr,
                                       reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buffer.data()), &bufLen);
    if (ret == ERROR_BUFFER_OVERFLOW) {
        if (bufLen > 1024u * 1024u) {
            err = MakeLastError("GetAdaptersAddresses buffer > 1 MiB", ERROR_NOT_SUPPORTED);
            return std::nullopt;
        }
        buffer.resize(bufLen);
        ret = ::GetAdaptersAddresses(AF_UNSPEC, flags, nullptr,
                                     reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buffer.data()), &bufLen);
    }
    if (ret != NO_ERROR) {
        err = MakeLastError("GetAdaptersAddresses", ret);
        return std::nullopt;
    }

    std::vector<AdapterInspection> adapters;
    size_t count = 0;
    for (auto* aa = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buffer.data()); aa != nullptr; aa = aa->Next) {
        if (++count > 512) {
            err = MakeLastError("more than 512 network adapters", ERROR_NOT_SUPPORTED);
            return std::nullopt;
        }
        if (aa->PhysicalAddressLength != 6) {
            continue;
        }
        if (aa->IfType == IF_TYPE_SOFTWARE_LOOPBACK || aa->IfType == IF_TYPE_TUNNEL) {
            continue;
        }

        AdapterInspection a;
        a.netCfgInstanceId = aa->AdapterName ? std::string(aa->AdapterName) : std::string{};
        a.friendlyName = WideToUtf8(aa->FriendlyName ? aa->FriendlyName : L"");
        a.driverDesc = WideToUtf8(aa->Description ? aa->Description : L"");
        a.ifType = aa->IfType;
        a.ifIndex = aa->IfIndex;
        a.ifLuid = aa->Luid.Value;
        a.isUp = (aa->OperStatus == IfOperStatusUp);
        std::memcpy(a.activeMac.data(), aa->PhysicalAddress, 6);

        adapters.push_back(std::move(a));
    }

    const auto guidKey = [](std::string_view s) {
        std::string t = ToUpperAscii(TrimAscii(s));
        if (t.size() >= 2 && t.front() == '{' && t.back() == '}') {
            t = t.substr(1, t.size() - 2);
        }
        return t;
    };

    // Primary/fallback map NetCfgInstanceId -> full HKLM NET class subkey directly from the 64-bit registry.
    // Bug fixed: DIREG_DRV already opens Class\{4d36e972...}\00xx, which has NetCfgInstanceId / DriverDesc
    // but NOT a 'Driver' value (that value lives in Enum and is exposed via SPDRP_DRIVER). Reading 'Driver'
    // from DIREG_DRV failed with ERROR_FILE_NOT_FOUND and skipped every physical NIC (e.g. Realtek 2.5GbE).
    std::map<std::string, std::string> classByGuid;
    {
        WinError enumErr;
        const std::string netBase = WideToUtf8(kNetClassSubkey);
        if (const auto names = RegistryBackend::EnumerateSubkeys("HKLM", netBase, enumErr)) {
            size_t scanned = 0;
            for (const auto& name : *names) {
                if (++scanned > 2048) break;
                if (name.empty() || name.size() > 8 ||
                    name.find_first_not_of("0123456789") != std::string::npos) continue;
                const std::string cls = netBase + "\\" + name;
                RegistrySnapshot idSnap;
                WinError idErr;
                if (!RegistryBackend::ReadValue("HKLM", cls, "NetCfgInstanceId", idSnap, idErr) ||
                    !idSnap.existed || idSnap.regType != kRegSz) {
                    continue;
                }
                if (const auto txt = DecodeRegSz(idSnap.rawData)) {
                    const std::string key = guidKey(*txt);
                    if (key.size() == 36) classByGuid.emplace(key, cls);
                }
            }
        }
    }

    // Map NetCfgInstanceId -> PNP DeviceInstanceId (and SPDRP_DRIVER fast path) via SetupAPI on GUID_DEVCLASS_NET.
    UniqueHDevInfo devs(::SetupDiGetClassDevsW(&GUID_DEVCLASS_NET, nullptr, nullptr, DIGCF_PRESENT));
    if (devs) {
        for (DWORD idx = 0; idx < 512; ++idx) {
            SP_DEVINFO_DATA did{};
            did.cbSize = sizeof(did);
            if (!::SetupDiEnumDeviceInfo(devs.Get(), idx, &did)) {
                break;
            }
            wchar_t instId[512]{};
            if (!::SetupDiGetDeviceInstanceIdW(devs.Get(), &did, instId, static_cast<DWORD>(std::size(instId)), nullptr)) {
                continue;
            }
            std::string clsFromProp;
            wchar_t driverProp[256]{};
            DWORD propType = 0;
            DWORD required = 0;
            if (::SetupDiGetDeviceRegistryPropertyW(
                    devs.Get(), &did, SPDRP_DRIVER, &propType,
                    reinterpret_cast<PBYTE>(driverProp), sizeof(driverProp) - sizeof(wchar_t), &required) &&
                propType == REG_SZ) {
                const std::wstring wp(driverProp);
                const auto slash = wp.find_last_of(L'\\');
                if (slash != std::wstring::npos) {
                    const std::wstring base = wp.substr(0, slash);
                    const std::wstring leaf = wp.substr(slash + 1);
                    if (_wcsicmp(base.c_str(), L"{4d36e972-e325-11ce-bfc1-08002be10318}") == 0 &&
                        !leaf.empty() && leaf.size() <= 8 &&
                        leaf.find_first_not_of(L"0123456789") == std::wstring::npos) {
                        clsFromProp = WideToUtf8(kNetClassSubkey) + "\\" + WideToUtf8(leaf);
                    }
                }
            }

            std::string key;
            UniqueHKey drvKey(::SetupDiOpenDevRegKey(devs.Get(), &did, DICS_FLAG_GLOBAL, 0, DIREG_DRV,
                                                     KEY_QUERY_VALUE));
            if (drvKey) {
                wchar_t guidBuf[128]{};
                DWORD guidBytes = sizeof(guidBuf);
                DWORD type = REG_SZ;
                if (::RegQueryValueExW(drvKey.Get(), L"NetCfgInstanceId", nullptr, &type,
                                       reinterpret_cast<LPBYTE>(guidBuf), &guidBytes) == ERROR_SUCCESS &&
                    type == REG_SZ) {
                    key = guidKey(WideToUtf8(guidBuf));
                }
            }
            if (key.size() != 36 && !clsFromProp.empty()) {
                RegistrySnapshot idSnap;
                WinError idErr;
                if (RegistryBackend::ReadValue("HKLM", clsFromProp, "NetCfgInstanceId", idSnap, idErr) &&
                    idSnap.existed && idSnap.regType == kRegSz) {
                    if (const auto txt = DecodeRegSz(idSnap.rawData)) key = guidKey(*txt);
                }
            }
            if (key.size() != 36) continue;
            for (auto& a : adapters) {
                if (guidKey(a.netCfgInstanceId) == key) {
                    a.deviceInstanceId = WideToUtf8(instId);
                    if (!clsFromProp.empty()) a.classSubkey = clsFromProp;
                    break;
                }
            }
        }
    }

    for (auto& a : adapters) {
        if (a.classSubkey.empty()) {
            if (const auto it = classByGuid.find(guidKey(a.netCfgInstanceId)); it != classByGuid.end()) {
                a.classSubkey = it->second;
            }
        }
        if (!a.classSubkey.empty()) {
            WinError readErr;
            RegistryBackend::ReadValue("HKLM", a.classSubkey, "NetworkAddress", a.networkAddressValue, readErr);
            if (a.networkAddressValue.existed && a.networkAddressValue.regType == kRegSz) {
                if (const auto txt = DecodeRegSz(a.networkAddressValue.rawData)) {
                    a.configuredOverride = ParseMacAddress(*txt);
                }
            }
        }
        // Documented heuristic: Ethernet (6) / IEEE 802.11 (71) with resolved NET class + PNP ID that is
        // not ROOT\ / SW\ software enumeration (WAN Miniport, virtual switches, VPN filters).
        const std::string instUpper = ToUpperAscii(a.deviceInstanceId);
        const bool swRoot = instUpper.empty() || instUpper.rfind("ROOT\\", 0) == 0 || instUpper.rfind("SW\\", 0) == 0;
        a.looksPhysical = (a.ifType == IF_TYPE_ETHERNET_CSMACD || a.ifType == IF_TYPE_IEEE80211) &&
                          !a.classSubkey.empty() && !swRoot;
    }
    return adapters;
}

std::vector<VolumeInspection> InspectVolumes(std::vector<std::string>& warnings) {
    std::vector<VolumeInspection> out;

    // 1. Protected roots: Windows directory (boot/OS volume), paging files, ESP GPT attribute.
    wchar_t winDir[MAX_PATH + 1]{};
    std::string systemDrive;
    if (::GetWindowsDirectoryW(winDir, static_cast<UINT>(std::size(winDir))) > 0) {
        systemDrive = LowerDrivePrefix(winDir);
    }
    std::set<std::string> pageFileDrives;
    RegistrySnapshot pf;
    WinError pfErr;
    if (RegistryBackend::ReadValue("HKLM", "SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management",
                                   "PagingFiles", pf, pfErr) && pf.existed && pf.regType == kRegMultiSz) {
        if (const auto entries = DecodeRegMultiSz(pf.rawData)) {
            for (const auto& e : *entries) {
                if (e.size() >= 3 && e[1] == ':') {
                    pageFileDrives.insert(ToLowerAscii(e.substr(0, 2)));
                }
            }
        }
    }

    // 2. BitLocker protection status per drive (WMI Win32_EncryptableVolume). Unknown => block mutation.
    struct BitLockerWmiState {
        uint32_t protectionStatus = 2;
        std::optional<uint32_t> encryptionMethod;
        std::optional<uint32_t> conversionStatus;
    };
    const auto normDriveKey = [](std::string s) -> std::string {
        s = ToLowerAscii(TrimAscii(s));
        if (s.size() >= 1 && s[0] >= 'a' && s[0] <= 'z') {
            if (s.size() >= 2 && s[1] == ':') return s.substr(0, 2);
            return s.substr(0, 1) + ":";
        }
        return {};
    };
    const auto normDeviceKey = [](std::string s) -> std::string {
        s = ToLowerAscii(TrimAscii(s));
        while (!s.empty() && s.back() == '\\') s.pop_back();
        return s;
    };
    const auto optU32Field = [](const json& r, const char* key) -> std::optional<uint32_t> {
        if (r.contains(key) && r[key].is_number_integer()) {
            return static_cast<uint32_t>(r[key].get<int64_t>());
        }
        return std::nullopt;
    };

    const bool fvePresent = IsFveDriverPresent();
    std::map<std::string, BitLockerWmiState> stateByDrive;
    std::map<std::string, BitLockerWmiState> stateByDeviceId;
    bool bitlockerKnownGlobally = false;
    size_t bitlockerRowCount = 0;
    if (fvePresent) {
        ComApartmentGuard com(false);
        if (com.Ok()) {
            std::string wmiErr;
            const json rows = RunWmiQuery(
                L"ROOT\\CIMV2\\Security\\MicrosoftVolumeEncryption",
                L"SELECT DriveLetter, DeviceID, ProtectionStatus, EncryptionMethod, ConversionStatus "
                L"FROM Win32_EncryptableVolume",
                wmiErr);
            if (wmiErr.empty()) {
                bitlockerKnownGlobally = true;
                bitlockerRowCount = rows.size();
                for (const auto& r : rows) {
                    const auto prot = optU32Field(r, "ProtectionStatus");
                    if (!prot) continue;
                    BitLockerWmiState st;
                    st.protectionStatus = *prot;
                    st.encryptionMethod = optU32Field(r, "EncryptionMethod");
                    st.conversionStatus = optU32Field(r, "ConversionStatus");
                    if (r.contains("DriveLetter") && r["DriveLetter"].is_string()) {
                        const std::string dl = normDriveKey(r["DriveLetter"].get<std::string>());
                        if (!dl.empty()) stateByDrive[dl] = st;
                    }
                    if (r.contains("DeviceID") && r["DeviceID"].is_string()) {
                        const std::string dev = normDeviceKey(r["DeviceID"].get<std::string>());
                        if (!dev.empty()) stateByDeviceId[dev] = st;
                    }
                }
            } else {
                warnings.push_back("BitLocker WMI query failed (treating all volumes as unknown/locked): " + wmiErr);
            }
        } else {
            warnings.push_back("COM init failed for BitLocker inspection");
        }
    }

    // 3. Enumerate all mounted volumes and their DOS mount paths.
    wchar_t guidName[128]{};
    ScopedFindVolume find;
    find.h = ::FindFirstVolumeW(guidName, static_cast<DWORD>(std::size(guidName)));
    if (find.h == INVALID_HANDLE_VALUE) {
        warnings.push_back("FindFirstVolumeW failed: " + MakeLastError("FindFirstVolumeW").Describe());
        return out;
    }
    size_t volumeCount = 0;
    do {
        if (++volumeCount > 256) {
            warnings.push_back("volume enumeration stopped at 256-volume bound");
            break;
        }
        const size_t guidLen = std::wcslen(guidName);
        if (guidLen == 0 || guidLen >= std::size(guidName)) continue;
        std::wstring volGuidPath(guidName, guidLen);

        std::vector<std::wstring> mountPaths;
        DWORD pathChars = 0;
        ::GetVolumePathNamesForVolumeNameW(guidName, nullptr, 0, &pathChars);
        if (pathChars > 0 && pathChars <= 65536) {
            std::vector<wchar_t> pathsBuf(static_cast<size_t>(pathChars) + 2, L'\0');
            if (::GetVolumePathNamesForVolumeNameW(guidName, pathsBuf.data(),
                                                   static_cast<DWORD>(pathsBuf.size()), &pathChars)) {
                for (const wchar_t* p = pathsBuf.data(); *p != L'\0'; p += std::wcslen(p) + 1) {
                    mountPaths.emplace_back(p);
                }
            }
        }

        std::wstring rootPath;
        for (const auto& mp : mountPaths) {
            if (mp.size() == 3 && mp[1] == L':' && mp[2] == L'\\') {
                rootPath = mp;
                break;
            }
        }
        if (rootPath.empty() && !mountPaths.empty()) {
            rootPath = mountPaths.front();
        }
        const UINT driveType = rootPath.empty() ? DRIVE_NO_ROOT_DIR : ::GetDriveTypeW(rootPath.c_str());
        const bool fixedLike = (driveType == DRIVE_FIXED || driveType == DRIVE_REMOVABLE || driveType == DRIVE_RAMDISK);
        if (!fixedLike) {
            continue;
        }

        VolumeInspection vi;
        vi.snapshot.rootPath = WideToUtf8(rootPath);
        vi.snapshot.volumeGuidPath = WideToUtf8(volGuidPath);

        wchar_t label[261]{};
        wchar_t fsName[64]{};
        DWORD serial = 0;
        DWORD maxComp = 0;
        DWORD fsFlags = 0;
        if (::GetVolumeInformationW(rootPath.empty() ? volGuidPath.c_str() : rootPath.c_str(),
                                    label, static_cast<DWORD>(std::size(label)), &serial,
                                    &maxComp, &fsFlags, fsName, static_cast<DWORD>(std::size(fsName)))) {
            vi.snapshot.serial32 = serial;
            vi.snapshot.fileSystem = WideToUtf8(fsName);
            vi.volumeLabel = WideToUtf8(label);
        } else {
            vi.support = SupportStatus::Unverified;
            vi.blockReason = "GetVolumeInformationW failed: " + MakeLastError("GetVolumeInformationW").Describe();
            out.push_back(std::move(vi));
            continue;
        }

        if (!rootPath.empty()) {
            const std::string driveLower = ToLowerAscii(vi.snapshot.rootPath.substr(0, 2));
            vi.snapshot.isSystemVolume = (!systemDrive.empty() && driveLower == systemDrive);
            vi.snapshot.hasPageFile = pageFileDrives.contains(driveLower);
            if (fvePresent && bitlockerKnownGlobally) {
                const std::string devKey = normDeviceKey(WideToUtf8(volGuidPath));
                const BitLockerWmiState* st = nullptr;
                if (const auto it = stateByDrive.find(normDriveKey(driveLower)); it != stateByDrive.end()) {
                    st = &it->second;
                } else if (const auto it = stateByDeviceId.find(devKey); it != stateByDeviceId.end()) {
                    st = &it->second;
                }
                if (st != nullptr) {
                    vi.bitLockerListedByProvider = true;
                    vi.bitLockerProtectionStatus = st->protectionStatus;
                    // ProtectionStatus: 0=Off, 1=On, 2=Unknown. Suspended / in-progress encryption can report
                    // ProtectionStatus=0 while EncryptionMethod!=0 or ConversionStatus!=0 (not FullyDecrypted):
                    // those still contain encrypted sectors and must keep raw VBR writes blocked.
                    const bool encryptedOrConverting =
                        (st->encryptionMethod && *st->encryptionMethod != 0) ||
                        (st->conversionStatus && *st->conversionStatus != 0);
                    if (st->protectionStatus == 1 || encryptedOrConverting) {
                        vi.snapshot.bitLockerStatusKnown = true;
                        vi.snapshot.bitLockerProtected = true;
                    } else if (st->protectionStatus == 0) {
                        vi.snapshot.bitLockerStatusKnown = true;
                        vi.snapshot.bitLockerProtected = false;
                    } else {
                        vi.snapshot.bitLockerStatusKnown = false;
                        vi.snapshot.bitLockerProtected = true;
                    }
                } else {
                    vi.snapshot.bitLockerStatusKnown = false;
                    vi.snapshot.bitLockerProtected = false;
                }
            } else if (fvePresent) {
                vi.snapshot.bitLockerStatusKnown = false;
            } else {
                vi.snapshot.bitLockerStatusKnown = true;
                vi.snapshot.bitLockerProtected = false;
            }
        } else {
            vi.snapshot.bitLockerStatusKnown = false;
        }

        // QueryDosDevice gives \Device\HarddiskVolumeN even for volumes mounted only in folders.
        if (rootPath.size() == 3) {
            wchar_t dos[3] = {rootPath[0], rootPath[1], L'\0'};
            wchar_t dev[512]{};
            if (::QueryDosDeviceW(dos, dev, static_cast<DWORD>(std::size(dev))) > 0) {
                vi.deviceName = WideToUtf8(dev);
            }
        }

        // GPT attributes: GPT_ATTRIBUTE_PLATFORM_REQUIRED (0x1) marks EFI System Partition / MSR.
        const std::wstring rawPath = GuidVolumeToDosUnc(volGuidPath);
        {
            UniqueHandle hRaw(::CreateFileW(rawPath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                            nullptr, OPEN_EXISTING, 0, nullptr));
            if (hRaw) {
                VOLUME_GET_GPT_ATTRIBUTES_INFORMATION gpt{};
                DWORD retBytes = 0;
                if (::DeviceIoControl(hRaw.Get(), IOCTL_VOLUME_GET_GPT_ATTRIBUTES, nullptr, 0, &gpt, sizeof(gpt),
                                      &retBytes, nullptr) &&
                    (gpt.GptAttributes & GPT_ATTRIBUTE_PLATFORM_REQUIRED) != 0) {
                    vi.snapshot.isBootVolume = true;
                }
                std::vector<uint8_t> extBuf(sizeof(VOLUME_DISK_EXTENTS) + 16 * sizeof(DISK_EXTENT), 0);
                retBytes = 0;
                if (::DeviceIoControl(hRaw.Get(), IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, nullptr, 0,
                                      extBuf.data(), static_cast<DWORD>(extBuf.size()), &retBytes, nullptr) &&
                    retBytes >= sizeof(VOLUME_DISK_EXTENTS)) {
                    const auto* extents = reinterpret_cast<const VOLUME_DISK_EXTENTS*>(extBuf.data());
                    const DWORD n = std::min<DWORD>(extents->NumberOfDiskExtents, 16);
                    for (DWORD i = 0; i < n; ++i) {
                        vi.diskNumbers.push_back(extents->Extents[i].DiskNumber);
                    }
                }
                alignas(STORAGE_PROPERTY_QUERY) uint8_t queryBuf[sizeof(STORAGE_PROPERTY_QUERY)]{};
                auto* q = reinterpret_cast<STORAGE_PROPERTY_QUERY*>(queryBuf);
                q->PropertyId = StorageDeviceProperty;
                q->QueryType = PropertyStandardQuery;
                STORAGE_DESCRIPTOR_HEADER hdr{};
                retBytes = 0;
                if (::DeviceIoControl(hRaw.Get(), IOCTL_STORAGE_QUERY_PROPERTY, q, sizeof(STORAGE_PROPERTY_QUERY),
                                      &hdr, sizeof(hdr), &retBytes, nullptr) &&
                    hdr.Size >= sizeof(STORAGE_DEVICE_DESCRIPTOR) && hdr.Size <= 65536) {
                    std::vector<uint8_t> descBuf(hdr.Size, 0);
                    retBytes = 0;
                    if (::DeviceIoControl(hRaw.Get(), IOCTL_STORAGE_QUERY_PROPERTY, q,
                                          sizeof(STORAGE_PROPERTY_QUERY), descBuf.data(), hdr.Size,
                                          &retBytes, nullptr) &&
                        retBytes >= sizeof(STORAGE_DEVICE_DESCRIPTOR)) {
                        STORAGE_DEVICE_DESCRIPTOR desc{};
                        std::memcpy(&desc, descBuf.data(), sizeof(desc));
                        vi.storageBusType = static_cast<uint32_t>(desc.BusType);
                    }
                }
            }
        }

        ReadVolumeBootSector(rawPath, vi.snapshot, vi.bootInfo);
        if (vi.bootInfo && vi.bootInfo->serial32 != vi.snapshot.serial32) {
            // NTFS 64-bit serial's low 32 bits normally match VSN; mismatch signals unreadable/stale view.
            warnings.push_back(vi.snapshot.rootPath + ": VBR low serial (" +
                               FormatVolumeSerial32(vi.bootInfo->serial32) + ") != GetVolumeInformationW (" +
                               FormatVolumeSerial32(vi.snapshot.serial32) + ")");
        }

        // Support classification for serial mutation.
        if (vi.snapshot.isSystemVolume || vi.snapshot.isBootVolume) {
            vi.support = SupportStatus::BlockedOnlineSystemVolume;
            vi.blockReason = "system/boot/ESP volume: FSCTL_LOCK_VOLUME fails online and changing VSN risks boot/activation state";
        } else if (vi.snapshot.hasPageFile) {
            vi.support = SupportStatus::BlockedOnlineSystemVolume;
            vi.blockReason = "hosts a paging file; volume cannot be locked while Windows is running";
        } else if (!vi.snapshot.bitLockerStatusKnown || vi.snapshot.bitLockerProtected) {
            vi.support = SupportStatus::NotSupportedOnPlatform;
            if (vi.snapshot.bitLockerProtected) {
                vi.blockReason = "BitLocker / device encryption active, suspended or conversion in progress: refuse raw VBR writes";
            } else if (bitlockerKnownGlobally && !vi.bitLockerListedByProvider) {
                vi.blockReason = "volume not listed by Win32_EncryptableVolume (" +
                                 std::to_string(bitlockerRowCount) +
                                 " WMI rows; virtual/third-party-encrypted volume type or provider omission): "
                                 "refusing raw VBR write [" +
                                 DescribeVolumeTopology(vi) + "]";
            } else {
                vi.blockReason = "BitLocker protection state unknown (fvevol present but WMI unreadable): refusing raw VBR write";
            }
        } else if (!vi.snapshot.bootSectorCaptured || !vi.bootInfo) {
            vi.support = SupportStatus::NotSupportedOnPlatform;
            vi.blockReason = "unrecognised or unreadable NTFS/FAT/exFAT boot sector (RAW/ReFS/other FS excluded)";
        } else {
            vi.support = SupportStatus::Supported;
        }

        out.push_back(std::move(vi));
    } while (::FindNextVolumeW(find.h, guidName, static_cast<DWORD>(std::size(guidName))));

    return out;
}

OpaqueInspectionBackup CaptureSmbiosBackup(std::vector<std::string>& warnings) {
    OpaqueInspectionBackup b;
    json summary = json::object();
    // 'RSMB' = 0x52534D42 in little-endian DWORD provider signature.
    constexpr UINT kRsmb = 'RSMB';
    const UINT needed = ::GetSystemFirmwareTable(kRsmb, 0, nullptr, 0);
    if (needed == 0 || needed > kMaxSmbiosBlobBytes) {
        const auto e = MakeLastError("GetSystemFirmwareTable('RSMB') size");
        summary["available"] = false;
        summary["error"] = e.Describe();
        warnings.push_back("SMBIOS RSMB unavailable: " + e.Describe());
        b.summaryJson = summary.dump(2);
        return b;
    }
    std::vector<uint8_t> raw(needed, 0);
    const UINT got = ::GetSystemFirmwareTable(kRsmb, 0, raw.data(), needed);
    if (got != needed) {
        summary["available"] = false;
        summary["error"] = "partial/inconsistent RSMB read";
        warnings.push_back("GetSystemFirmwareTable('RSMB') returned unexpected size");
        b.summaryJson = summary.dump(2);
        return b;
    }
    b.rawBlob = raw;
    const auto table = ParseRawSmbiosBuffer(raw);
    summary["available"] = true;
    summary["raw_bytes"] = raw.size();
    summary["raw_sha256"] = Sha256Hex(raw);
    summary["malformed"] = table.malformed;
    summary["reached_end_of_table"] = table.reachedEndOfTable;
    if (table.malformed) {
        summary["parse_error"] = table.error;
        warnings.push_back("RSMB table malformed: " + table.error);
    }
    summary["smbios_version"] = std::to_string(table.header.majorVersion) + "." +
                                std::to_string(table.header.minorVersion);
    json structs = json::array();
    for (const auto& s : SummarizeSmbios(table)) {
        if (s.type != 0 && s.type != 1 && s.type != 2 && s.type != 3 && s.type != 4 && s.type != 17) {
            continue;
        }
        json sj = json::object();
        sj["type"] = s.type;
        sj["type_name"] = s.typeName;
        sj["occurrence"] = s.occurrence;
        sj["handle"] = s.handle;
        for (const auto& f : s.fields) {
            sj["fields"][f.name] = f.value ? json(*f.value) : json(nullptr);
        }
        structs.push_back(std::move(sj));
    }
    summary["structures"] = std::move(structs);
    summary["structure_count_total"] = table.structures.size();
    b.summaryJson = summary.dump(2);
    return b;
}

OpaqueInspectionBackup CaptureStorageBackup(const std::vector<VolumeInspection>& volumes,
                                            std::vector<std::string>& warnings) {
    OpaqueInspectionBackup b;
    json j = json::object();
    j["note"] = "Hardware inquiry serials / PNPDeviceID / disk signatures are read-only snapshots; user-mode cannot override IOCTL_STORAGE_QUERY_PROPERTY results.";
    std::set<uint32_t> disks;
    for (const auto& v : volumes) {
        for (uint32_t d : v.diskNumbers) disks.insert(d);
    }
    // Also probe first 16 physical drives in case an unmounted disk exists.
    for (uint32_t d = 0; d < 16; ++d) disks.insert(d);

    json arr = json::array();
    for (uint32_t d : disks) {
        const std::wstring path = L"\\\\.\\PhysicalDrive" + std::to_wstring(d);
        UniqueHandle h(::CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                     nullptr, OPEN_EXISTING, 0, nullptr));
        if (!h) continue;

        json dj = json::object();
        dj["physical_drive"] = d;
        alignas(STORAGE_PROPERTY_QUERY) uint8_t queryBuf[sizeof(STORAGE_PROPERTY_QUERY) + 16]{};
        auto* q = reinterpret_cast<STORAGE_PROPERTY_QUERY*>(queryBuf);
        q->PropertyId = StorageDeviceProperty;
        q->QueryType = PropertyStandardQuery;
        STORAGE_DESCRIPTOR_HEADER hdr{};
        DWORD got = 0;
        if (::DeviceIoControl(h.Get(), IOCTL_STORAGE_QUERY_PROPERTY, q, sizeof(STORAGE_PROPERTY_QUERY),
                              &hdr, sizeof(hdr), &got, nullptr) && hdr.Size >= sizeof(STORAGE_DEVICE_DESCRIPTOR) &&
              hdr.Size <= 65536) {
            std::vector<uint8_t> descBuf(hdr.Size, 0);
            if (::DeviceIoControl(h.Get(), IOCTL_STORAGE_QUERY_PROPERTY, q, sizeof(STORAGE_PROPERTY_QUERY),
                                  descBuf.data(), hdr.Size, &got, nullptr) && got == hdr.Size) {
                const auto* desc = reinterpret_cast<const STORAGE_DEVICE_DESCRIPTOR*>(descBuf.data());
                const auto readStr = [&](ULONG off) -> std::string {
                    if (off == 0 || off >= got) return {};
                    size_t maxLen = got - off;
                    return TrimInquiryString(reinterpret_cast<const char*>(descBuf.data() + off), maxLen);
                };
                dj["vendor_id"] = readStr(desc->VendorIdOffset);
                dj["product_id"] = readStr(desc->ProductIdOffset);
                dj["product_revision"] = readStr(desc->ProductRevisionOffset);
                dj["serial_number"] = readStr(desc->SerialNumberOffset);
                dj["bus_type"] = static_cast<uint32_t>(desc->BusType);
                dj["removable_media"] = (desc->RemovableMedia != 0);
            }
        }

        // PNP device ID + hardware IDs for this disk PDO via CM_Get_Device_ID on devnode property.
        ULONG len = 0;
        if (::CM_Get_Device_Interface_List_SizeW(&len, const_cast<LPGUID>(&GUID_DEVINTERFACE_DISK),
                                                 nullptr, CM_GET_DEVICE_INTERFACE_LIST_PRESENT) == CR_SUCCESS &&
            len > 0 && len < 4096) {
            std::vector<wchar_t> ifList(len, L'\0');
            if (::CM_Get_Device_Interface_ListW(const_cast<LPGUID>(&GUID_DEVINTERFACE_DISK), nullptr,
                                                ifList.data(), len, CM_GET_DEVICE_INTERFACE_LIST_PRESENT) == CR_SUCCESS) {
                for (const wchar_t* p = ifList.data(); *p != L'\0'; p += std::wcslen(p) + 1) {
                    UniqueHandle hIf(::CreateFileW(p, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                                   nullptr, OPEN_EXISTING, 0, nullptr));
                    if (!hIf) continue;
                    STORAGE_DEVICE_NUMBER num{};
                    DWORD nb = 0;
                    if (::DeviceIoControl(hIf.Get(), IOCTL_STORAGE_GET_DEVICE_NUMBER, nullptr, 0,
                                          &num, sizeof(num), &nb, nullptr) && num.DeviceNumber == d) {
                        // Device interface path form: \\?\<PNP-instance-with-#-separators>#{GUID}.
                        dj["device_interface"] = WideToUtf8(p);
                        const std::wstring_view ifView(p);
                        const auto start = ifView.find(L"\\\\?\\") == 0 ? size_t{4} : size_t{0};
                        const auto end = ifView.rfind(L"#{");
                        if (end != std::wstring_view::npos && end > start) {
                            std::wstring pnp(ifView.substr(start, end - start));
                            std::replace(pnp.begin(), pnp.end(), L'#', L'\\');
                            dj["pnp_device_id"] = WideToUtf8(pnp);
                            DEVINST di = 0;
                            if (::CM_Locate_DevNodeW(&di, pnp.data(), CM_LOCATE_DEVNODE_PHANTOM) == CR_SUCCESS) {
                                wchar_t hwid[1024]{};
                                ULONG regType = 0;
                                ULONG hwSize = sizeof(hwid);
                                if (::CM_Get_DevNode_Registry_PropertyW(di, CM_DRP_HARDWAREID, &regType,
                                                                        hwid, &hwSize, 0) == CR_SUCCESS) {
                                    const auto items = DecodeRegMultiSz(std::span<const uint8_t>(
                                        reinterpret_cast<const uint8_t*>(hwid), hwSize));
                                    if (items) dj["hardware_ids"] = *items;
                                }
                            }
                        }
                        break;
                    }
                }
            }
        }

        DISK_GEOMETRY_EX geo{};
        DWORD gb = 0;
        if (::DeviceIoControl(h.Get(), IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, nullptr, 0, &geo, sizeof(geo), &gb, nullptr)) {
            dj["size_bytes"] = std::to_string(geo.DiskSize.QuadPart);
            dj["bytes_per_sector"] = geo.Geometry.BytesPerSector;
        }
        if (!dj.contains("serial_number") && !dj.contains("device_interface")) {
            warnings.push_back("PhysicalDrive" + std::to_string(d) + ": storage inquiry returned no descriptor");
        }
        arr.push_back(std::move(dj));
        if (arr.size() >= 32) break;
    }
    j["drives"] = std::move(arr);
    b.summaryJson = j.dump(2);
    return b;
}

OpaqueInspectionBackup CaptureGpuBackup(std::vector<std::string>& warnings) {
    OpaqueInspectionBackup b;
    json j = json::object();
    j["note"] = "DXGI AdapterLuid is a per-boot kernel-allocated locally unique ID; PCI IDs come from the GPU driver.";
    json arr = json::array();
    ComPtr<IDXGIFactory1> factory;
    HRESULT hr = ::CreateDXGIFactory1(IID_PPV_ARGS(factory.Put()));
    if (FAILED(hr)) {
        warnings.push_back("CreateDXGIFactory1 failed: " + MakeHresult("CreateDXGIFactory1", hr).Describe());
    } else {
        for (UINT i = 0; i < 32; ++i) {
            ComPtr<IDXGIAdapter1> adapter;
            hr = factory->EnumAdapters1(i, adapter.Put());
            if (hr == DXGI_ERROR_NOT_FOUND) break;
            if (FAILED(hr)) {
                warnings.push_back("EnumAdapters1 failed: " + MakeHresult("EnumAdapters1", hr).Describe());
                break;
            }
            DXGI_ADAPTER_DESC1 desc{};
            if (FAILED(adapter->GetDesc1(&desc))) continue;
            json a = json::object();
            a["index"] = i;
            a["description"] = WideToUtf8(desc.Description);
            a["vendor_id"] = desc.VendorId;
            a["device_id"] = desc.DeviceId;
            a["subsys_id"] = desc.SubSysId;
            a["revision"] = desc.Revision;
            a["flags"] = desc.Flags;
            a["luid_high"] = desc.AdapterLuid.HighPart;
            a["luid_low"] = desc.AdapterLuid.LowPart;
            a["dedicated_video_memory"] = std::to_string(desc.DedicatedVideoMemory);
            a["dedicated_system_memory"] = std::to_string(desc.DedicatedSystemMemory);
            a["shared_system_memory"] = std::to_string(desc.SharedSystemMemory);
            arr.push_back(std::move(a));
        }
    }
    j["adapters"] = std::move(arr);
    b.summaryJson = j.dump(2);
    return b;
}

OpaqueInspectionBackup CaptureEdidBackup(std::vector<std::string>& warnings) {
    OpaqueInspectionBackup b;
    json j = json::object();
    j["note"] = "Monitor EDID is supplied by the display over DDC/I2C; WmiMonitorID is read-only.";
    ComApartmentGuard com(false);
    if (!com.Ok()) {
        warnings.push_back("COM init failed for EDID inspection");
        j["monitors"] = json::array();
        b.summaryJson = j.dump(2);
        return b;
    }
    std::string err;
    json monitors = RunWmiQuery(L"root\\wmi",
        L"SELECT InstanceName, ManufacturerName, ProductCodeID, SerialNumberID, YearOfManufacture, "
        L"WeekOfManufacture, UserFriendlyName FROM WmiMonitorID", err);
    if (!err.empty()) {
        warnings.push_back("WmiMonitorID query failed: " + err);
        j["error"] = err;
    }

    // Also capture raw 128/256-byte EDID blocks cached by the monitor class driver (REG_BINARY 'EDID').
    UniqueHDevInfo monDevs(::SetupDiGetClassDevsW(&GUID_DEVCLASS_MONITOR, nullptr, nullptr, DIGCF_PRESENT));
    std::map<std::string, std::string> edidByKey;
    if (monDevs) {
        for (DWORD idx = 0; idx < 64; ++idx) {
            SP_DEVINFO_DATA did{};
            did.cbSize = sizeof(did);
            if (!::SetupDiEnumDeviceInfo(monDevs.Get(), idx, &did)) break;
            UniqueHKey hDev(::SetupDiOpenDevRegKey(monDevs.Get(), &did, DICS_FLAG_GLOBAL, 0, DIREG_DEV, KEY_QUERY_VALUE));
            if (!hDev) continue;
            DWORD type = 0, size = 0;
            if (::RegQueryValueExW(hDev.Get(), L"EDID", nullptr, &type, nullptr, &size) == ERROR_SUCCESS &&
                type == REG_BINARY && size >= 128 && size <= 2048) {
                std::vector<uint8_t> raw(size);
                if (::RegQueryValueExW(hDev.Get(), L"EDID", nullptr, &type, raw.data(), &size) == ERROR_SUCCESS) {
                    wchar_t hwid[512]{};
                    if (::SetupDiGetDeviceRegistryPropertyW(monDevs.Get(), &did, SPDRP_HARDWAREID, nullptr,
                                                            reinterpret_cast<PBYTE>(hwid), sizeof(hwid), nullptr)) {
                        edidByKey[WideToUtf8(hwid)] = HexEncode(raw);
                    }
                }
            }
        }
    }
    for (auto& m : monitors) {
        if (m.is_object() && m.contains("InstanceName") && m["InstanceName"].is_string()) {
            const std::string inst = m["InstanceName"].get<std::string>();
            for (const auto& [hw, hex] : edidByKey) {
                const std::string displayPart = hw.rfind("DISPLAY\\", 0) == 0 ? hw.substr(8) : hw;
                if (!displayPart.empty() && ToUpperAscii(inst).find(ToUpperAscii(displayPart)) != std::string::npos) {
                    m["raw_edid_hex"] = hex;
                    const auto raw = HexDecode(hex);
                    if (raw) m["raw_edid_sha256"] = Sha256Hex(*raw);
                }
            }
        }
    }
    j["monitors"] = std::move(monitors);
    b.summaryJson = j.dump(2);
    return b;
}

OpaqueInspectionBackup CaptureTpmBackup(std::vector<std::string>& warnings) {
    OpaqueInspectionBackup b;
    json j = json::object();
    j["note"] = "TPM 2.0 Endorsement Key is fused at manufacturing; no TPM ownership/clear/attestation mutation is attempted.";
    ComApartmentGuard com(false);
    if (com.Ok()) {
        std::string err;
        j["win32_tpm"] = QuerySingleWmiRow(L"root\\cimv2\\Security\\MicrosoftTpm",
            L"SELECT IsEnabled_InitialValue, IsActivated_InitialValue, IsOwned_InitialValue, "
            L"SpecVersion, ManufacturerVersion, ManufacturerVersionInfo, ManufacturerIdTxt, PhysicalPresenceVersionInfo "
            L"FROM Win32_Tpm", err);
        if (!err.empty()) {
            warnings.push_back("Win32_Tpm query failed: " + err);
            j["wmi_error"] = err;
        }
    } else {
        warnings.push_back("COM init failed for TPM inspection");
    }
    json regHashes = json::object();
    for (const char* name : {"EndorsementKeyHashSHA256", "EndorsementPrimaryHash", "WindowsAIKHash"}) {
        RegistrySnapshot s;
        WinError err;
        if (RegistryBackend::ReadValue("HKLM", "SYSTEM\\CurrentControlSet\\Services\\TPM\\WMI", name, s, err)) {
            regHashes[name] = RegistrySnapshotToJson(s);
        }
    }
    j["tpm_registry_hashes"] = std::move(regHashes);
    b.summaryJson = j.dump(2);
    return b;
}

OpaqueInspectionBackup CaptureEfiBackup(std::vector<std::string>& warnings) {
    OpaqueInspectionBackup b;
    json j = json::object();
    j["note"] = "UEFI variables are read-only here; no BootOrder / Secure Boot / PK / KEK / db / dbx writes are performed.";
    ScopedPrivilege priv(SE_SYSTEM_ENVIRONMENT_NAME);
    if (!priv.Enabled()) {
        warnings.push_back("SeSystemEnvironmentPrivilege unavailable: " + priv.Error().Describe());
        j["se_system_environment_privilege"] = false;
        j["error"] = priv.Error().Describe();
        b.summaryJson = j.dump(2);
        return b;
    }
    j["se_system_environment_privilege"] = true;
    static constexpr wchar_t kEfiGlobalGuid[] = L"{8be4df61-93ca-11d2-aa0d-00e098032b8c}";
    json vars = json::object();
    for (const wchar_t* name : {L"SecureBoot", L"SetupMode", L"BootCurrent", L"Timeout",
                                L"BootOrder", L"OsIndicationsSupported"}) {
        std::vector<uint8_t> buf(4096, 0);
        DWORD attrs = 0;
        ::SetLastError(ERROR_SUCCESS);
        const DWORD got = ::GetFirmwareEnvironmentVariableExW(name, kEfiGlobalGuid, buf.data(),
                                                              static_cast<DWORD>(buf.size()), &attrs);
        if (got == 0) {
            const DWORD code = ::GetLastError();
            if (code != ERROR_ENVVAR_NOT_FOUND && code != ERROR_INVALID_FUNCTION) {
                vars[WideToUtf8(name)] = json{{"error", MakeLastError("GetFirmwareEnvironmentVariableExW", code).Describe()}};
            }
            continue;
        }
        if (got > buf.size()) {
            vars[WideToUtf8(name)] = json{{"error", "variable exceeds 4096-byte inspection bound"}, {"size", got}};
            continue;
        }
        buf.resize(got);
        vars[WideToUtf8(name)] = json{
            {"size", got},
            {"attributes", attrs},
            {"hex", HexEncode(buf)},
            {"sha256", Sha256Hex(buf)}
        };
    }
    j["variables"] = std::move(vars);
    b.summaryJson = j.dump(2);
    return b;
}

OpaqueInspectionBackup CaptureSystemInformationBackup(std::vector<std::string>& warnings) {
    OpaqueInspectionBackup b;
    json j = json::object();
    j["note"] = "HKLM\\HARDWARE is volatile and rebuilt at each boot from firmware/ACPI/SMBIOS; ComputerHardwareIds (CHID) are derived from SMBIOS at boot by Windows.";
    struct RegGroup {
        const char* subkey;
        std::vector<const char*> values;
    };
    const std::vector<RegGroup> groups = {
        {"SYSTEM\\CurrentControlSet\\Control\\SystemInformation",
         {"ComputerHardwareId", "ComputerHardwareIds", "SystemManufacturer", "SystemProductName",
          "SystemFamily", "SystemSKU", "SystemVersion", "SystemSerialNumber", "BaseBoardManufacturer",
          "BaseBoardProduct", "BaseBoardVersion", "BIOSVendor", "BIOSVersion", "BIOSReleaseDate", "EnclosureKind"}},
        {"HARDWARE\\DESCRIPTION\\System",
         {"SystemBiosDate", "SystemBiosVersion", "VideoBiosVersion", "Identifier"}},
        {"HARDWARE\\DESCRIPTION\\System\\BIOS",
         {"BIOSVendor", "BIOSVersion", "BIOSReleaseDate", "SystemManufacturer", "SystemProductName",
          "SystemFamily", "SystemSKU", "SystemVersion", "BaseBoardManufacturer", "BaseBoardProduct",
          "BaseBoardVersion"}},
        {"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0",
         {"ProcessorNameString", "VendorIdentifier", "Identifier", "~MHz"}}
    };
    for (const auto& g : groups) {
        json sub = json::object();
        for (const char* v : g.values) {
            RegistrySnapshot s;
            WinError err;
            if (RegistryBackend::ReadValue("HKLM", g.subkey, v, s, err)) {
                if (s.existed) {
                    sub[v] = RegistrySnapshotToJson(s);
                }
            } else {
                warnings.push_back(std::string("read failed ") + g.subkey + "\\" + v + ": " + err.Describe());
            }
        }
        j[g.subkey] = std::move(sub);
    }
    b.summaryJson = j.dump(2);
    return b;
}

FullInspection InspectEverything(const CatalogLoadResult& catalog) {
    FullInspection full;
    full.host = InspectHostPlatform();

    for (const auto& entry : catalog.entries) {
        if (entry.registrySubkey.empty() || entry.registryValue.empty()) continue;
        if (entry.category == IdentifierCategory::RegistryComputerName) continue; // captured via GetComputerNameExW
        RegistrySnapshot snap;
        WinError err;
        if (RegistryBackend::ReadValue(entry.registryRoot, entry.registrySubkey, entry.registryValue, snap, err)) {
            full.registryValues.emplace_back(std::string(ToString(entry.category)), std::move(snap));
        } else {
            full.warnings.push_back(entry.displayName + ": " + err.Describe());
        }
    }

    WinError adErr;
    if (auto ads = InspectNetworkAdapters(adErr)) {
        full.adapters = std::move(*ads);
    } else {
        full.warnings.push_back(adErr.Describe());
    }
    full.volumes = InspectVolumes(full.warnings);

    full.opaqueGroups.emplace_back(IdentifierCategory::Smbios, CaptureSmbiosBackup(full.warnings));
    full.opaqueGroups.emplace_back(IdentifierCategory::StorageHwid, CaptureStorageBackup(full.volumes, full.warnings));
    full.opaqueGroups.emplace_back(IdentifierCategory::GpuIdentity, CaptureGpuBackup(full.warnings));
    full.opaqueGroups.emplace_back(IdentifierCategory::MonitorEdid, CaptureEdidBackup(full.warnings));
    full.opaqueGroups.emplace_back(IdentifierCategory::TpmIdentity, CaptureTpmBackup(full.warnings));
    full.opaqueGroups.emplace_back(IdentifierCategory::EfiVariables, CaptureEfiBackup(full.warnings));
    full.opaqueGroups.emplace_back(IdentifierCategory::RegistrySystemInformation,
                                   CaptureSystemInformationBackup(full.warnings));
    return full;
}

} // namespace spoof::win
