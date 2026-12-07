#include "hwid/win/netadapter.hpp"

#include "hwid/win/reg.hpp"

#include <initguid.h>  // must precede devguid.h so GUID_DEVCLASS_NET gets defined here

#include <devguid.h>
#include <setupapi.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cwctype>
#include <cwchar>
#include <iterator>
#include <thread>

namespace hwid::win {
namespace {

constexpr const wchar_t* kNetClassKey =
    L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}";

bool icontains(const std::wstring& hay, const wchar_t* needle) {
    std::wstring h = hay, n = needle;
    std::transform(h.begin(), h.end(), h.begin(),
                   [](wchar_t c) { return static_cast<wchar_t>(::towlower(c)); });
    std::transform(n.begin(), n.end(), n.begin(),
                   [](wchar_t c) { return static_cast<wchar_t>(::towlower(c)); });
    return h.find(n) != std::wstring::npos;
}

bool is_virtual_desc(const std::wstring& desc) {
    static const wchar_t* kMarkers[] = {
        L"virtual", L"vmware", L"hyper-v", L"virtualbox", L"bluetooth",
        L"loopback", L"wan miniport", L"wi-fi direct", L"tap-windows",
        L"npcap", L"wireguard", L"tailscale", L"zerotier", L"pseudo",
        L"kernel debug", L"teredo", L"isatap", L"vpn", L"openvpn",
    };
    for (const wchar_t* m : kMarkers) {
        if (icontains(desc, m)) return true;
    }
    return false;
}

// Calls DIF_PROPERTYCHANGE with the given state on the device whose driver key
// carries this NetCfgInstanceId.
bool property_change(const std::wstring& instance_id, DWORD state, std::string& err) {
    HDEVINFO devs = ::SetupDiGetClassDevsW(&GUID_DEVCLASS_NET, nullptr, nullptr, DIGCF_PRESENT);
    if (devs == INVALID_HANDLE_VALUE) {
        err = "SetupDiGetClassDevsW: " + last_error();
        return false;
    }

    bool found = false;
    bool ok = false;
    for (DWORD i = 0;; ++i) {
        SP_DEVINFO_DATA info{};
        info.cbSize = sizeof info;
        if (!::SetupDiEnumDeviceInfo(devs, i, &info)) break;

        HKEY drv = ::SetupDiOpenDevRegKey(devs, &info, DICS_FLAG_GLOBAL, 0, DIREG_DRV, KEY_READ);
        if (drv == INVALID_HANDLE_VALUE) continue;

        wchar_t id[256] = {};
        DWORD type = 0;
        DWORD bytes = sizeof id - sizeof(wchar_t);
        const LSTATUS st = ::RegQueryValueExW(drv, L"NetCfgInstanceId", nullptr, &type,
                                              reinterpret_cast<BYTE*>(id), &bytes);
        ::RegCloseKey(drv);
        if (st != ERROR_SUCCESS) continue;
        if (instance_id != id) continue;

        found = true;
        SP_PROPCHANGE_PARAMS params{};
        params.ClassInstallHeader.cbSize = sizeof(SP_CLASSINSTALL_HEADER);
        params.ClassInstallHeader.InstallFunction = DIF_PROPERTYCHANGE;
        params.StateChange = state;
        params.Scope = DICS_FLAG_GLOBAL;
        params.HwProfile = 0;

        if (!::SetupDiSetClassInstallParams(devs, &info, &params.ClassInstallHeader,
                                           sizeof params)) {
            err = "SetupDiSetClassInstallParams: " + last_error();
            break;
        }
        if (!::SetupDiCallClassInstaller(DIF_PROPERTYCHANGE, devs, &info)) {
            err = "SetupDiCallClassInstaller(DIF_PROPERTYCHANGE): " + last_error();
            break;
        }
        ok = true;
        break;
    }

    ::SetupDiDestroyDeviceInfoList(devs);
    if (!found) err = "adapter " + to_utf8(instance_id) + " not found among present devices";
    return ok;
}

}  // namespace

bool adapter_list(std::vector<Adapter>& out, std::string& err) {
    out.clear();
    HKEY class_key = nullptr;
    const LSTATUS open = ::RegOpenKeyExW(HKEY_LOCAL_MACHINE, kNetClassKey, 0,
                                        KEY_READ | KEY_WOW64_64KEY, &class_key);
    if (open != ERROR_SUCCESS) {
        err = "RegOpenKeyExW(net class): " + last_error(static_cast<DWORD>(open));
        return false;
    }

    for (DWORD i = 0;; ++i) {
        wchar_t name[256] = {};
        DWORD name_len = static_cast<DWORD>(std::size(name));
        const LSTATUS st = ::RegEnumKeyExW(class_key, i, name, &name_len, nullptr, nullptr,
                                          nullptr, nullptr);
        if (st == ERROR_NO_MORE_ITEMS) break;
        if (st != ERROR_SUCCESS) continue;
        // Only numeric subkeys are driver instances; "Properties" and
        // "Configuration" live here too.
        if (name[0] < L'0' || name[0] > L'9') continue;

        const std::wstring sub = std::wstring(kNetClassKey) + L"\\" + name;
        HKEY k = nullptr;
        if (::RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub.c_str(), 0, KEY_READ | KEY_WOW64_64KEY, &k) !=
            ERROR_SUCCESS) {
            continue;
        }

        auto read_sz = [&](const wchar_t* value) -> std::wstring {
            wchar_t buf[512] = {};
            DWORD type = 0;
            DWORD bytes = sizeof buf - sizeof(wchar_t);
            if (::RegQueryValueExW(k, value, nullptr, &type, reinterpret_cast<BYTE*>(buf),
                                   &bytes) != ERROR_SUCCESS) {
                return {};
            }
            if (type != REG_SZ && type != REG_EXPAND_SZ) return {};
            return std::wstring(buf);
        };

        Adapter a;
        a.class_subkey = sub;
        a.instance_id = read_sz(L"NetCfgInstanceId");
        a.description = read_sz(L"DriverDesc");
        a.current_mac = read_sz(L"NetworkAddress");
        ::RegCloseKey(k);

        if (a.instance_id.empty()) continue;
        a.looks_virtual = is_virtual_desc(a.description);
        out.push_back(std::move(a));
    }

    ::RegCloseKey(class_key);
    return true;
}

bool adapter_set_network_address(const Adapter& a, const std::wstring& mac12, std::string& err) {
    return reg_write_string(HKEY_LOCAL_MACHINE, a.class_subkey, L"NetworkAddress", mac12, err);
}

bool adapter_restart(const Adapter& a, std::string& err) {
    if (property_change(a.instance_id, DICS_PROPCHANGE, err)) return true;
    // Some miniports reject DICS_PROPCHANGE; do the explicit cycle instead.
    std::string first_err = err;
    if (!property_change(a.instance_id, DICS_DISABLE, err)) {
        err = "propchange failed (" + first_err + "), disable failed (" + err + ")";
        return false;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(500));
    if (!property_change(a.instance_id, DICS_ENABLE, err)) {
        err = "disable succeeded but enable failed: " + err;
        return false;
    }
    return true;
}

}  // namespace hwid::win
