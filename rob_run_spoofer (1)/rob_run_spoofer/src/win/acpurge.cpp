#include "hwid/win/acpurge.hpp"

#include "hwid/win/reg.hpp"
#include "hwid/win/syscmd.hpp"
#include "hwid/win/util.hpp"

#include <filesystem>

namespace fs = std::filesystem;
using namespace hwid;

namespace hwid::win {
namespace {

const wchar_t* const kServices[] = {
    L"EasyAntiCheat", L"EasyAntiCheat_EOS", L"BEService", L"BEDaisy",
    L"vgc",            L"vgk",              L"Ricochet",
};

const wchar_t* const kProcesses[] = {
    L"EasyAntiCheat.exe", L"EasyAntiCheat_EOS.exe", L"BEService.exe",
    L"vgc.exe",           L"vgtray.exe",            L"RobRun.exe",
};

// Existence check has to be separate from the stop: `sc stop` on a missing
// service returns 1060 and that is not an error worth reporting as one.
bool service_exists(const std::wstring& name) {
    CmdResult res;
    std::string err;
    if (!run_capture(L"sc query \"" + name + L"\"", res, err)) return false;
    return res.exit_code == 0;
}

bool process_running(const std::wstring& name) {
    CmdResult res;
    std::string err;
    if (!run_capture(L"tasklist /FI \"IMAGENAME eq " + name + L"\" /NH", res, err)) return false;
    // Nothing found -> "INFO: No tasks are running which match the specified
    // criteria." Anything else that mentions the image name means it is running.
    const std::string ascii = to_utf8(name);
    if (res.output.find("No tasks") != std::string::npos) return false;
    return res.output.find(ascii) != std::string::npos;
}

bool reg_delete_tree(HKEY root, const std::wstring& subkey, std::string& err) {
    HKEY h = nullptr;
    const LONG rc = ::RegOpenKeyExW(root, subkey.c_str(), 0, KEY_READ | KEY_WRITE, &h);
    if (rc != ERROR_SUCCESS) {
        err = last_error(static_cast<DWORD>(rc));
        return false;
    }
    ::RegCloseKey(h);
    const LONG del = ::RegDeleteTreeW(root, subkey.c_str());
    if (del != ERROR_SUCCESS) {
        err = last_error(static_cast<DWORD>(del));
        return false;
    }
    return true;
}

}  // namespace

bool stop_anticheats(std::vector<ActionItem>& items, std::string& err) {
    (void)err;
    items.clear();

    for (const wchar_t* svc : kServices) {
        ActionItem item;
        item.what = "service " + to_utf8(svc);
        item.found = service_exists(svc);
        if (!item.found) {
            item.note = "not installed";
            items.push_back(item);
            continue;
        }
        CmdResult res;
        std::string run_err;
        if (!run_capture(L"sc stop \"" + std::wstring(svc) + L"\"", res, run_err)) {
            item.note = run_err;
            items.push_back(item);
            continue;
        }
        item.acted = res.exit_code == 0;
        if (!item.acted) {
            // 1051/1052: a kernel driver that cannot be stopped without a reboot
            // (Vanguard and EasyAntiCheat usually behave this way).
            item.note = "refused to stop - needs a reboot";
        }
        items.push_back(item);
    }

    for (const wchar_t* exe : kProcesses) {
        ActionItem item;
        item.what = "process " + to_utf8(exe);
        item.found = process_running(exe);
        if (!item.found) {
            item.note = "not running";
            items.push_back(item);
            continue;
        }
        CmdResult res;
        std::string run_err;
        if (!run_capture(L"taskkill /F /IM \"" + std::wstring(exe) + L"\"", res, run_err)) {
            item.note = run_err;
            items.push_back(item);
            continue;
        }
        item.acted = res.exit_code == 0;
        if (!item.acted) item.note = "protected process";
        items.push_back(item);
    }
    return true;
}

bool purge_eac(std::vector<ActionItem>& items, std::string& err) {
    items.clear();

    struct Key {
        HKEY root;
        const wchar_t* path;
    };
    const Key keys[] = {
        {HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\EasyAntiCheat"},
        {HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\EasyAntiCheat_EOS"},
        {HKEY_LOCAL_MACHINE, L"SOFTWARE\\EasyAntiCheat"},
        {HKEY_LOCAL_MACHINE, L"SOFTWARE\\WOW6432Node\\EasyAntiCheat"},
        {HKEY_CURRENT_USER, L"Software\\EasyAntiCheat"},
    };
    for (const auto& k : keys) {
        ActionItem item;
        item.what = "reg " + to_utf8(root_name(k.root) + L"\\" + std::wstring(k.path));
        HKEY probe = nullptr;
        const LONG rc = ::RegOpenKeyExW(k.root, k.path, 0, KEY_READ, &probe);
        if (rc != ERROR_SUCCESS) {
            item.note = "not present";
            items.push_back(item);
            continue;
        }
        ::RegCloseKey(probe);
        item.found = true;
        std::string del_err;
        item.acted = reg_delete_tree(k.root, k.path, del_err);
        if (!item.acted) item.note = del_err;
        items.push_back(item);
    }

    const wchar_t* const dirs[] = {
        L"%PROGRAMDATA%\\EasyAntiCheat",
        L"%PROGRAMDATA%\\EasyAntiCheat_EOS",
        L"%LOCALAPPDATA%\\EasyAntiCheat",
        L"%PROGRAMFILES(X86)%\\EasyAntiCheat",
        L"%PROGRAMFILES(X86)%\\EasyAntiCheat_EOS",
    };
    // The loaded driver itself. Locked while the driver object exists, so this
    // usually succeeds only after the service key is gone and the machine is
    // rebooted - the note says as much instead of pretending.
    for (const wchar_t* name : {L"EasyAntiCheat.sys", L"EasyAntiCheat_EOS.sys"}) {
        const std::wstring path = std::wstring(L"C:\\Windows\\System32\\drivers\\") + name;
        ActionItem item;
        item.what = "file " + to_utf8(path);
        std::error_code ec;
        if (!fs::exists(fs::path(path), ec)) {
            item.note = "not present";
            items.push_back(item);
            continue;
        }
        item.found = true;
        fs::remove(fs::path(path), ec);
        item.acted = !ec;
        if (ec) item.note = "locked by the running driver - reboot, then repeat";
        items.push_back(item);
    }

    for (const wchar_t* raw : dirs) {
        wchar_t buf[32767];
        const DWORD n = ::ExpandEnvironmentStringsW(raw, buf, 32767);
        const std::wstring path = (n > 0 && n <= 32767) ? std::wstring(buf) : std::wstring(raw);

        ActionItem item;
        item.what = "dir " + to_utf8(path);
        std::error_code ec;
        if (!fs::exists(fs::path(path), ec)) {
            item.note = "not present";
            items.push_back(item);
            continue;
        }
        item.found = true;
        const auto removed = fs::remove_all(fs::path(path), ec);
        item.acted = !ec;
        if (ec) {
            item.note = "locked files left behind (EAC driver loaded?)";
        } else {
            item.note = std::to_string(removed) + " entries";
        }
        items.push_back(item);
    }

    (void)err;
    return true;
}

bool unlink_xbox(std::vector<ActionItem>& items, bool remove_appx, std::string& err) {
    (void)err;
    items.clear();

    for (const wchar_t* svc : {L"XblAuthManager", L"XblGameSave", L"XboxNetApiSvc", L"XboxGipSvc"}) {
        ActionItem item;
        item.what = "service " + to_utf8(svc);
        item.found = service_exists(svc);
        if (!item.found) {
            item.note = "not installed";
            items.push_back(item);
            continue;
        }
        CmdResult stop_res;
        CmdResult cfg_res;
        std::string run_err;
        run_capture(L"sc stop \"" + std::wstring(svc) + L"\"", stop_res, run_err);
        // start= disabled is the only form cmd.exe accepts: the space after "="
        // is part of the syntax, not a typo.
        const bool cfg_ok =
            run_capture(L"sc config \"" + std::wstring(svc) + L"\" start= disabled", cfg_res, run_err) &&
            cfg_res.exit_code == 0;
        item.acted = cfg_ok;
        if (!cfg_ok) item.note = "sc config refused";
        items.push_back(item);
    }

    if (remove_appx) {
        ActionItem item;
        item.what = "appx Xbox* removal";
        CmdResult res;
        std::string run_err;
        const wchar_t* cmd =
            L"powershell -NoProfile -ExecutionPolicy Bypass -Command "
            L"\"Get-AppxPackage *xbox* | Remove-AppxPackage -ErrorAction SilentlyContinue\"";
        if (!run_capture(cmd, res, run_err)) {
            item.note = run_err;
        } else {
            item.found = true;
            item.acted = res.exit_code == 0;
            if (!item.acted) item.note = "PowerShell exit " + std::to_string(res.exit_code);
        }
        items.push_back(item);
    }
    return true;
}

}  // namespace hwid::win
