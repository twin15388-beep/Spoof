#include "hwid/win/cleanup.hpp"

#include "hwid/win/syscmd.hpp"
#include "hwid/win/util.hpp"

#include <filesystem>
#include <fstream>
#include <sstream>

namespace fs = std::filesystem;
using namespace hwid;
using namespace hwid::win;

namespace hwid::win {
namespace {

std::wstring expand(const wchar_t* raw) {
    wchar_t buf[32767];
    const DWORD n = ::ExpandEnvironmentStringsW(raw, buf, 32767);
    if (n == 0 || n > 32767) return std::wstring(raw);
    return std::wstring(buf);
}

std::wstring trim(const std::string& s) {
    size_t b = 0;
    size_t e = s.size();
    while (b < e && (s[b] == ' ' || s[b] == '\r' || s[b] == '\n' || s[b] == '\t')) ++b;
    while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\r' || s[e - 1] == '\n' || s[e - 1] == '\t')) --e;
    return to_wide(s.substr(b, e - b));
}

uint64_t file_size_of(const fs::path& p) {
    std::error_code ec;
    const auto sz = fs::file_size(p, ec);
    return ec ? 0 : static_cast<uint64_t>(sz);
}

// Deletes everything under `dir`. Locked files are counted, not treated as errors:
// Windows itself holds a few dozen temp files at any moment.
//
// `remove_self` additionally deletes and recreates the folder, because "temp is
// still there" reads as "nothing happened" even when it is empty. The recreation is
// what makes that safe: some of these paths must exist for the next reboot.
void wipe_dir_impl(const fs::path& dir, CleanupItem& item, bool remove_self) {
    std::error_code ec;
    if (!fs::exists(dir, ec)) {
        item.note = "not present";
        return;
    }
    for (const auto& entry : fs::directory_iterator(dir, ec)) {
        if (ec) break;
        const uint64_t sz = entry.is_regular_file(ec) ? file_size_of(entry.path()) : 0;
        std::error_code rm_ec;
        const auto removed = fs::remove_all(entry.path(), rm_ec);
        if (rm_ec) {
            ++item.skipped;
            continue;
        }
        item.files += removed;
        item.bytes += sz;
    }

    if (remove_self) {
        std::error_code rm_ec;
        fs::remove(dir, rm_ec);  // only succeeds when empty
        std::error_code mk_ec;
        fs::create_directories(dir, mk_ec);
        if (!rm_ec) {
            item.note = "папка удалена и создана заново";
        } else if (item.skipped > 0) {
            item.note = "папка осталась: " + std::to_string(item.skipped) + " файлов занято";
        }
    }
}


void add_path_items(CleanupReport& rep, const char* label, const std::vector<const wchar_t*>& roots,
                    bool remove_self = false) {
    for (const wchar_t* raw : roots) {
        CleanupItem item;
        item.what = std::string(label) + ": " + to_utf8(expand(raw));
        wipe_dir_impl(fs::path(expand(raw)), item, remove_self);
        rep.items.push_back(item);
    }
}

// Removes specific files (cookies, history) whose parent profile folder has to
// stay alive.
void add_file_patterns(CleanupReport& rep, const char* label, const std::wstring& profile_root,
                       const std::vector<std::wstring>& profiles_glob,
                       const std::vector<std::wstring>& files) {
    std::error_code ec;
    if (!fs::exists(profile_root, ec)) {
        CleanupItem item;
        item.what = std::string(label) + ": " + to_utf8(profile_root);
        item.note = "not present";
        rep.items.push_back(item);
        return;
    }
    for (const auto& pattern : profiles_glob) {
        for (const auto& dir : fs::directory_iterator(profile_root, ec)) {
            std::error_code is_ec;
            if (!dir.is_directory(is_ec)) continue;
            (void)pattern;
            for (const auto& name : files) {
                CleanupItem item;
                const fs::path target = dir.path() / name;
                item.what = std::string(label) + ": " + to_utf8(target.wstring());
                std::error_code ex_ec;
                if (!fs::exists(target, ex_ec)) continue;
                const uint64_t sz = file_size_of(target);
                std::error_code rm_ec;
                fs::remove(target, rm_ec);
                if (rm_ec) {
                    item.ok = false;
                    item.note = "locked (browser running?)";
                } else {
                    item.files = 1;
                    item.bytes = sz;
                }
                rep.items.push_back(item);
            }
        }
    }
}

}  // namespace

uint64_t CleanupReport::total_bytes() const {
    uint64_t sum = 0;
    for (const auto& i : items) sum += i.bytes;
    return sum;
}

size_t CleanupReport::total_files() const {
    size_t sum = 0;
    for (const auto& i : items) sum += i.files;
    return sum;
}

bool clean_temp(CleanupReport& rep, std::string& err) {
    (void)err;
    // remove_self: the temp folders are emptied *and* recreated, so they are gone
    // from the inside out instead of looking untouched with zero files in them.
    add_path_items(rep, "temp",
                   {L"%TEMP%", L"%LOCALAPPDATA%\\Temp", L"C:\\Windows\\Temp",
                    L"C:\\Windows\\Prefetch", L"C:\\Windows\\SoftwareDistribution\\Download"},
                   true);

    // Recent documents and the jump lists that remember them. Not classic "temp",
    // but they carry file names the old session opened, and the advice to clear
    // them exists for a reason.
    add_path_items(rep, "recent",
                   {L"%APPDATA%\\Microsoft\\Windows\\Recent",
                    L"%APPDATA%\\Microsoft\\Windows\\Recent\\AutomaticDestinations",
                    L"%APPDATA%\\Microsoft\\Windows\\Recent\\CustomDestinations"});

    // Thumbnails and the IE/WebView cache describe old hardware in file paths.
    add_path_items(rep, "cache",
                   {L"%LOCALAPPDATA%\\Microsoft\\Windows\\INetCache",
                    L"%LOCALAPPDATA%\\Microsoft\\Windows\\Explorer"});
    // Crash dumps and the WER queue carry the old hardware description verbatim.
    add_path_items(rep, "wer", {L"%LOCALAPPDATA%\\CrashDumps", L"%PROGRAMDATA%\\Microsoft\\Windows\\WER"});
    return true;
}

bool clean_event_logs(CleanupReport& rep, std::string& err) {
    CmdResult list;
    if (!run_capture(L"wevtutil el", list, err)) return false;

    std::istringstream in(list.output);
    std::string line;
    CleanupItem item;
    item.what = "event logs";
    while (std::getline(in, line)) {
        const std::wstring name = trim(line);
        if (name.empty()) continue;
        CmdResult clr;
        std::string clr_err;
        if (!run_capture(L"wevtutil cl \"" + name + L"\"", clr, clr_err)) {
            ++item.files;
            continue;
        }
        // 0 = cleared, 5 = access denied on a protected log, 15007 = no such log.
        if (clr.exit_code == 0) {
            ++item.files;
        } else {
            item.ok = false;
            item.note = "some logs are protected (access denied) - normal";
        }
    }
    rep.items.push_back(item);
    return true;
}

bool clean_browsers(CleanupReport& rep, std::string& err) {
    (void)err;
    const std::wstring local = expand(L"%LOCALAPPDATA%");
    const std::wstring roaming = expand(L"%APPDATA%");

    // Chromium family keeps the profile in "Default" and "Profile N".
    for (const wchar_t* product : {L"Google\\Chrome\\User Data", L"Microsoft\\Edge\\User Data",
                                   L"BraveSoftware\\Brave-Browser\\User Data"}) {
        const std::wstring root = local + L"\\" + product;
        add_file_patterns(rep, "browser", root, {L"*"},
                          {L"Network\\Cookies", L"Cookies", L"History", L"History-journal",
                           L"Web Data", L"Network\\Network Persistent State"});
    }

    // Firefox profiles live one level down under Profiles\<random>.<name>.
    const std::wstring ff = roaming + L"\\Mozilla\\Firefox\\Profiles";
    add_file_patterns(rep, "firefox", ff, {L"*"},
                      {L"cookies.sqlite", L"places.sqlite", L"cookies.sqlite-wal",
                       L"places.sqlite-wal"});
    return true;
}

bool clean_traces(CleanupReport& rep, std::string& err) {
    (void)err;
    add_path_items(rep, "eac",
                   {L"%PROGRAMDATA%\\EasyAntiCheat", L"%LOCALAPPDATA%\\EasyAntiCheat",
                    L"%PROGRAMDATA%\\EasyAntiCheat_EOS"});
    add_path_items(rep, "battleye", {L"%PROGRAMDATA%\\BattlEye", L"%LOCALAPPDATA%\\BattlEye"});
    add_path_items(rep, "steam", {L"%PROGRAMFILES(X86)%\\Steam\\logs",
                                  L"%PROGRAMFILES(X86)%\\Steam\\appcache\\httpcache",
                                  L"%PROGRAMFILES(X86)%\\Steam\\dumps"});
    return true;
}

namespace {

// One concrete file, reported individually because "not found" matters here:
// Amcache exists on every install, an absent one means someone already removed it.
void add_file(CleanupReport& rep, const char* label, const wchar_t* raw) {
    const std::wstring path = expand(raw);
    CleanupItem item;
    item.what = std::string(label) + ": " + to_utf8(path);
    std::error_code ec;
    if (!fs::exists(fs::path(path), ec)) {
        item.note = "not present";
        rep.items.push_back(item);
        return;
    }
    const uint64_t sz = file_size_of(fs::path(path));
    fs::remove(fs::path(path), ec);
    if (ec) {
        item.ok = false;
        item.note = "locked (in use by the system)";
    } else {
        item.files = 1;
        item.bytes = sz;
    }
    rep.items.push_back(item);
}

}  // namespace

bool clean_deep(CleanupReport& rep, std::string& err) {
    (void)err;
    add_file(rep, "amcache", L"C:\\Windows\\AppCompat\\Programs\\Amcache.hve");
    add_file(rep, "amcache", L"C:\\Windows\\AppCompat\\Programs\\Amcache.hve.LOG1");
    add_file(rep, "amcache", L"C:\\Windows\\AppCompat\\Programs\\Amcache.hve.LOG2");
    add_file(rep, "srum", L"C:\\Windows\\System32\\sru\\SRUDB.dat");
    add_file(rep, "srum", L"C:\\Windows\\System32\\sru\\SRUDB.jfm");

    // USB storage history: which external drives were ever plugged in, with their
    // serials. Windows rebuilds these on the next plug-in.
    struct {
        const wchar_t* path;
        const char* label;
    } const keys[] = {
        {L"SYSTEM\\CurrentControlSet\\Enum\\USBSTOR", "usbstor"},
        {L"SYSTEM\\CurrentControlSet\\Enum\\WpdBusEnumRoot", "wpd"},
    };
    for (const auto& k : keys) {
        CleanupItem item;
        item.what = std::string(k.label) + ": HKLM\\" + to_utf8(k.path);
        HKEY probe = nullptr;
        const LONG rc = ::RegOpenKeyExW(HKEY_LOCAL_MACHINE, k.path, 0, KEY_READ, &probe);
        if (rc != ERROR_SUCCESS) {
            item.note = "not present";
            rep.items.push_back(item);
            continue;
        }
        ::RegCloseKey(probe);
        const LONG del = ::RegDeleteTreeW(HKEY_LOCAL_MACHINE, k.path);
        if (del == ERROR_SUCCESS) {
            item.files = 1;
        } else {
            item.ok = false;
            item.note = "delete refused: " + last_error(static_cast<DWORD>(del));
        }
        rep.items.push_back(item);
    }
    return true;
}

}  // namespace hwid::win
