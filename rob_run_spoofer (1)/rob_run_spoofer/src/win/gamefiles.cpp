#include "hwid/win/gamefiles.hpp"

#include "hwid/win/reg.hpp"
#include "hwid/win/util.hpp"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <set>

namespace fs = std::filesystem;
using namespace hwid;

namespace hwid::win {
namespace {

// Name fragments that belong to the game or its anti-cheat, nothing else.
// "kefir" is the studio; the rest are the game's own spellings of its name.
const char* const kPatterns[] = {
    "robrun", "rob run", "rob_run", "rob-run", "kefir",
};

std::string lower(const std::string& s) {
    std::string out = s;
    std::transform(out.begin(), out.end(), out.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return out;
}

bool matches(const std::wstring& name) {
    const std::string n = lower(to_utf8(name));
    // Our own folder is called rob_run_spoofer, which contains "rob_run" and would
    // otherwise match itself. This is exactly how the tool deleted itself once.
    if (n.find("spoofer") != std::string::npos) return false;
    for (const char* p : kPatterns) {
        if (n.find(p) != std::string::npos) return true;
    }
    return false;
}

}  // namespace

std::wstring exe_dir() {
    wchar_t buf[MAX_PATH] = {};
    ::GetModuleFileNameW(nullptr, buf, MAX_PATH);
    std::wstring p = buf;
    const size_t slash = p.find_last_of(L'\\');
    return slash == std::wstring::npos ? std::wstring() : p.substr(0, slash);
}

// The program folder, its backups and its reports are off limits no matter what the
// name looks like. Compared case-insensitively, prefix-wise, both directions: a
// candidate inside our folder is ours, and a candidate that contains our folder is
// an ancestor we must not delete either.
bool is_ours(const std::wstring& path) {
    static const std::string self = lower(to_utf8(exe_dir()));
    if (self.empty()) return false;
    std::string p = lower(to_utf8(path));
    while (!p.empty() && (p.back() == '\\' || p.back() == '/')) p.pop_back();
    if (p.empty()) return false;
    return p == self || p.rfind(self + "\\", 0) == 0 || self.rfind(p + "\\", 0) == 0;
}

uint64_t dir_size_capped(const fs::path& dir, size_t max_entries = 200000) {
    uint64_t total = 0;
    size_t seen = 0;
    std::error_code ec;
    for (auto it = fs::recursive_directory_iterator(dir, fs::directory_options::skip_permission_denied,
                                                   ec);
         it != fs::recursive_directory_iterator() && seen < max_entries; it.increment(ec)) {
        if (ec) break;
        std::error_code is_ec;
        if (it->is_regular_file(is_ec)) {
            const auto sz = it->file_size(is_ec);
            if (!is_ec) total += static_cast<uint64_t>(sz);
        }
        ++seen;
    }
    return total;
}

std::wstring expand(const wchar_t* raw) {
    wchar_t buf[32767];
    const DWORD n = ::ExpandEnvironmentStringsW(raw, buf, 32767);
    return (n > 0 && n <= 32767) ? std::wstring(buf) : std::wstring(raw);
}

void scan_dir(const fs::path& dir, const char* why, std::set<std::wstring>& seen,
              std::vector<FoundPath>& out) {
    std::error_code ec;
    if (!fs::exists(dir, ec) || !fs::is_directory(dir, ec)) return;
    for (const auto& entry : fs::directory_iterator(dir, fs::directory_options::skip_permission_denied,
                                                   ec)) {
        if (ec) break;
        const std::wstring name = entry.path().filename().wstring();
        if (!matches(name)) continue;
        const std::wstring key = entry.path().wstring();
        if (!seen.insert(key).second) continue;

        FoundPath f;
        f.path = key;
        std::error_code is_ec;
        f.is_dir = entry.is_directory(is_ec);
        f.bytes = f.is_dir ? dir_size_capped(entry.path()) : static_cast<uint64_t>(entry.file_size(is_ec));
        f.why = why;
        out.push_back(f);
    }
}

// Registry enumeration is done by hand here: reg.hpp only reads single values, and
// the whole point of this pass is that we do not know the key name in advance.
std::vector<InstallEntry> enum_uninstall(HKEY root, const wchar_t* subkey) {
    std::vector<InstallEntry> out;
    HKEY key = nullptr;
    if (::RegOpenKeyExW(root, subkey, 0, KEY_READ | KEY_WOW64_64KEY, &key) != ERROR_SUCCESS) {
        return out;
    }
    for (DWORD i = 0;; ++i) {
        wchar_t name[512];
        DWORD name_len = 512;
        const LSTATUS rc = ::RegEnumKeyExW(key, i, name, &name_len, nullptr, nullptr, nullptr, nullptr);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc != ERROR_SUCCESS) continue;

        HKEY app = nullptr;
        if (::RegOpenKeyExW(key, name, 0, KEY_READ | KEY_WOW64_64KEY, &app) != ERROR_SUCCESS) continue;

        auto read_sz = [&](const wchar_t* value) -> std::wstring {
            wchar_t buf[1024];
            DWORD bytes = sizeof buf;
            DWORD type = 0;
            if (::RegQueryValueExW(app, value, nullptr, &type, reinterpret_cast<LPBYTE>(buf),
                                   &bytes) != ERROR_SUCCESS) {
                return std::wstring();
            }
            if (type != REG_SZ && type != REG_EXPAND_SZ) return std::wstring();
            return std::wstring(buf, bytes / sizeof(wchar_t) > 0 ? bytes / sizeof(wchar_t) - 1 : 0);
        };

        const std::wstring display = read_sz(L"DisplayName");
        if (!display.empty() && matches(display)) {
            InstallEntry e;
            e.display = display;
            e.location = read_sz(L"InstallLocation");
            e.uninstall = read_sz(L"UninstallString");
            e.key = std::wstring(subkey) + L"\\" + name;
            out.push_back(e);
        }
        ::RegCloseKey(app);
    }
    ::RegCloseKey(key);
    return out;
}

// A limited sweep of the places games actually get installed to. Depth 3 is enough
// to reach "C:\Games\Kefir\ROBRUN" and cheap enough to stay under a second.
void walk_depth(const fs::path& start, int depth, const char* why, std::set<std::wstring>& seen,
                std::vector<FoundPath>& out) {
    std::error_code ec;
    if (!fs::exists(start, ec) || !fs::is_directory(start, ec)) return;
    if (depth <= 0) return;
    for (const auto& entry : fs::directory_iterator(start, fs::directory_options::skip_permission_denied,
                                                   ec)) {
        if (ec) break;
        std::error_code is_ec;
        if (!entry.is_directory(is_ec)) continue;
        const std::wstring name = entry.path().filename().wstring();
        if (matches(name)) {
            const std::wstring key = entry.path().wstring();
            if (seen.insert(key).second) {
                FoundPath f;
                f.path = key;
                f.is_dir = true;
                f.bytes = dir_size_capped(entry.path());
                f.why = why;
                out.push_back(f);
            }
            continue;  // no need to look inside a folder we are going to delete
        }
        walk_depth(entry.path(), depth - 1, why, seen, out);
    }
}


std::vector<InstallEntry> find_game_installs() {
    std::vector<InstallEntry> out;
    const wchar_t* const keys[] = {
        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
    };
    for (const wchar_t* k : keys) {
        for (auto& e : enum_uninstall(HKEY_LOCAL_MACHINE, k)) out.push_back(std::move(e));
        for (auto& e : enum_uninstall(HKEY_CURRENT_USER, k)) out.push_back(std::move(e));
    }
    return out;
}

std::vector<std::wstring> steam_roots() {
    std::vector<std::wstring> roots;
    RegValue v;
    std::string err;
    if (reg_read(HKEY_LOCAL_MACHINE, L"SOFTWARE\\WOW6432Node\\Valve\\Steam", L"InstallPath", v,
                 err)) {
        const std::wstring path = reg_value_text(v);
        if (!path.empty()) roots.push_back(path);
    }
    if (reg_read(HKEY_CURRENT_USER, L"Software\\Valve\\Steam", L"SteamPath", v, err)) {
        const std::wstring path = reg_value_text(v);
        if (!path.empty() &&
            std::find(roots.begin(), roots.end(), path) == roots.end()) {
            roots.push_back(path);
        }
    }

    // Library folders on other drives, listed in libraryfolders.vdf as "path".
    for (const auto& root : std::vector<std::wstring>(roots)) {
        const fs::path vdf = fs::path(root) / "steamapps" / "libraryfolders.vdf";
        std::ifstream f(vdf, std::ios::binary);
        if (!f) continue;
        std::string line;
        while (std::getline(f, line)) {
            const size_t key = line.find("\"path\"");
            if (key == std::string::npos) continue;
            const size_t first = line.find('"', key + 6);
            if (first == std::string::npos) continue;
            const size_t second = line.find('"', first + 1);
            if (second == std::string::npos) continue;
            std::string raw = line.substr(first + 1, second - first - 1);
            // The vdf escapes backslashes as \\ .
            std::string clean;
            for (size_t i = 0; i < raw.size(); ++i) {
                if (raw[i] == '\\' && i + 1 < raw.size() && raw[i + 1] == '\\') {
                    clean.push_back('\\');
                    ++i;
                } else {
                    clean.push_back(raw[i]);
                }
            }
            const std::wstring wide = to_wide(clean);
            if (std::find(roots.begin(), roots.end(), wide) == roots.end()) roots.push_back(wide);
        }
    }
    return roots;
}

std::vector<FoundPath> find_game_leftovers() {
    std::vector<FoundPath> out;
    std::set<std::wstring> seen;

    for (const auto& root : steam_roots()) {
        scan_dir(fs::path(root) / "steamapps" / "common", "steam library", seen, out);
        scan_dir(fs::path(root) / "steamapps" / "compatdata", "steam prefix", seen, out);
        scan_dir(fs::path(root) / "steamapps" / "downloading", "steam download", seen, out);
    }

    // User-level places where games and their saves live.
    const wchar_t* const user_dirs[] = {
        L"%LOCALAPPDATA%", L"%APPDATA%", L"%LOCALAPPDATA%Low", L"%PROGRAMDATA%",
        L"%USERPROFILE%\\Documents", L"%USERPROFILE%\\Documents\\My Games",
        L"%USERPROFILE%\\Saved Games", L"%USERPROFILE%\\Desktop", L"%USERPROFILE%\\Downloads",
    };
    for (const wchar_t* raw : user_dirs) {
        scan_dir(fs::path(expand(raw)), "user folder", seen, out);
    }

    // Registry first: whatever the installer recorded, delete-ready.
    for (const auto& inst : find_game_installs()) {
        if (inst.location.empty()) continue;
        std::wstring loc = inst.location;
        while (!loc.empty() && (loc.back() == L'\\' || loc.back() == L'"')) loc.pop_back();
        if (loc.empty()) continue;
        if (!seen.insert(loc).second) continue;
        FoundPath f;
        f.path = loc;
        f.is_dir = true;
        std::error_code size_ec;
        f.bytes = fs::is_directory(loc, size_ec) ? dir_size_capped(loc) : 0;
        f.why = "registry: " + to_utf8(inst.display);
        out.push_back(f);
    }

    // Game launchers keep a per-account data folder even when the game body lives
    // elsewhere, so the shallow user scan is repeated with a little more depth.
    for (const wchar_t* raw : {L"%LOCALAPPDATA%", L"%APPDATA%", L"%PROGRAMDATA%",
                               L"%USERPROFILE%\\Documents"}) {
        walk_depth(fs::path(expand(raw)), 2, "deep scan", seen, out);
    }
    for (const wchar_t* raw : {L"%ProgramFiles%", L"%ProgramFiles(x86)%"}) {
        walk_depth(fs::path(expand(raw)), 3, "program files", seen, out);
    }

    // "delete everything from C:/" in the original advice means the game folder at
    // the root, so the root itself is scanned one level deep.
    for (wchar_t letter = L'C'; letter <= L'Z'; ++letter) {
        const std::wstring root = std::wstring(1, letter) + L":\\";
        std::error_code ec;
        if (!fs::exists(fs::path(root), ec)) continue;
        scan_dir(fs::path(root), "drive root", seen, out);
        walk_depth(fs::path(root), 3, "drive deep", seen, out);
    }
    // Final gate. Anything of ours is dropped here rather than at delete time so the
    // listing the user confirms is the listing that runs.
    const size_t before = out.size();
    out.erase(std::remove_if(out.begin(), out.end(),
                             [](const FoundPath& f) { return is_ours(f.path); }),
              out.end());
    if (out.size() != before) {
        out.push_back({});  // placeholder removed below
        out.pop_back();
    }
    return out;
}

bool delete_found(const std::vector<FoundPath>& items, std::vector<std::string>& results,
                  std::string& err) {
    (void)err;
    for (const auto& item : items) {
        // Second gate: even if a path slipped past the scan, refuse it here.
        if (is_ours(item.path)) {
            results.push_back("пропущено (своя папка): " + to_utf8(item.path));
            continue;
        }
        std::error_code ec;
        const auto removed = fs::remove_all(fs::path(item.path), ec);
        if (ec) {
            results.push_back("не удалено (" + ec.message() + "): " + to_utf8(item.path));
        } else {
            results.push_back("удалено (" + std::to_string(removed) + " записей): " +
                              to_utf8(item.path));
        }
    }
    return true;
}

}  // namespace hwid::win
