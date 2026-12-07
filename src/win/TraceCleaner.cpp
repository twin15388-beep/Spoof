#include "TraceCleaner.hpp"

#include "AppConfig.hpp"
#include "CryptoRandom.hpp"
#include "FileJournal.hpp"
#include "Privileges.hpp"
#include "WinHandles.hpp"
#include "spoof/Encoding.hpp"
#include "spoof/Generators.hpp"

#include <knownfolders.h>
#include <shellapi.h>
#include <shlobj.h>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <set>

namespace spoof::win {

namespace {

constexpr size_t kMaxSamplesPerItem = 120;
constexpr size_t kMaxErrorsPerItem = 40;
constexpr uint64_t kMaxVisitedEntries = 400000;
constexpr DWORD kLockWaitMs = 5000;

// HKCU Explorer MRU lists (64-bit view pinned for consistency; HKCU\Software is not WOW64-redirected).
// UserAssist / BAM / USBSTOR / Enum / Event Logs are deliberately NOT touched.
constexpr std::array<const wchar_t*, 6> kExplorerMruSubkeys = {
    L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs",
    L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU",
    L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\TypedPaths",
    L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\WordWheelQuery",
    L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ComDlg32\\OpenSavePidlMRU",
    L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ComDlg32\\LastVisitedPidlMRU"
};

void AddSample(CleanupItemResult& item, std::string s) {
    if (item.samples.size() < kMaxSamplesPerItem) {
        item.samples.push_back(std::move(s));
    }
}

void AddError(CleanupItemResult& item, std::string s) {
    if (item.errors.size() < kMaxErrorsPerItem) {
        item.errors.push_back(std::move(s));
    }
}

bool IsBenignBusyCode(DWORD code) {
    return code == ERROR_SHARING_VIOLATION || code == ERROR_LOCK_VIOLATION ||
           code == ERROR_ACCESS_DENIED || code == ERROR_DELETE_PENDING ||
           code == ERROR_CURRENT_DIRECTORY;
}

bool IsMissingCode(DWORD code) {
    return code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND;
}

std::optional<std::filesystem::path> KnownFolder(REFKNOWNFOLDERID id) {
    PWSTR raw = nullptr;
    CoTaskMemBuffer guard;
    const HRESULT hr = ::SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, nullptr, &raw);
    guard = CoTaskMemBuffer(raw);
    if (FAILED(hr) || raw == nullptr || raw[0] == L'\0') return std::nullopt;
    return std::filesystem::path(raw);
}

std::optional<std::filesystem::path> QueryTempPath() {
    std::vector<wchar_t> buf(MAX_PATH + 2);
    for (size_t i = 0; i < 8 && buf.size() <= 32770; ++i) {
        ::SetLastError(ERROR_SUCCESS);
        const DWORD n = ::GetTempPathW(static_cast<DWORD>(buf.size()), buf.data());
        if (n == 0) return std::nullopt;
        if (static_cast<size_t>(n) < buf.size()) {
            std::wstring s(buf.data(), n);
            if (!s.empty()) return std::filesystem::path(s);
            return std::nullopt;
        }
        buf.resize(static_cast<size_t>(n) + 2);
    }
    return std::nullopt;
}

std::optional<std::filesystem::path> QueryWindowsDir() {
    std::vector<wchar_t> buf(MAX_PATH + 2);
    for (size_t i = 0; i < 8 && buf.size() <= 32770; ++i) {
        ::SetLastError(ERROR_SUCCESS);
        const UINT n = ::GetWindowsDirectoryW(buf.data(), static_cast<UINT>(buf.size()));
        if (n == 0) return std::nullopt;
        if (static_cast<size_t>(n) < buf.size()) {
            return std::filesystem::path(std::wstring(buf.data(), n));
        }
        buf.resize(static_cast<size_t>(n) + 2);
    }
    return std::nullopt;
}

// Extended-length literal for Win32 file APIs (MS Learn "Naming Files, Paths, and Namespaces": \\?\ up to 32,767 chars).
std::wstring LongPathLiteral(const std::filesystem::path& p) {
    std::error_code ec;
    std::filesystem::path abs = p.is_absolute() ? p : std::filesystem::absolute(p, ec);
    if (ec) abs = p;
    std::wstring s = abs.lexically_normal().wstring();
    std::replace(s.begin(), s.end(), L'/', L'\\');
    while (s.size() > 3 && s.back() == L'\\') s.pop_back();
    if (s.rfind(L"\\\\?\\", 0) == 0) return s;
    if (s.rfind(L"\\\\", 0) == 0) return L"\\\\?\\UNC\\" + s.substr(2);
    return L"\\\\?\\" + s;
}

void PushUniqueNorm(std::vector<std::wstring>& v, std::wstring norm) {
    if (norm.empty()) return;
    if (std::find(v.begin(), v.end(), norm) == v.end()) {
        v.push_back(std::move(norm));
    }
}

void PushUniquePath(std::vector<std::filesystem::path>& v,
                    std::vector<std::wstring>& norms,
                    const std::optional<std::filesystem::path>& p) {
    if (!p || p->empty()) return;
    const auto norm = NormalizeWinPathForCompare(p->wstring());
    if (norm.empty()) return;
    for (const auto& n : norms) {
        if (n == norm) return;
    }
    norms.push_back(norm);
    v.push_back(*p);
}

struct SafetyContext {
    std::vector<std::wstring> protectedPaths;
    std::vector<std::wstring> forbiddenRoots;
};

SafetyContext BuildSafetyContext() {
    SafetyContext sc;
    const auto programData = KnownFolder(FOLDERID_ProgramData);
    if (programData) {
        PushUniqueNorm(sc.protectedPaths,
                       NormalizeWinPathForCompare((*programData / L"Spoof").wstring()));
    }
    std::error_code ec;
    PushUniqueNorm(sc.protectedPaths, NormalizeWinPathForCompare(GetExecutableDirectory().wstring()));
    PushUniqueNorm(sc.protectedPaths, NormalizeWinPathForCompare(ResolveConfigDir().wstring()));
    const auto cwd = std::filesystem::current_path(ec);
    if (!ec && !cwd.empty()) {
        PushUniqueNorm(sc.protectedPaths, NormalizeWinPathForCompare(cwd.wstring()));
    }

    // Every mounted drive letter root (A:\..Z:\) is forbidden as a deletable root/entry.
    const DWORD drives = ::GetLogicalDrives();
    for (wchar_t d = L'A'; d <= L'Z'; ++d) {
        if ((drives & (1u << static_cast<unsigned>(d - L'A'))) != 0) {
            std::wstring root{d, L':', L'\\'};
            PushUniqueNorm(sc.forbiddenRoots, NormalizeWinPathForCompare(root));
        }
    }
    if (const auto win = QueryWindowsDir()) {
        PushUniqueNorm(sc.forbiddenRoots, NormalizeWinPathForCompare(win->wstring()));
        PushUniqueNorm(sc.forbiddenRoots, NormalizeWinPathForCompare((*win / L"System32").wstring()));
        PushUniqueNorm(sc.forbiddenRoots, NormalizeWinPathForCompare((*win / L"SysWOW64").wstring()));
        PushUniqueNorm(sc.forbiddenRoots, NormalizeWinPathForCompare((*win / L"WinSxS").wstring()));
        PushUniqueNorm(sc.forbiddenRoots, NormalizeWinPathForCompare((*win / L"servicing").wstring()));
    }
    for (const auto* id : {&FOLDERID_Profile, &FOLDERID_LocalAppData, &FOLDERID_RoamingAppData,
                           &FOLDERID_ProgramData, &FOLDERID_ProgramFiles, &FOLDERID_ProgramFilesX86,
                           &FOLDERID_System, &FOLDERID_SystemX86, &FOLDERID_Desktop,
                           &FOLDERID_Documents, &FOLDERID_Downloads}) {
        if (const auto p = KnownFolder(*id)) {
            PushUniqueNorm(sc.forbiddenRoots, NormalizeWinPathForCompare(p->wstring()));
        }
    }
    return sc;
}

struct ResolvedTargetRoots {
    std::vector<std::filesystem::path> paths;
    std::vector<std::wstring> norms;
    bool prefetchPfOnly = false;
    bool removeEmptyChildDirs = true;
};

ResolvedTargetRoots ResolveRootsFor(CleanupTarget t) {
    ResolvedTargetRoots r;
    switch (t) {
    case CleanupTarget::UserTemp: {
        PushUniquePath(r.paths, r.norms, QueryTempPath());
        if (const auto la = KnownFolder(FOLDERID_LocalAppData)) {
            PushUniquePath(r.paths, r.norms, std::optional<std::filesystem::path>(*la / L"Temp"));
        }
        break;
    }
    case CleanupTarget::WindowsTemp:
        if (const auto win = QueryWindowsDir()) {
            PushUniquePath(r.paths, r.norms, std::optional<std::filesystem::path>(*win / L"Temp"));
        }
        break;
    case CleanupTarget::RecentJumpLists:
        r.removeEmptyChildDirs = false; // keep Recent / AutomaticDestinations / CustomDestinations folders
        PushUniquePath(r.paths, r.norms, KnownFolder(FOLDERID_Recent));
        break;
    case CleanupTarget::Prefetch:
        r.prefetchPfOnly = true;
        r.removeEmptyChildDirs = false;
        if (const auto win = QueryWindowsDir()) {
            PushUniquePath(r.paths, r.norms, std::optional<std::filesystem::path>(*win / L"Prefetch"));
        }
        break;
    case CleanupTarget::WerReports:
        if (const auto pd = KnownFolder(FOLDERID_ProgramData)) {
            const auto base = *pd / L"Microsoft" / L"Windows" / L"WER";
            PushUniquePath(r.paths, r.norms, std::optional<std::filesystem::path>(base / L"ReportQueue"));
            PushUniquePath(r.paths, r.norms, std::optional<std::filesystem::path>(base / L"ReportArchive"));
        }
        if (const auto la = KnownFolder(FOLDERID_LocalAppData)) {
            const auto base = *la / L"Microsoft" / L"Windows" / L"WER";
            PushUniquePath(r.paths, r.norms, std::optional<std::filesystem::path>(base / L"ReportQueue"));
            PushUniquePath(r.paths, r.norms, std::optional<std::filesystem::path>(base / L"ReportArchive"));
        }
        break;
    case CleanupTarget::ExplorerMru:
    case CleanupTarget::RecycleBin:
        break;
    }
    return r;
}

std::string JoinDisplayPaths(const std::vector<std::filesystem::path>& paths) {
    std::string out;
    for (const auto& p : paths) {
        if (!out.empty()) out += " ; ";
        out += WideToUtf8(p.wstring());
    }
    return out;
}

struct WalkBudget {
    uint64_t visited = 0;
    bool capReached = false;
};

void WalkDirectoryLevel(
    const CleanupWalkPolicy& policy,
    const std::filesystem::path& dirActual,
    const std::wstring& dirNorm,
    size_t depth,
    bool dryRun,
    CleanupItemResult& item,
    WalkBudget& budget) {
    if (budget.capReached || depth > policy.maxDepth + 1) return;

    const std::wstring pattern = LongPathLiteral(dirActual) + L"\\*";
    WIN32_FIND_DATAW fd{};
    UniqueFindHandle h(::FindFirstFileExW(pattern.c_str(), FindExInfoBasic, &fd,
                                          FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH));
    if (!h) {
        const DWORD code = ::GetLastError();
        if (code == ERROR_FILE_NOT_FOUND || code == ERROR_EMPTY) return;
        if (IsBenignBusyCode(code)) {
            ++item.skippedLocked;
            AddSample(item, "[нет доступа к папке] " + WideToUtf8(dirActual.wstring()));
        } else {
            ++item.failed;
            AddError(item, MakeLastError("FindFirstFileExW(" + WideToUtf8(dirActual.wstring()) + ")", code).Describe());
        }
        return;
    }

    do {
        if (++budget.visited > kMaxVisitedEntries) {
            budget.capReached = true;
            AddSample(item, "[предел обхода: " + std::to_string(kMaxVisitedEntries) + " элементов]");
            return;
        }
        const std::wstring_view name(fd.cFileName);
        if (name == L"." || name == L"..") continue;

        const bool isDir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        const bool isReparse = (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
        const uint64_t size = (static_cast<uint64_t>(fd.nFileSizeHigh) << 32) |
                              static_cast<uint64_t>(fd.nFileSizeLow);
        const auto action = ClassifyChildEntry(policy, dirNorm, name, isDir, isReparse, depth + 1);
        if (action == CleanupPathAction::SkipDotEntry ||
            action == CleanupPathAction::SkipFilteredOut ||
            action == CleanupPathAction::SkipInvalidName) {
            continue;
        }

        const auto childActual = dirActual / std::filesystem::path(name);
        const std::string childUtf8 = WideToUtf8(childActual.wstring());
        const std::wstring childNorm = JoinNormalizedChild(dirNorm, name);

        switch (action) {
        case CleanupPathAction::SkipReparsePoint:
            ++item.skippedReparse;
            AddSample(item, "[reparse/junction пропущен] " + childUtf8);
            break;
        case CleanupPathAction::SkipProtected:
            ++item.skippedProtected;
            AddSample(item, "[защищённый путь пропущен] " + childUtf8);
            break;
        case CleanupPathAction::SkipDepthLimit:
            budget.capReached = true;
            AddSample(item, "[предел глубины] " + childUtf8);
            break;
        case CleanupPathAction::RecurseDirectory: {
            WalkDirectoryLevel(policy, childActual, childNorm, depth + 1, dryRun, item, budget);
            if (!dryRun && policy.removeEmptyChildDirs && !budget.capReached) {
                const std::wstring lp = LongPathLiteral(childActual);
                if (::RemoveDirectoryW(lp.c_str())) {
                    ++item.removedDirs;
                } else {
                    const DWORD code = ::GetLastError();
                    // Non-empty (locked/skipped children remain) or vanished dirs are normal outcomes.
                    if (code != ERROR_DIR_NOT_EMPTY && !IsBenignBusyCode(code) && !IsMissingCode(code)) {
                        AddSample(item, "[папка оставлена: " + std::to_string(code) + "] " + childUtf8);
                    }
                }
            }
            break;
        }
        case CleanupPathAction::DeleteFile: {
            ++item.candidateFiles;
            item.candidateBytes += size;
            if (dryRun) break;

            const std::wstring lp = LongPathLiteral(childActual);
            bool deleted = (::DeleteFileW(lp.c_str()) != 0);
            DWORD code = deleted ? ERROR_SUCCESS : ::GetLastError();
            // MS Learn DeleteFileW: read-only files fail with ERROR_ACCESS_DENIED unless read-only is cleared first.
            if (!deleted && code == ERROR_ACCESS_DENIED &&
                (fd.dwFileAttributes & FILE_ATTRIBUTE_READONLY) != 0) {
                DWORD cleared = fd.dwFileAttributes & ~FILE_ATTRIBUTE_READONLY;
                if (cleared == 0) cleared = FILE_ATTRIBUTE_NORMAL;
                if (::SetFileAttributesW(lp.c_str(), cleared)) {
                    deleted = (::DeleteFileW(lp.c_str()) != 0);
                    code = deleted ? ERROR_SUCCESS : ::GetLastError();
                } else {
                    code = ::GetLastError();
                }
            }
            if (deleted) {
                ++item.deletedFiles;
                item.deletedBytes += size;
                AddSample(item, childUtf8);
            } else if (IsMissingCode(code)) {
                // Already removed by its owner between enumeration and delete.
            } else if (IsBenignBusyCode(code)) {
                ++item.skippedLocked;
                AddSample(item, "[занят / заблокирован, код " + std::to_string(code) + "] " + childUtf8);
            } else {
                ++item.failed;
                AddError(item, MakeLastError("DeleteFileW(" + childUtf8 + ")", code).Describe());
            }
            break;
        }
        case CleanupPathAction::SkipDotEntry:
        case CleanupPathAction::SkipInvalidName:
        case CleanupPathAction::SkipFilteredOut:
            break;
        }
    } while (!budget.capReached && ::FindNextFileW(h.Get(), &fd) != 0);

    if (!budget.capReached) {
        const DWORD enumErr = ::GetLastError();
        if (enumErr != ERROR_NO_MORE_FILES && !IsMissingCode(enumErr)) {
            AddSample(item, "[обход прерван: код " + std::to_string(enumErr) + "] " + WideToUtf8(dirActual.wstring()));
        }
    }
}

void ProcessDirectoryTarget(
    CleanupTarget target,
    const SafetyContext& sc,
    bool dryRun,
    CleanupItemResult& item,
    WalkBudget& budget) {
    item.target = target;
    auto roots = ResolveRootsFor(target);
    // If %TEMP% points inside LocalAppData\Temp (e.g. ...\Temp\1), walking the outer root already
    // covers the nested one; drop nested duplicates so files are never double-counted or deleted twice.
    std::vector<bool> covered(roots.norms.size(), false);
    for (size_t i = 0; i < roots.norms.size(); ++i) {
        for (size_t j = 0; j < roots.norms.size(); ++j) {
            if (i != j && roots.norms[i] != roots.norms[j] &&
                IsPathWithinNormalized(roots.norms[j], roots.norms[i])) {
                covered[i] = true;
                break;
            }
        }
    }
    ResolvedTargetRoots effective;
    effective.prefetchPfOnly = roots.prefetchPfOnly;
    effective.removeEmptyChildDirs = roots.removeEmptyChildDirs;
    for (size_t i = 0; i < roots.paths.size(); ++i) {
        if (covered[i]) continue;
        effective.paths.push_back(roots.paths[i]);
        effective.norms.push_back(roots.norms[i]);
    }
    roots = std::move(effective);
    item.rootDisplay = JoinDisplayPaths(roots.paths);
    if (roots.paths.empty()) {
        ++item.failed;
        AddError(item, "не удалось определить системную папку цели через KnownFolder/Win32 API");
        return;
    }
    if (target == CleanupTarget::Prefetch && !IsProcessElevated()) {
        ++item.failed;
        AddError(item, "для чтения/очистки %WINDIR%\\Prefetch требуются права Администратора");
        return;
    }

    bool sawProtectedInside = false;
    CleanupWalkPolicy policy;
    policy.expectedRoots = roots.norms;
    policy.protectedPaths = sc.protectedPaths;
    policy.forbiddenRoots = sc.forbiddenRoots;
    policy.prefetchPfOnly = roots.prefetchPfOnly;
    policy.removeEmptyChildDirs = roots.removeEmptyChildDirs;

    for (size_t i = 0; i < roots.paths.size() && !budget.capReached; ++i) {
        policy.root = roots.norms[i];
        std::string why;
        if (!ValidateCleanupRoot(policy, why)) {
            ++item.failed;
            AddError(item, WideToUtf8(roots.paths[i].wstring()) + ": " + why);
            continue;
        }
        for (const auto& prot : sc.protectedPaths) {
            if (prot != policy.root && IsPathWithinNormalized(policy.root, prot)) {
                sawProtectedInside = true;
            }
        }
        const std::wstring lp = LongPathLiteral(roots.paths[i]);
        const DWORD attrs = ::GetFileAttributesW(lp.c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES) {
            const DWORD code = ::GetLastError();
            if (IsMissingCode(code)) continue;
            if (IsBenignBusyCode(code)) {
                ++item.skippedLocked;
                AddSample(item, "[нет доступа к корню] " + WideToUtf8(roots.paths[i].wstring()));
            } else {
                ++item.failed;
                AddError(item, MakeLastError("GetFileAttributesW(" + WideToUtf8(roots.paths[i].wstring()) + ")", code).Describe());
            }
            continue;
        }
        if ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 || (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            ++item.failed;
            AddError(item, "корень цели не является обычной локальной папкой (reparse point отклонён): " +
                               WideToUtf8(roots.paths[i].wstring()));
            continue;
        }
        item.present = true;
        WalkDirectoryLevel(policy, roots.paths[i], roots.norms[i], 0, dryRun, item, budget);
    }

    if (target == CleanupTarget::RecentJumpLists) {
        if (!dryRun && item.present) {
            // MS Learn SHAddToRecentDocs: pv == NULL clears all recent/frequent usage data (Recent + Jump Lists).
            ::SHAddToRecentDocs(SHARD_PATHW, nullptr);
            item.executed = true;
        }
        item.note = "SHAddToRecentDocs(NULL) + файлы Recent / AutomaticDestinations / CustomDestinations; "
                    "сами системные папки сохраняются.";
    } else if (target == CleanupTarget::Prefetch) {
        item.note = "Удаляются только *.pf верхнего уровня; SysMain/EnablePrefetcher не меняются, "
                    "ReadyBoot, Layout.ini и *.db сохраняются.";
    } else {
        item.executed = !dryRun && item.present;
    }
    if (sawProtectedInside) {
        if (!item.note.empty()) item.note += " ";
        item.note += "Подпапка с программой/бэкапами Spoof внутри цели защищена и пропускается.";
    }
}

void ProcessExplorerMru(bool dryRun, CleanupItemResult& item) {
    item.target = CleanupTarget::ExplorerMru;
    item.rootDisplay = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer (RecentDocs, RunMRU, TypedPaths, WordWheelQuery, ComDlg32)";
    item.present = true;
    for (const wchar_t* subkey : kExplorerMruSubkeys) {
        UniqueHKey key;
        const LSTATUS op = ::RegOpenKeyExW(HKEY_CURRENT_USER, subkey, 0,
                                           KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS | KEY_WOW64_64KEY, key.Put());
        if (op == ERROR_FILE_NOT_FOUND || op == ERROR_PATH_NOT_FOUND) {
            continue;
        }
        if (op != ERROR_SUCCESS) {
            ++item.failed;
            AddError(item, MakeLastError("RegOpenKeyExW(HKCU\\" + WideToUtf8(subkey) + ")", static_cast<DWORD>(op)).Describe());
            continue;
        }
        DWORD subKeys = 0;
        DWORD values = 0;
        const LSTATUS qi = ::RegQueryInfoKeyW(key.Get(), nullptr, nullptr, nullptr,
                                              &subKeys, nullptr, nullptr, &values,
                                              nullptr, nullptr, nullptr, nullptr);
        if (qi != ERROR_SUCCESS) {
            subKeys = 0;
            values = 0;
        }
        key.Reset();
        const uint64_t entries = static_cast<uint64_t>(values) + static_cast<uint64_t>(subKeys);
        item.candidateFiles += entries;
        if (dryRun) continue;

        // RegDeleteTreeW removes the MRU key, its values and per-extension subkeys; Windows recreates it on demand.
        const LSTATUS del = ::RegDeleteTreeW(HKEY_CURRENT_USER, subkey);
        if (del == ERROR_SUCCESS) {
            item.executed = true;
            item.registryKeysCleared += 1ull + static_cast<uint64_t>(subKeys);
            item.registryValuesCleared += values;
            item.deletedFiles += entries;
            AddSample(item, "HKCU\\" + WideToUtf8(subkey) + " (значений: " + std::to_string(values) +
                                ", подразделов: " + std::to_string(subKeys) + ")");
        } else if (del == ERROR_FILE_NOT_FOUND || del == ERROR_PATH_NOT_FOUND) {
            item.executed = true;
        } else if (IsBenignBusyCode(static_cast<DWORD>(del))) {
            ++item.skippedLocked;
            AddSample(item, "[занят раздел HKCU] " + WideToUtf8(subkey));
        } else {
            ++item.failed;
            AddError(item, MakeLastError("RegDeleteTreeW(HKCU\\" + WideToUtf8(subkey) + ")",
                                         static_cast<DWORD>(del)).Describe());
        }
    }
    item.note = "Explorer кэширует часть MRU в памяти до перелогина; explorer.exe принудительно не завершается.";
}

void ProcessRecycleBin(bool dryRun, CleanupItemResult& item) {
    item.target = CleanupTarget::RecycleBin;
    item.rootDisplay = "Recycle Bin (all fixed drives)";
    SHQUERYRBINFO qi{};
    qi.cbSize = sizeof(qi);
    const HRESULT qhr = ::SHQueryRecycleBinW(nullptr, &qi);
    if (FAILED(qhr)) {
        ++item.failed;
        AddError(item, MakeHresult("SHQueryRecycleBinW", qhr).Describe());
        return;
    }
    item.present = true;
    item.candidateFiles = qi.i64NumItems > 0 ? static_cast<uint64_t>(qi.i64NumItems) : 0;
    item.candidateBytes = qi.i64Size > 0 ? static_cast<uint64_t>(qi.i64Size) : 0;
    item.note = "Количество и размер — по SHQueryRecycleBinW (оценка Shell). Удаление необратимо.";
    if (dryRun) return;

    const HRESULT hr = ::SHEmptyRecycleBinW(nullptr, nullptr,
                                            SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND);
    if (SUCCEEDED(hr)) {
        item.executed = true;
        item.deletedFiles = item.candidateFiles;
        item.deletedBytes = item.candidateBytes;
        AddSample(item, "SHEmptyRecycleBinW succeeded");
    } else {
        ++item.failed;
        AddError(item, MakeHresult("SHEmptyRecycleBinW", hr).Describe());
    }
}

CleanupReport RunInternal(const CleanupSelection& selection, bool dryRun, const TraceCleaner::ProgressFn& onItem) {
    ComApartmentGuard com(true); // SHAddToRecentDocs / Recycle Bin shell calls from worker threads
    CleanupReport report;
    report.dryRun = dryRun;
    report.createdUtc = GetUtcTimestampIso8601();
    std::string compact;
    for (const char c : report.createdUtc) {
        if ((c >= '0' && c <= '9') || c == 'T' || c == 'Z') compact.push_back(c);
    }
    std::array<uint8_t, 4> entropy{};
    FillRandomBytes(entropy);
    report.runId = compact + "_" + HexEncode(entropy);

    if (!selection.Any()) {
        CleanupItemResult item;
        ++item.failed;
        AddError(item, "не выбрана ни одна категория очистки");
        report.items.push_back(std::move(item));
        FinalizeCleanupReport(report);
        return report;
    }

    std::optional<TransactionLock> txLock;
    if (!dryRun) {
        WinError lockErr;
        bool abandoned = false;
        txLock = TransactionLock::Acquire(kLockWaitMs, abandoned, lockErr);
        if (!txLock) {
            CleanupItemResult item;
            for (const auto t : AllCleanupTargets()) {
                if (selection.Enabled(t)) { item.target = t; break; }
            }
            ++item.failed;
            AddError(item, "очистка не запущена (общий мьютекс операций): " + lockErr.Describe());
            report.items.push_back(std::move(item));
            FinalizeCleanupReport(report);
            return report;
        }
    }

    const SafetyContext sc = BuildSafetyContext();
    WalkBudget budget;
    for (const auto t : AllCleanupTargets()) {
        if (!selection.Enabled(t)) continue;
        CleanupItemResult item;
        if (t == CleanupTarget::ExplorerMru) {
            ProcessExplorerMru(dryRun, item);
        } else if (t == CleanupTarget::RecycleBin) {
            ProcessRecycleBin(dryRun, item);
        } else {
            ProcessDirectoryTarget(t, sc, dryRun, item, budget);
        }
        if (onItem) onItem(item);
        report.items.push_back(std::move(item));
        if (budget.capReached) {
            // Global traversal budget exhausted: stop safely and flag an incomplete scan/run.
            break;
        }
    }
    report.capReached = budget.capReached;
    FinalizeCleanupReport(report);

    if (!dryRun) {
        WinError logErr;
        if (const auto dir = TraceCleaner::CleanupLogsRoot(logErr, true)) {
            const auto fileName = Utf8ToWide("cleanup_" + report.runId + ".json").value_or(L"cleanup.json");
            const auto outPath = *dir / fileName;
            const std::string jsonText = TraceCleaner::SerializeReportJson(report);
            if (FileJournal::WriteRestrictedUtf8FileAtomic(outPath, jsonText, logErr)) {
                report.logPath = WideToUtf8(outPath.wstring());
            } else {
                report.logError = logErr.Describe();
            }
        } else {
            report.logError = logErr.Describe();
        }
        if (!report.logError.empty()) {
            report.summary += " Не удалось сохранить JSON-отчёт: " + report.logError;
        }
    }
    return report;
}

} // namespace

std::vector<CleanupTargetDescription> TraceCleaner::DescribeTargets() {
    const auto defaults = CleanupSelection::Default();
    std::vector<CleanupTargetDescription> out;
    out.reserve(AllCleanupTargets().size());
    for (const auto t : AllCleanupTargets()) {
        CleanupTargetDescription d;
        d.target = t;
        d.labelRu = CleanupTargetLabelRu(t);
        d.hintRu = CleanupTargetHintRu(t);
        d.defaultEnabled = defaults.Enabled(t);
        if (t == CleanupTarget::ExplorerMru) {
            d.resolvedPaths.push_back("HKCU\\...\\Explorer\\{RecentDocs, RunMRU, TypedPaths, WordWheelQuery, ComDlg32}");
        } else if (t == CleanupTarget::RecycleBin) {
            d.resolvedPaths.push_back("Корзина на всех локальных дисках");
        } else {
            const auto roots = ResolveRootsFor(t);
            for (const auto& p : roots.paths) d.resolvedPaths.push_back(WideToUtf8(p.wstring()));
            if (d.resolvedPaths.empty()) d.resolvedPaths.push_back("<не удалось определить путь>");
        }
        d.requiresElevation = (t == CleanupTarget::Prefetch || t == CleanupTarget::WindowsTemp ||
                               t == CleanupTarget::WerReports);
        out.push_back(std::move(d));
    }
    return out;
}

CleanupReport TraceCleaner::Scan(const CleanupSelection& selection, const ProgressFn& onItem) {
    return RunInternal(selection, true, onItem);
}

CleanupReport TraceCleaner::Execute(const CleanupSelection& selection, const ProgressFn& onItem) {
    return RunInternal(selection, false, onItem);
}

std::optional<std::filesystem::path> TraceCleaner::CleanupLogsRoot(WinError& err, bool create) {
    err.Clear();
    const auto pd = KnownFolder(FOLDERID_ProgramData);
    if (!pd) {
        err = MakeLastError("SHGetKnownFolderPath(FOLDERID_ProgramData)", ERROR_PATH_NOT_FOUND);
        return std::nullopt;
    }
    const auto dir = *pd / L"Spoof" / L"CleanupLogs";
    if (create && !FileJournal::EnsureRestrictedDirectory(dir, err)) {
        return std::nullopt;
    }
    return dir;
}

std::string TraceCleaner::SerializeReportJson(const CleanupReport& report) {
    using nlohmann::json;
    json items = json::array();
    for (const auto& it : report.items) {
        items.push_back({
            {"target", ToString(it.target)},
            {"root", it.rootDisplay},
            {"present", it.present},
            {"executed", it.executed},
            {"candidate_files", it.candidateFiles},
            {"candidate_bytes", it.candidateBytes},
            {"deleted_files", it.deletedFiles},
            {"deleted_bytes", it.deletedBytes},
            {"removed_empty_dirs", it.removedDirs},
            {"registry_keys_cleared", it.registryKeysCleared},
            {"registry_values_cleared", it.registryValuesCleared},
            {"skipped_locked_or_denied", it.skippedLocked},
            {"skipped_reparse_points", it.skippedReparse},
            {"skipped_protected", it.skippedProtected},
            {"failed", it.failed},
            {"note", it.note},
            {"samples_capped", it.samples},
            {"errors_capped", it.errors}
        });
    }
    json root = {
        {"schema_version", "spoof.cleanup_report/1.0.0"},
        {"run_id", report.runId},
        {"created_utc", report.createdUtc},
        {"dry_run", report.dryRun},
        {"non_restorable_by_design", true},
        {"ok", report.ok},
        {"walk_cap_reached", report.capReached},
        {"summary", report.summary},
        {"totals", {
            {"candidate_files", report.totalCandidateFiles},
            {"candidate_bytes", report.totalCandidateBytes},
            {"deleted_files", report.totalDeletedFiles},
            {"deleted_bytes", report.totalDeletedBytes},
            {"skipped_locked_or_denied", report.totalSkippedLocked},
            {"failed", report.totalFailed}
        }},
        {"items", std::move(items)},
        {"boundaries", json::array({
            "Paths resolved only from SHGetKnownFolderPath / GetTempPathW / GetWindowsDirectoryW / fixed HKCU Explorer MRU subkeys",
            "UNC/network roots, drive roots, %WINDIR%/System32 roots refused",
            "%ProgramData%\\Spoof (restore points, WAL, cleanup logs), executable directory, config directory and cwd protected",
            "Reparse points (junctions/symlinks) never followed or unlinked",
            "Prefetch: top-level *.pf only; SysMain service and EnablePrefetcher untouched; ReadyBoot/Layout.ini/*.db kept",
            "Busy/locked files skipped; no handle forcing, no process kill (explorer.exe kept), no service stop",
            "No Windows Event Log clearing, no Defender/security changes, no game/anti-cheat files, no shell commands, no network"
        })}
    };
    return root.dump(2);
}

} // namespace spoof::win
