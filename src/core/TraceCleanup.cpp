#include "spoof/TraceCleanup.hpp"

#include "spoof/Generators.hpp"

#include <algorithm>
#include <array>
#include <cstdio>

namespace spoof {

namespace {

bool IsAsciiAlpha(wchar_t c) {
    return (c >= L'A' && c <= L'Z') || (c >= L'a' && c <= L'z');
}

bool IsDriveSep(wchar_t c) {
    return c == L'\\' || c == L'/';
}

wchar_t LowerAsciiW(wchar_t c) {
    return (c >= L'A' && c <= L'Z') ? static_cast<wchar_t>(c - L'A' + L'a') : c;
}

bool EqInsensitive(std::wstring_view a, std::wstring_view b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (LowerAsciiW(a[i]) != LowerAsciiW(b[i])) return false;
    }
    return true;
}

} // namespace

const std::vector<CleanupTarget>& AllCleanupTargets() {
    static const std::vector<CleanupTarget> kAll = {
        CleanupTarget::UserTemp,
        CleanupTarget::WindowsTemp,
        CleanupTarget::RecentJumpLists,
        CleanupTarget::Prefetch,
        CleanupTarget::ExplorerMru,
        CleanupTarget::WerReports,
        CleanupTarget::RecycleBin
    };
    return kAll;
}

CleanupSelection CleanupSelection::Default() { return CleanupSelection{}; }

CleanupSelection CleanupSelection::None() {
    CleanupSelection s;
    for (const auto t : AllCleanupTargets()) s.Set(t, false);
    return s;
}

CleanupSelection CleanupSelection::All() {
    CleanupSelection s;
    for (const auto t : AllCleanupTargets()) s.Set(t, true);
    return s;
}

bool CleanupSelection::Any() const {
    for (const auto t : AllCleanupTargets()) {
        if (Enabled(t)) return true;
    }
    return false;
}

bool CleanupSelection::Enabled(CleanupTarget t) const {
    switch (t) {
    case CleanupTarget::UserTemp: return userTemp;
    case CleanupTarget::WindowsTemp: return windowsTemp;
    case CleanupTarget::RecentJumpLists: return recentJumpLists;
    case CleanupTarget::Prefetch: return prefetch;
    case CleanupTarget::ExplorerMru: return explorerMru;
    case CleanupTarget::WerReports: return werReports;
    case CleanupTarget::RecycleBin: return recycleBin;
    }
    return false;
}

void CleanupSelection::Set(CleanupTarget t, bool enabled) {
    switch (t) {
    case CleanupTarget::UserTemp: userTemp = enabled; break;
    case CleanupTarget::WindowsTemp: windowsTemp = enabled; break;
    case CleanupTarget::RecentJumpLists: recentJumpLists = enabled; break;
    case CleanupTarget::Prefetch: prefetch = enabled; break;
    case CleanupTarget::ExplorerMru: explorerMru = enabled; break;
    case CleanupTarget::WerReports: werReports = enabled; break;
    case CleanupTarget::RecycleBin: recycleBin = enabled; break;
    }
}

std::string_view ToString(CleanupTarget t) {
    switch (t) {
    case CleanupTarget::UserTemp: return "user_temp";
    case CleanupTarget::WindowsTemp: return "windows_temp";
    case CleanupTarget::RecentJumpLists: return "recent_jumplists";
    case CleanupTarget::Prefetch: return "prefetch";
    case CleanupTarget::ExplorerMru: return "explorer_mru";
    case CleanupTarget::WerReports: return "wer_reports";
    case CleanupTarget::RecycleBin: return "recycle_bin";
    }
    return "user_temp";
}

std::optional<CleanupTarget> CleanupTargetFromString(std::string_view s) {
    const std::string norm = ToLowerAscii(TrimAscii(s));
    for (const auto t : AllCleanupTargets()) {
        if (norm == ToString(t)) return t;
    }
    // Friendly short aliases for CLI convenience.
    if (norm == "temp") return CleanupTarget::UserTemp;
    if (norm == "wintemp" || norm == "win_temp") return CleanupTarget::WindowsTemp;
    if (norm == "recent") return CleanupTarget::RecentJumpLists;
    if (norm == "mru") return CleanupTarget::ExplorerMru;
    if (norm == "wer") return CleanupTarget::WerReports;
    return std::nullopt;
}

std::string_view CleanupTargetLabelRu(CleanupTarget t) {
    switch (t) {
    case CleanupTarget::UserTemp: return "Temp пользователя";
    case CleanupTarget::WindowsTemp: return "Temp Windows";
    case CleanupTarget::RecentJumpLists: return "Recent и списки переходов";
    case CleanupTarget::Prefetch: return "Prefetch (*.pf)";
    case CleanupTarget::ExplorerMru: return "История Проводника (MRU)";
    case CleanupTarget::WerReports: return "Отчёты об ошибках (WER)";
    case CleanupTarget::RecycleBin: return "Корзина (все диски)";
    }
    return "";
}

std::string_view CleanupTargetHintRu(CleanupTarget t) {
    switch (t) {
    case CleanupTarget::UserTemp:
        return "%LOCALAPPDATA%\\Temp и %TEMP%. Занятые файлы пропускаются.";
    case CleanupTarget::WindowsTemp:
        return "%WINDIR%\\Temp. Системные/открытые файлы, которые заняты службами, пропускаются.";
    case CleanupTarget::RecentJumpLists:
        return "SHAddToRecentDocs(NULL) + Recent, AutomaticDestinations, CustomDestinations.";
    case CleanupTarget::Prefetch:
        return "Только %WINDIR%\\Prefetch\\*.pf. SysMain НЕ отключается; ReadyBoot, Layout.ini и *.db не трогаются.";
    case CleanupTarget::ExplorerMru:
        return "HKCU Explorer: RecentDocs, RunMRU, TypedPaths, ComDlg32, WordWheelQuery. Проводник не завершается.";
    case CleanupTarget::WerReports:
        return "Очереди/архивы отчётов Windows Error Reporting в ProgramData и LocalAppData.";
    case CleanupTarget::RecycleBin:
        return "SHEmptyRecycleBinW. Необратимо удаляет файлы, которые ты сам отправил в Корзину.";
    }
    return "";
}

bool ParseCleanupTargetList(std::string_view csv, CleanupSelection& out, std::string& error) {
    error.clear();
    const std::string trimmed = TrimAscii(csv);
    if (trimmed.empty()) {
        error = "empty cleanup target list";
        return false;
    }
    CleanupSelection parsed = CleanupSelection::None();
    size_t pos = 0;
    size_t count = 0;
    while (pos <= trimmed.size()) {
        size_t sep = trimmed.find_first_of(",;", pos);
        const std::string token = TrimAscii(std::string_view(trimmed).substr(
            pos, sep == std::string::npos ? std::string::npos : sep - pos));
        if (token.empty()) {
            error = "empty token in cleanup target list";
            return false;
        }
        const std::string lower = ToLowerAscii(token);
        if (count == 0 && (lower == "default" || lower == "all" || lower == "none")) {
            if (sep != std::string::npos) {
                error = "'" + lower + "' must be used alone";
                return false;
            }
            if (lower == "default") parsed = CleanupSelection::Default();
            else if (lower == "all") parsed = CleanupSelection::All();
            else {
                error = "no cleanup targets selected ('none')";
                return false;
            }
            out = parsed;
            return true;
        }
        const auto target = CleanupTargetFromString(lower);
        if (!target) {
            error = "unknown cleanup target '" + token + "'";
            return false;
        }
        parsed.Set(*target, true);
        ++count;
        if (sep == std::string::npos) break;
        pos = sep + 1;
    }
    if (!parsed.Any()) {
        error = "no cleanup targets selected";
        return false;
    }
    out = parsed;
    return true;
}

std::string FormatCleanupSelectionCsv(const CleanupSelection& sel) {
    std::string out;
    for (const auto t : AllCleanupTargets()) {
        if (!sel.Enabled(t)) continue;
        if (!out.empty()) out.push_back(',');
        out += ToString(t);
    }
    return out.empty() ? "none" : out;
}

std::wstring NormalizeWinPathForCompare(std::wstring_view path) {
    std::wstring s;
    s.reserve(path.size() + 1);
    for (wchar_t c : path) {
        if (c == L'\0') break;
        s.push_back(IsDriveSep(c) ? L'\\' : c);
    }
    // Trim whitespace around the whole path; Win32 file names cannot end with space/dot in normal form,
    // but we do NOT rewrite interior component names — comparison is conservative.
    while (!s.empty() && s.front() == L' ') s.erase(s.begin());
    while (!s.empty() && s.back() == L' ') s.pop_back();

    bool unc = false;
    if (s.rfind(L"\\\\?\\UNC\\", 0) == 0 || s.rfind(L"\\\\?\\unc\\", 0) == 0) {
        unc = true;
        s = L"\\\\" + s.substr(8);
    } else if (s.rfind(L"\\\\?\\", 0) == 0) {
        s = s.substr(4);
    } else if (s.rfind(L"\\\\", 0) == 0) {
        unc = true;
    }

    std::wstring prefix;
    std::wstring rest;
    if (!unc && s.size() >= 2 && IsAsciiAlpha(s[0]) && s[1] == L':') {
        prefix.push_back(LowerAsciiW(s[0]));
        prefix.push_back(L':');
        rest = s.substr(2);
    } else if (unc) {
        prefix = L"\\\\";
        rest = s.substr(2);
    } else {
        rest = s;
    }

    std::vector<std::wstring> parts;
    size_t pos = 0;
    while (pos <= rest.size()) {
        const size_t sep = rest.find(L'\\', pos);
        const auto comp = rest.substr(pos, sep == std::wstring::npos ? std::wstring::npos : sep - pos);
        if (comp.empty() || comp == L".") {
            // skip duplicate separators and current-dir components
        } else {
            std::wstring lowered;
            lowered.reserve(comp.size());
            for (wchar_t c : comp) lowered.push_back(LowerAsciiW(c));
            parts.push_back(std::move(lowered));
        }
        if (sep == std::wstring::npos) break;
        pos = sep + 1;
    }

    std::wstring out = prefix;
    if (!unc && !prefix.empty()) out.push_back(L'\\');
    for (size_t i = 0; i < parts.size(); ++i) {
        if (i > 0) out.push_back(L'\\');
        out += parts[i];
    }
    return out;
}

bool IsLocalAbsoluteDrivePath(std::wstring_view normalized) {
    return normalized.size() >= 3 && IsAsciiAlpha(normalized[0]) &&
           normalized[1] == L':' && normalized[2] == L'\\';
}

bool IsDriveRootPath(std::wstring_view normalized) {
    return normalized.size() == 3 && IsLocalAbsoluteDrivePath(normalized);
}

bool IsPathWithinNormalized(std::wstring_view normalizedBase, std::wstring_view normalizedCandidate) {
    if (normalizedBase.empty() || normalizedCandidate.empty()) return false;
    if (normalizedBase == normalizedCandidate) return true;
    if (normalizedBase.back() == L'\\') {
        return normalizedCandidate.size() > normalizedBase.size() &&
               normalizedCandidate.substr(0, normalizedBase.size()) == normalizedBase;
    }
    return normalizedCandidate.size() > normalizedBase.size() + 1 &&
           normalizedCandidate.substr(0, normalizedBase.size()) == normalizedBase &&
           normalizedCandidate[normalizedBase.size()] == L'\\';
}

std::wstring JoinNormalizedChild(std::wstring_view normalizedParent, std::wstring_view childName) {
    std::wstring out(normalizedParent);
    if (out.empty() || out.back() != L'\\') out.push_back(L'\\');
    for (wchar_t c : childName) {
        if (c == L'/') c = L'\\';
        out.push_back(LowerAsciiW(c));
    }
    return out;
}

bool HasCaseInsensitiveExtension(std::wstring_view fileName, std::wstring_view extWithDot) {
    if (fileName.size() <= extWithDot.size()) return false;
    return EqInsensitive(fileName.substr(fileName.size() - extWithDot.size()), extWithDot);
}

bool ValidateCleanupRoot(const CleanupWalkPolicy& policy, std::string& reason) {
    reason.clear();
    const std::wstring& root = policy.root;
    if (!IsLocalAbsoluteDrivePath(root)) {
        reason = "cleanup root must be a local absolute drive path (UNC/network/relative roots refused)";
        return false;
    }
    if (IsDriveRootPath(root)) {
        reason = "refusing drive root as cleanup target";
        return false;
    }
    // No unresolved traversal or root on a different drive from every expected root.
    if (root.find(L"\\..\\") != std::wstring::npos || root.ends_with(L"\\..")) {
        reason = "cleanup root contains '..' traversal";
        return false;
    }
    bool matched = false;
    for (const auto& expected : policy.expectedRoots) {
        if (expected == root) {
            matched = true;
            break;
        }
    }
    if (!matched) {
        reason = "cleanup root is not in the OS-resolved allowlist for this target";
        return false;
    }
    for (const auto& forbidden : policy.forbiddenRoots) {
        if (forbidden.empty()) continue;
        // Refuse if our cleanup root IS a forbidden root or is an ANCESTOR of one
        // (e.g. C:\ or C:\Windows would contain System32).
        if (IsPathWithinNormalized(root, forbidden)) {
            reason = "cleanup root overlaps a protected Windows root";
            return false;
        }
    }
    for (const auto& prot : policy.protectedPaths) {
        if (prot.empty()) continue;
        // Refuse if our root IS or lies INSIDE Spoof's store / exe dir / config dir. When instead a
        // protected directory (e.g. exeDir) lives inside Temp, ClassifyChildEntry skips that subtree.
        if (IsPathWithinNormalized(prot, root)) {
            reason = "cleanup root equals or lies inside a protected Spoof/application directory";
            return false;
        }
    }
    return true;
}

CleanupPathAction ClassifyChildEntry(
    const CleanupWalkPolicy& policy,
    std::wstring_view normalizedParent,
    std::wstring_view entryName,
    bool isDirectory,
    bool isReparsePoint,
    size_t childDepth) {
    if (entryName.empty() || entryName == L"." || entryName == L"..") {
        return CleanupPathAction::SkipDotEntry;
    }
    // FindFirstFileW returns a single name component; reject separators/colons/NUL defensively.
    for (wchar_t c : entryName) {
        if (c == L'\0' || c == L'\\' || c == L'/' || c == L':') {
            return CleanupPathAction::SkipInvalidName;
        }
    }
    if (!IsPathWithinNormalized(policy.root, normalizedParent)) {
        return CleanupPathAction::SkipProtected;
    }
    const std::wstring child = JoinNormalizedChild(normalizedParent, entryName);
    if (!IsPathWithinNormalized(policy.root, child) || child == policy.root) {
        return CleanupPathAction::SkipProtected;
    }
    for (const auto& prot : policy.protectedPaths) {
        if (prot.empty()) continue;
        if (IsPathWithinNormalized(prot, child) || IsPathWithinNormalized(child, prot)) {
            return CleanupPathAction::SkipProtected;
        }
    }
    for (const auto& forbidden : policy.forbiddenRoots) {
        if (forbidden.empty()) continue;
        // Approved roots such as C:\Windows\Temp legitimately live inside C:\Windows; what must never
        // happen is deleting/containing a forbidden root itself (C:\, C:\Windows, System32, profile root).
        if (IsPathWithinNormalized(child, forbidden)) {
            return CleanupPathAction::SkipProtected;
        }
    }
    // Reparse points (junctions/symlinks) are never followed and never unlinked here.
    if (isReparsePoint) {
        return CleanupPathAction::SkipReparsePoint;
    }
    if (policy.prefetchPfOnly) {
        if (isDirectory || !HasCaseInsensitiveExtension(entryName, L".pf")) {
            return CleanupPathAction::SkipFilteredOut;
        }
        return CleanupPathAction::DeleteFile;
    }
    if (isDirectory) {
        return childDepth > policy.maxDepth ? CleanupPathAction::SkipDepthLimit
                                            : CleanupPathAction::RecurseDirectory;
    }
    return CleanupPathAction::DeleteFile;
}

void FinalizeCleanupReport(CleanupReport& report) {
    report.totalCandidateFiles = 0;
    report.totalCandidateBytes = 0;
    report.totalDeletedFiles = 0;
    report.totalDeletedBytes = 0;
    report.totalSkippedLocked = 0;
    report.totalFailed = 0;
    bool allOk = true;
    for (const auto& it : report.items) {
        report.totalCandidateFiles += it.candidateFiles;
        report.totalCandidateBytes += it.candidateBytes;
        report.totalDeletedFiles += it.deletedFiles;
        report.totalDeletedBytes += it.deletedBytes;
        report.totalSkippedLocked += it.skippedLocked;
        report.totalFailed += it.failed;
        if (it.failed > 0 || !it.errors.empty()) allOk = false;
    }
    report.ok = allOk && !report.capReached;

    char bytesBuf[64]{};
    if (report.dryRun) {
        std::snprintf(bytesBuf, sizeof(bytesBuf), "%llu",
                      static_cast<unsigned long long>(report.totalCandidateFiles));
        report.summary = "Сканирование: найдено " + std::string(bytesBuf) + " файл(ов), " +
                         FormatBytesHuman(report.totalCandidateBytes) + ". Ничего не удалено.";
    } else {
        std::snprintf(bytesBuf, sizeof(bytesBuf), "%llu",
                      static_cast<unsigned long long>(report.totalDeletedFiles));
        std::string s = "Очистка: удалено " + std::string(bytesBuf) + " файл(ов), освобождено " +
                        FormatBytesHuman(report.totalDeletedBytes);
        if (report.totalSkippedLocked > 0) {
            s += "; занято/пропущено: " + std::to_string(report.totalSkippedLocked);
        }
        if (report.totalFailed > 0) {
            s += "; ошибок: " + std::to_string(report.totalFailed);
        }
        if (report.capReached) s += "; достигнут предел обхода";
        s += ".";
        report.summary = std::move(s);
    }
}

std::string FormatBytesHuman(uint64_t bytes) {
    static constexpr std::array<const char*, 5> kUnits = {"B", "KB", "MB", "GB", "TB"};
    double v = static_cast<double>(bytes);
    size_t unit = 0;
    while (v >= 1024.0 && unit + 1 < kUnits.size()) {
        v /= 1024.0;
        ++unit;
    }
    char buf[64]{};
    if (unit == 0) {
        std::snprintf(buf, sizeof(buf), "%llu %s", static_cast<unsigned long long>(bytes), kUnits[unit]);
    } else {
        std::snprintf(buf, sizeof(buf), "%.1f %s", v, kUnits[unit]);
    }
    return buf;
}

} // namespace spoof
