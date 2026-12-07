#include "FileJournal.hpp"

#include "spoof/Encoding.hpp"
#include "spoof/Generators.hpp"

#include <aclapi.h>
#include <shlobj.h>

#include <algorithm>
#include <array>
#include <cstring>

namespace spoof::win {

namespace {

constexpr size_t kMaxWalBytes = 8u * 1024u * 1024u;
constexpr wchar_t kTransactionMutexName[] = L"Local\\Spoof.TransactionEngine.Mutex";

bool IsSafeIdentifierComponent(std::string_view s) {
    if (s.empty() || s.size() > 64) return false;
    for (const char c : s) {
        const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                        (c >= '0' && c <= '9') || c == '-' || c == '_';
        if (!ok) return false;
    }
    return true;
}

struct RestrictedSecurityDescriptor {
    PSID adminSid = nullptr;
    PSID systemSid = nullptr;
    PACL dacl = nullptr;
    SECURITY_DESCRIPTOR sd{};
    bool valid = false;

    RestrictedSecurityDescriptor() {
        DWORD adminSize = sizeof(adminBuf_);
        DWORD sysSize = sizeof(sysBuf_);
        if (!::CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, adminBuf_, &adminSize) ||
            !::CreateWellKnownSid(WinLocalSystemSid, nullptr, sysBuf_, &sysSize)) {
            return;
        }
        // In an absolute SECURITY_DESCRIPTOR, SetSecurityDescriptorOwner/Group store raw PSID pointers:
        // the backing SID buffers MUST live as members (not stack locals of this constructor).
        adminSid = static_cast<PSID>(adminBuf_);
        systemSid = static_cast<PSID>(sysBuf_);
        dacl = reinterpret_cast<PACL>(aclStorage_.data());
        const DWORD aclLen = static_cast<DWORD>(aclStorage_.size());
        if (!::InitializeAcl(dacl, aclLen, ACL_REVISION)) {
            return;
        }
        const DWORD inherit = OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE;
        if (!::AddAccessAllowedAceEx(dacl, ACL_REVISION, inherit, GENERIC_ALL, adminSid) ||
            !::AddAccessAllowedAceEx(dacl, ACL_REVISION, inherit, GENERIC_ALL, systemSid)) {
            return;
        }
        // SE_DACL_PROTECTED blocks implicit ACE inheritance from %ProgramData%. Freshly initialized
        // security descriptors have no SACL, so SetSecurityDescriptorSacl (SE_SECURITY_NAME) is unneeded.
        if (!::InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION) ||
            !::SetSecurityDescriptorOwner(&sd, adminSid, FALSE) ||
            !::SetSecurityDescriptorGroup(&sd, systemSid, FALSE) ||
            !::SetSecurityDescriptorDacl(&sd, TRUE, dacl, FALSE) ||
            !::SetSecurityDescriptorControl(&sd, SE_DACL_PROTECTED, SE_DACL_PROTECTED)) {
            return;
        }
        valid = true;
    }

private:
    uint8_t adminBuf_[SECURITY_MAX_SID_SIZE]{};
    uint8_t sysBuf_[SECURITY_MAX_SID_SIZE]{};
    std::array<uint8_t, 1024> aclStorage_{};
};

// Rejects reparse points (symlinks/junctions) and non-Admin/SYSTEM owners on pre-existing folders.
bool VerifyExistingDirectorySecurity(const std::filesystem::path& dir, bool requireDacl, WinError& err) {
    const DWORD attrs = ::GetFileAttributesW(dir.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        err = MakeLastError("not a directory: " + WideToUtf8(dir.wstring()),
                            attrs == INVALID_FILE_ATTRIBUTES ? ::GetLastError() : ERROR_DIRECTORY);
        return false;
    }
    if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        err = MakeLastError("refusing reparse-point directory: " + WideToUtf8(dir.wstring()), ERROR_INVALID_PARAMETER);
        return false;
    }
    if (!requireDacl) {
        return true;
    }

    PSECURITY_DESCRIPTOR pSd = nullptr;
    PSID pOwner = nullptr;
    PACL pDacl = nullptr;
    LocalFreeBuffer sdGuard(nullptr);
    const DWORD st = ::GetNamedSecurityInfoW(
        const_cast<LPWSTR>(dir.c_str()), SE_FILE_OBJECT,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        &pOwner, nullptr, &pDacl, nullptr, &pSd);
    sdGuard = LocalFreeBuffer(pSd);
    if (st != ERROR_SUCCESS || pOwner == nullptr || pDacl == nullptr) {
        err = MakeLastError("GetNamedSecurityInfoW(" + WideToUtf8(dir.wstring()) + ")", st);
        return false;
    }
    if (!::IsWellKnownSid(pOwner, WinBuiltinAdministratorsSid) && !::IsWellKnownSid(pOwner, WinLocalSystemSid)) {
        err = MakeLastError("restore directory owner is neither Administrators nor SYSTEM", ERROR_ACCESS_DENIED);
        return false;
    }

    ACL_SIZE_INFORMATION sizeInfo{};
    if (!::GetAclInformation(pDacl, &sizeInfo, sizeof(sizeInfo), AclSizeInformation)) {
        err = MakeLastError("GetAclInformation", ::GetLastError());
        return false;
    }
    if (sizeInfo.AceCount == 0 || sizeInfo.AceCount > 16) {
        err = MakeLastError("restore directory DACL has unexpected ACE count", ERROR_ACCESS_DENIED);
        return false;
    }
    for (DWORD i = 0; i < sizeInfo.AceCount; ++i) {
        LPVOID pAce = nullptr;
        if (!::GetAce(pDacl, i, &pAce) || pAce == nullptr) {
            err = MakeLastError("GetAce", ::GetLastError());
            return false;
        }
        const auto* header = static_cast<const ACE_HEADER*>(pAce);
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE) {
            err = MakeLastError("restore directory DACL contains non-allow ACE; refusing unsafe store", ERROR_ACCESS_DENIED);
            return false;
        }
        const auto* allow = static_cast<const ACCESS_ALLOWED_ACE*>(pAce);
        const SID* sid = reinterpret_cast<const SID*>(&allow->SidStart);
        if (!::IsWellKnownSid(const_cast<SID*>(sid), WinBuiltinAdministratorsSid) &&
            !::IsWellKnownSid(const_cast<SID*>(sid), WinLocalSystemSid)) {
            err = MakeLastError("restore directory DACL grants access to non-Admin/non-SYSTEM principal",
                                ERROR_ACCESS_DENIED);
            return false;
        }
    }
    return true;
}

bool WriteFileDurableRestricted(const std::filesystem::path& path, std::span<const uint8_t> data, WinError& err) {
    RestrictedSecurityDescriptor sec;
    if (!sec.valid) {
        err = MakeLastError("building restricted SECURITY_DESCRIPTOR", ::GetLastError());
        return false;
    }
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = &sec.sd;

    UniqueHandle h(::CreateFileW(path.c_str(), GENERIC_WRITE, 0, &sa, CREATE_ALWAYS,
                                 FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH, nullptr));
    if (!h) {
        err = MakeLastError("CreateFileW(" + WideToUtf8(path.wstring()) + ")", ::GetLastError());
        return false;
    }
    size_t offset = 0;
    while (offset < data.size()) {
        const DWORD chunk = static_cast<DWORD>(std::min<size_t>(data.size() - offset, 1u << 20));
        DWORD written = 0;
        if (!::WriteFile(h.Get(), data.data() + offset, chunk, &written, nullptr) || written != chunk) {
            err = MakeLastError("WriteFile(" + WideToUtf8(path.wstring()) + ")",
                                written != chunk ? ERROR_WRITE_FAULT : ::GetLastError());
            return false;
        }
        offset += written;
    }
    if (!::FlushFileBuffers(h.Get())) {
        err = MakeLastError("FlushFileBuffers(" + WideToUtf8(path.wstring()) + ")", ::GetLastError());
        return false;
    }
    h.Reset();
    return true;
}

bool ReadFileBounded(const std::filesystem::path& path, size_t maxBytes, bool allowMissing,
                     std::vector<uint8_t>& out, bool& missing, WinError& err) {
    out.clear();
    missing = false;
    UniqueHandle h(::CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                 FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
    if (!h) {
        const DWORD code = ::GetLastError();
        if (allowMissing && (code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND)) {
            missing = true;
            return true;
        }
        err = MakeLastError("CreateFileW(read " + WideToUtf8(path.wstring()) + ")", code);
        return false;
    }
    LARGE_INTEGER size{};
    if (!::GetFileSizeEx(h.Get(), &size) || size.QuadPart < 0 || static_cast<uint64_t>(size.QuadPart) > maxBytes) {
        err = MakeLastError("file size invalid or exceeds bound: " + WideToUtf8(path.wstring()), ERROR_FILE_TOO_LARGE);
        return false;
    }
    out.resize(static_cast<size_t>(size.QuadPart));
    size_t offset = 0;
    while (offset < out.size()) {
        const DWORD chunk = static_cast<DWORD>(std::min<size_t>(out.size() - offset, 1u << 20));
        DWORD got = 0;
        if (!::ReadFile(h.Get(), out.data() + offset, chunk, &got, nullptr) || got != chunk) {
            err = MakeLastError("partial read: " + WideToUtf8(path.wstring()), ERROR_READ_FAULT);
            return false;
        }
        offset += got;
    }
    return true;
}

} // namespace

std::optional<TransactionLock> TransactionLock::Acquire(DWORD timeoutMs, bool& abandonedByCrash, WinError& err) {
    err.Clear();
    abandonedByCrash = false;
    RestrictedSecurityDescriptor sec;
    if (!sec.valid) {
        err = MakeLastError("building mutex SECURITY_DESCRIPTOR", ::GetLastError());
        return std::nullopt;
    }
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = &sec.sd;
    HANDLE raw = ::CreateMutexW(&sa, FALSE, kTransactionMutexName);
    if (raw == nullptr) {
        err = MakeLastError("CreateMutexW", ::GetLastError());
        return std::nullopt;
    }
    const DWORD wait = ::WaitForSingleObject(raw, timeoutMs);
    if (wait == WAIT_TIMEOUT) {
        ::CloseHandle(raw);
        err = MakeLastError("another Spoof transaction is currently running", WAIT_TIMEOUT);
        return std::nullopt;
    }
    if (wait != WAIT_OBJECT_0 && wait != WAIT_ABANDONED) {
        ::CloseHandle(raw);
        err = MakeLastError("WaitForSingleObject(mutex)", ::GetLastError());
        return std::nullopt;
    }
    abandonedByCrash = (wait == WAIT_ABANDONED);
    TransactionLock lock;
    lock.mutex_ = UniqueMutex(raw, true);
    return lock;
}

std::optional<std::filesystem::path> FileJournal::ResolveRestorePointsRoot(WinError& err) {
    err.Clear();
    PWSTR programData = nullptr;
    CoTaskMemBuffer guard;
    const HRESULT hr = ::SHGetKnownFolderPath(FOLDERID_ProgramData, KF_FLAG_DEFAULT, nullptr, &programData);
    guard = CoTaskMemBuffer(programData);
    if (FAILED(hr) || programData == nullptr) {
        err = MakeHresult("SHGetKnownFolderPath(FOLDERID_ProgramData)", hr);
        return std::nullopt;
    }
    std::filesystem::path root = std::filesystem::path(programData) / L"Spoof" / L"RestorePoints";
    if (!EnsureRestrictedDirectory(root, err)) {
        return std::nullopt;
    }
    return root;
}

bool FileJournal::EnsureRestrictedDirectory(const std::filesystem::path& dir, WinError& err) {
    err.Clear();
    RestrictedSecurityDescriptor sec;
    if (!sec.valid) {
        err = MakeLastError("building directory SECURITY_DESCRIPTOR", ::GetLastError());
        return false;
    }
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = &sec.sd;

    std::vector<std::filesystem::path> chain;
    std::filesystem::path cur = dir;
    while (!cur.empty() && cur != cur.root_path()) {
        chain.push_back(cur);
        cur = cur.parent_path();
    }
    std::reverse(chain.begin(), chain.end());
    // ProgramData itself is system-owned; start creating/enforcing our DACL AT %ProgramData%\Spoof
    // (index of the "Spoof" folder itself, NOT its child, otherwise RestorePoints is created before
    // its parent exists and CreateDirectoryW fails with ERROR_PATH_NOT_FOUND).
    size_t startIndex = chain.empty() ? 0 : chain.size() - 1;
    for (size_t i = 1; i < chain.size(); ++i) {
        if (ToLowerAscii(WideToUtf8(chain[i].filename().wstring())) == "spoof") {
            startIndex = i;
            break;
        }
    }
    for (size_t i = startIndex; i < chain.size(); ++i) {
        const auto& part = chain[i];
        const DWORD attrs = ::GetFileAttributesW(part.c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES) {
            const DWORD attrErr = ::GetLastError();
            if (attrErr != ERROR_FILE_NOT_FOUND && attrErr != ERROR_PATH_NOT_FOUND) {
                err = MakeLastError("GetFileAttributesW(" + WideToUtf8(part.wstring()) + ")", attrErr);
                return false;
            }
            if (!::CreateDirectoryW(part.c_str(), &sa)) {
                const DWORD createErr = ::GetLastError();
                if (createErr != ERROR_ALREADY_EXISTS) {
                    err = MakeLastError("CreateDirectoryW(" + WideToUtf8(part.wstring()) + ")", createErr);
                    return false;
                }
            }
        }
        const bool checkDacl = (i >= startIndex);
        if (!VerifyExistingDirectorySecurity(part, checkDacl, err)) {
            return false;
        }
    }
    return true;
}

std::optional<std::filesystem::path> FileJournal::CreateRestorePointDirectory(
    const std::string& restorePointId,
    WinError& err) {
    if (!IsSafeIdentifierComponent(restorePointId)) {
        err = MakeLastError("invalid restorePointId", ERROR_INVALID_NAME);
        return std::nullopt;
    }
    const auto root = ResolveRestorePointsRoot(err);
    if (!root) {
        return std::nullopt;
    }
    const auto wideId = Utf8ToWide(restorePointId);
    if (!wideId) {
        err = MakeLastError("restorePointId UTF-8 conversion", ERROR_NO_UNICODE_TRANSLATION);
        return std::nullopt;
    }
    auto dir = *root / *wideId;
    if (!EnsureRestrictedDirectory(dir, err)) {
        return std::nullopt;
    }
    return dir;
}

std::filesystem::path FileJournal::ManifestPath(const std::filesystem::path& dir) {
    return dir / L"restore_point.json";
}

std::filesystem::path FileJournal::WalPath(const std::filesystem::path& dir) {
    return dir / L"journal.log";
}

bool FileJournal::SaveRestorePointAtomic(
    const std::filesystem::path& restorePointDir,
    const RestorePoint& rp,
    WinError& err) {
    err.Clear();
    const std::string jsonText = SerializeRestorePointJson(rp, true);
    const auto tmpPath = restorePointDir / L"restore_point.json.tmp";
    const auto finalPath = ManifestPath(restorePointDir);
    const auto* bytes = reinterpret_cast<const uint8_t*>(jsonText.data());
    if (!WriteFileDurableRestricted(tmpPath, std::span<const uint8_t>(bytes, jsonText.size()), err)) {
        return false;
    }
    if (!::MoveFileExW(tmpPath.c_str(), finalPath.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        err = MakeLastError("MoveFileExW(atomic manifest commit)", ::GetLastError());
        ::DeleteFileW(tmpPath.c_str());
        return false;
    }
    return true;
}

bool FileJournal::AppendWal(
    const std::filesystem::path& restorePointDir,
    const JournalEntry& entry,
    WinError& err) {
    err.Clear();
    RestrictedSecurityDescriptor sec;
    if (!sec.valid) {
        err = MakeLastError("building WAL SECURITY_DESCRIPTOR", ::GetLastError());
        return false;
    }
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = &sec.sd;

    const std::string line = FormatJournalLine(entry) + "\r\n";
    UniqueHandle h(::CreateFileW(WalPath(restorePointDir).c_str(), FILE_APPEND_DATA, FILE_SHARE_READ, &sa,
                                 OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH, nullptr));
    if (!h) {
        err = MakeLastError("CreateFileW(WAL append)", ::GetLastError());
        return false;
    }
    size_t offset = 0;
    while (offset < line.size()) {
        DWORD written = 0;
        if (!::WriteFile(h.Get(), line.data() + offset, static_cast<DWORD>(line.size() - offset), &written, nullptr) ||
            written == 0) {
            err = MakeLastError("WriteFile(WAL append)", written == 0 ? ERROR_WRITE_FAULT : ::GetLastError());
            return false;
        }
        offset += written;
    }
    if (!::FlushFileBuffers(h.Get())) {
        err = MakeLastError("FlushFileBuffers(WAL)", ::GetLastError());
        return false;
    }
    return true;
}

bool FileJournal::ReadWal(
    const std::filesystem::path& restorePointDir,
    std::vector<JournalEntry>& out,
    bool& droppedTornTail,
    WinError& err) {
    err.Clear();
    out.clear();
    droppedTornTail = false;
    std::vector<uint8_t> raw;
    bool missing = false;
    if (!ReadFileBounded(WalPath(restorePointDir), kMaxWalBytes, true, raw, missing, err)) {
        return false;
    }
    if (missing || raw.empty()) {
        return true;
    }
    std::string_view text(reinterpret_cast<const char*>(raw.data()), raw.size());
    // Crash-durability invariant: step_begin is flushed BEFORE mutation. Therefore an unterminated
    // final record can only be step_begin (mutation not yet started) or step_end_ok/tx_committed
    // (mutation already covered by a prior flushed step_begin / Applying manifest). Dropping only
    // an unterminated tail is conservative; corruption in any terminated record is a hard failure.
    if (text.back() != '\n') {
        droppedTornTail = true;
        const auto lastNl = text.rfind('\n');
        if (lastNl == std::string_view::npos) {
            err = MakeLastError("WAL contains no complete record before torn tail", ERROR_INVALID_DATA);
            return false;
        }
        text = text.substr(0, lastNl + 1);
    }
    size_t pos = 0;
    size_t lineNo = 0;
    while (pos < text.size()) {
        const auto nl = text.find('\n', pos);
        if (nl == std::string_view::npos) {
            break;
        }
        ++lineNo;
        auto line = text.substr(pos, nl - pos);
        if (!line.empty() && line.back() == '\r') {
            line.remove_suffix(1);
        }
        bool ok = false;
        const auto entry = ParseJournalLine(line, &ok);
        if (!ok) {
            err = MakeLastError("WAL line " + std::to_string(lineNo) + " is malformed", ERROR_INVALID_DATA);
            return false;
        }
        out.push_back(entry);
        pos = nl + 1;
    }
    return true;
}

std::optional<RestorePoint> FileJournal::LoadRestorePointVerified(
    const std::filesystem::path& restorePointDir,
    WinError& err) {
    err.Clear();
    std::vector<uint8_t> raw;
    bool missing = false;
    if (!ReadFileBounded(ManifestPath(restorePointDir), kMaxRestoreManifestBytes, false, raw, missing, err)) {
        return std::nullopt;
    }
    std::string_view text(reinterpret_cast<const char*>(raw.data()), raw.size());
    const auto parsed = ParseRestorePointJson(text, true);
    if (!parsed.restorePoint) {
        std::string joined;
        for (const auto& e : parsed.errors) {
            if (!joined.empty()) joined += "; ";
            joined += e;
        }
        err = MakeLastError("restore point integrity/schema check failed: " + joined, ERROR_INVALID_DATA);
        return std::nullopt;
    }
    return parsed.restorePoint;
}

std::optional<std::vector<RestorePointSummary>> FileJournal::ListRestorePoints(WinError& err) {
    err.Clear();
    const auto root = ResolveRestorePointsRoot(err);
    if (!root) {
        return std::nullopt;
    }
    std::vector<RestorePointSummary> list;
    WIN32_FIND_DATAW fd{};
    const auto pattern = *root / L"*";
    UniqueFindHandle hFind(::FindFirstFileW(pattern.c_str(), &fd));
    if (!hFind) {
        const DWORD code = ::GetLastError();
        if (code == ERROR_FILE_NOT_FOUND) {
            return list;
        }
        err = MakeLastError("FindFirstFileW(restore points)", code);
        return std::nullopt;
    }
    size_t scanned = 0;
    do {
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
            continue;
        }
        if (std::wcscmp(fd.cFileName, L".") == 0 || std::wcscmp(fd.cFileName, L"..") == 0) {
            continue;
        }
        if (++scanned > 4096) {
            err = MakeLastError("more than 4096 restore point directories", ERROR_NOT_SUPPORTED);
            return std::nullopt;
        }
        RestorePointSummary sum;
        sum.directory = *root / fd.cFileName;
        sum.restorePointId = WideToUtf8(fd.cFileName);
        WinError localErr;
        auto rp = LoadRestorePointVerified(sum.directory, localErr);
        if (rp) {
            sum.integrityOk = true;
            sum.restorePointId = rp->restorePointId;
            sum.createdUtc = rp->createdUtc;
            sum.profileName = rp->profileName;
            sum.computerName = rp->computerName;
            sum.state = rp->state;
            sum.rebootRequired = rp->rebootRequired;
        } else {
            sum.integrityOk = false;
            sum.error = localErr.Describe();
        }
        list.push_back(std::move(sum));
    } while (::FindNextFileW(hFind.Get(), &fd));

    std::sort(list.begin(), list.end(), [](const RestorePointSummary& a, const RestorePointSummary& b) {
        return a.createdUtc > b.createdUtc;
    });
    return list;
}

std::optional<std::vector<RestorePointSummary>> FileJournal::FindInFlightRestorePoints(WinError& err) {
    auto all = ListRestorePoints(err);
    if (!all) {
        return std::nullopt;
    }
    std::vector<RestorePointSummary> pending;
    for (auto& s : *all) {
        if (IsInFlightManifest(s.state) ||
            s.state == ManifestState::PartialRollback ||
            s.state == ManifestState::RestorePartialFailure ||
            !s.integrityOk) {
            pending.push_back(std::move(s));
        }
    }
    return pending;
}

bool FileJournal::ExportRestorePoint(
    const std::filesystem::path& sourceDir,
    const std::filesystem::path& destinationDir,
    WinError& err) {
    err.Clear();
    // Verify source integrity before exporting anything.
    if (!LoadRestorePointVerified(sourceDir, err)) {
        return false;
    }
    if (!EnsureRestrictedDirectory(destinationDir, err)) {
        return false;
    }
    for (const auto& name : {L"restore_point.json", L"journal.log"}) {
        std::vector<uint8_t> raw;
        bool missing = false;
        if (!ReadFileBounded(sourceDir / name, kMaxRestoreManifestBytes, true, raw, missing, err)) {
            return false;
        }
        if (missing) {
            continue;
        }
        if (!WriteFileDurableRestricted(destinationDir / name, raw, err)) {
            return false;
        }
    }
    return true;
}

} // namespace spoof::win
