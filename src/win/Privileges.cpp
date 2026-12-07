#include "Privileges.hpp"

#include <utility>
#include <vector>

namespace spoof::win {

bool IsProcessElevated() {
    UniqueHandle token;
    if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, token.Put())) {
        return false;
    }
    TOKEN_ELEVATION elevation{};
    DWORD returned = 0;
    if (!::GetTokenInformation(token.Get(), TokenElevation, &elevation, sizeof(elevation), &returned)) {
        return false;
    }
    return elevation.TokenIsElevated != 0;
}

bool QueryDomainMembership(bool& domainJoined, std::string& domainNameUtf8) {
    domainJoined = false;
    domainNameUtf8.clear();
    DWORD size = 0;
    ::GetComputerNameExW(ComputerNameDnsDomain, nullptr, &size);
    if (size == 0) {
        return true; // no DNS domain configured (workgroup)
    }
    std::vector<wchar_t> buf(size, L'\0');
    if (!::GetComputerNameExW(ComputerNameDnsDomain, buf.data(), &size)) {
        return false;
    }
    domainNameUtf8 = WideToUtf8(std::wstring_view(buf.data(), size));
    domainJoined = !domainNameUtf8.empty();
    return true;
}

ScopedPrivilege::ScopedPrivilege(const wchar_t* privilegeName) {
    if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, token_.Put())) {
        error_ = MakeLastError("OpenProcessToken for privilege");
        return;
    }
    if (!::LookupPrivilegeValueW(nullptr, privilegeName, &luid_)) {
        error_ = MakeLastError("LookupPrivilegeValueW");
        return;
    }
    TOKEN_PRIVILEGES tp{};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid_;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (!::AdjustTokenPrivileges(token_.Get(), FALSE, &tp, sizeof(tp), nullptr, nullptr)) {
        error_ = MakeLastError("AdjustTokenPrivileges");
        return;
    }
    const DWORD err = ::GetLastError();
    if (err == ERROR_NOT_ALL_ASSIGNED) {
        error_ = MakeLastError("AdjustTokenPrivileges (privilege not held)", err);
        return;
    }
    enabled_ = true;
}

ScopedPrivilege::~ScopedPrivilege() {
    Restore();
}

ScopedPrivilege::ScopedPrivilege(ScopedPrivilege&& other) noexcept
    : token_(std::move(other.token_)), luid_(other.luid_), enabled_(other.enabled_), error_(std::move(other.error_)) {
    other.enabled_ = false;
}

ScopedPrivilege& ScopedPrivilege::operator=(ScopedPrivilege&& other) noexcept {
    if (this != &other) {
        Restore();
        token_ = std::move(other.token_);
        luid_ = other.luid_;
        enabled_ = other.enabled_;
        error_ = std::move(other.error_);
        other.enabled_ = false;
    }
    return *this;
}

void ScopedPrivilege::Restore() {
    if (enabled_ && token_) {
        TOKEN_PRIVILEGES tp{};
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid_;
        tp.Privileges[0].Attributes = 0;
        ::AdjustTokenPrivileges(token_.Get(), FALSE, &tp, sizeof(tp), nullptr, nullptr);
    }
    enabled_ = false;
}

ComApartmentGuard::ComApartmentGuard(bool preferSta) {
    const DWORD model = preferSta ? COINIT_APARTMENTTHREADED : COINIT_MULTITHREADED;
    const HRESULT rawHr = ::CoInitializeEx(nullptr, model);
    hr_ = rawHr;
    if (SUCCEEDED(rawHr)) {
        // Both S_OK and S_FALSE increment the per-thread COM refcount and require CoUninitialize.
        ok_ = true;
        needUninit_ = true;
    } else if (rawHr == RPC_E_CHANGED_MODE) {
        // Thread already initialized COM with the other model; refcount was not incremented.
        ok_ = true;
    }
}

ComApartmentGuard::~ComApartmentGuard() {
    if (needUninit_) {
        ::CoUninitialize();
    }
}

} // namespace spoof::win
