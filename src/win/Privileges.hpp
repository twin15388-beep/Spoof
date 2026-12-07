#pragma once

#include "WinError.hpp"
#include "WinHandles.hpp"

#include <string>
#include <vector>

namespace spoof::win {

bool IsProcessElevated();
bool QueryDomainMembership(bool& domainJoined, std::string& domainNameUtf8);

class ScopedPrivilege {
public:
    ScopedPrivilege() = default;
    explicit ScopedPrivilege(const wchar_t* privilegeName);
    ~ScopedPrivilege();

    ScopedPrivilege(const ScopedPrivilege&) = delete;
    ScopedPrivilege& operator=(const ScopedPrivilege&) = delete;
    ScopedPrivilege(ScopedPrivilege&& other) noexcept;
    ScopedPrivilege& operator=(ScopedPrivilege&& other) noexcept;

    bool Enabled() const { return enabled_; }
    const WinError& Error() const { return error_; }

private:
    void Restore();

    UniqueHandle token_;
    LUID luid_{};
    bool enabled_ = false;
    WinError error_;
};

class ComApartmentGuard {
public:
    explicit ComApartmentGuard(bool preferSta = false);
    ~ComApartmentGuard();

    ComApartmentGuard(const ComApartmentGuard&) = delete;
    ComApartmentGuard& operator=(const ComApartmentGuard&) = delete;

    bool Ok() const { return ok_; }
    HRESULT Result() const { return hr_; }

private:
    HRESULT hr_ = E_FAIL;
    bool ok_ = false;
    bool needUninit_ = false;
};

} // namespace spoof::win
