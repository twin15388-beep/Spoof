// Win32 helpers shared by the spoofer modules.
#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>

#include <string>
#include <vector>

namespace hwid::win {

std::string to_utf8(const std::wstring& s);
std::wstring to_wide(const std::string& s);

// "0x00000005: Access is denied." for the given code, or for GetLastError().
std::string last_error(DWORD code = 0);

bool is_elevated();

// SeBackupPrivilege / SeRestorePrivilege are needed for a few registry paths
// under HKLM\SYSTEM on hardened installs.
bool enable_privilege(const wchar_t* name);

}  // namespace hwid::win
