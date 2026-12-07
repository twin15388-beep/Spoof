#include "hwid/win/syscmd.hpp"

#include "hwid/win/util.hpp"

#include <cstdio>
#include <filesystem>
#include <fstream>

namespace hwid::win {
namespace {

std::wstring temp_path(const wchar_t* name) {
    wchar_t dir[MAX_PATH] = {};
    const DWORD n = ::GetTempPathW(MAX_PATH, dir);
    if (n == 0 || n >= MAX_PATH) return std::wstring(name);
    return std::wstring(dir) + name;
}

bool spawn(const std::wstring& full_cmd, DWORD& exit_code, std::string& err) {
    STARTUPINFOW si{};
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};

    std::wstring cmdline = full_cmd;  // CreateProcessW may write into it
    if (!::CreateProcessW(nullptr, cmdline.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                          nullptr, nullptr, &si, &pi)) {
        err = "CreateProcess: " + last_error();
        return false;
    }
    ::WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 1;
    ::GetExitCodeProcess(pi.hProcess, &code);
    ::CloseHandle(pi.hThread);
    ::CloseHandle(pi.hProcess);
    exit_code = code;
    return true;
}

}  // namespace

// cmd.exe strips the first and last quote of the line, so `cmd /c "C:\a b\x.exe" args`
// mangles the path and dies silently. /s forces cmd to take the rest literally after
// removing exactly the outer quotes, which is why the command is wrapped in another
// pair here.
bool run(const std::wstring& cmd, CmdResult& res, std::string& err) {
    res = CmdResult{};
    const std::wstring full = L"cmd.exe /s /c \"" + cmd + L"\"";
    return spawn(full, res.exit_code, err);
}

bool run_capture(const std::wstring& cmd, CmdResult& res, std::string& err) {
    res = CmdResult{};
    const std::wstring out_file = temp_path(L"hwid_cmd_out.txt");
    std::error_code ec;
    std::filesystem::remove(std::filesystem::path(out_file), ec);

    const std::wstring full =
        L"cmd.exe /s /c \"" + cmd + L" > \"" + out_file + L"\" 2>&1\"";
    DWORD code = 0;
    if (!spawn(full, code, err)) return false;
    res.exit_code = code;

    std::ifstream f(std::filesystem::path(out_file), std::ios::binary);
    if (f) {
        res.output.assign(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
    }
    std::filesystem::remove(std::filesystem::path(out_file), ec);
    return true;
}

bool run_capture_exe(const std::wstring& exe, const std::wstring& args, CmdResult& res,
                    std::string& err) {
    res = CmdResult{};
    const std::wstring out_file = temp_path(L"hwid_exe_out.txt");
    std::error_code ec;
    std::filesystem::remove(std::filesystem::path(out_file), ec);

    // Direct CreateProcessW with inherited handles: no cmd.exe in the middle, so a
    // quoted path with spaces cannot be mangled.
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof sa;
    sa.bInheritHandle = TRUE;
    HANDLE h = ::CreateFileW(out_file.c_str(), GENERIC_WRITE, FILE_SHARE_READ, &sa, CREATE_ALWAYS,
                             FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        err = "CreateFile: " + last_error();
        return false;
    }

    STARTUPINFOW si{};
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = h;
    si.hStdError = h;
    si.hStdInput = nullptr;

    PROCESS_INFORMATION pi{};
    std::wstring cmdline = L"\"" + exe + L"\" " + args;
    const BOOL ok = ::CreateProcessW(nullptr, cmdline.data(), nullptr, nullptr, TRUE,
                                     CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    if (!ok) {
        err = "CreateProcess: " + last_error();
        ::CloseHandle(h);
        std::filesystem::remove(std::filesystem::path(out_file), ec);
        return false;
    }
    ::WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 1;
    ::GetExitCodeProcess(pi.hProcess, &code);
    ::CloseHandle(pi.hThread);
    ::CloseHandle(pi.hProcess);
    ::CloseHandle(h);
    res.exit_code = code;

    std::ifstream f(std::filesystem::path(out_file), std::ios::binary);
    if (f) res.output.assign(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
    std::filesystem::remove(std::filesystem::path(out_file), ec);
    return true;
}

}  // namespace hwid::win
