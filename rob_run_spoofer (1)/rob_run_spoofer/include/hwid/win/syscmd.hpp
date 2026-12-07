// Running system commands from the tool, so the user does not have to type
// anything. Output is captured through a temp file instead of a pipe: cmd.exe
// redirection is more predictable than inheriting handles, and the file can be
// shown to the user verbatim when something fails.
#pragma once

#include <string>

namespace hwid::win {

struct CmdResult {
    unsigned long exit_code = 0xFFFFFFFF;
    std::string output;
};

// Runs through cmd.exe /c, window hidden. `echo` controls whether the command
// itself is written to stdout of the caller.
bool run(const std::wstring& cmd, CmdResult& res, std::string& err);

// Same, but the command's stdout+stderr is returned in res.output.
bool run_capture(const std::wstring& cmd, CmdResult& res, std::string& err);

// Same, but starts the exe directly instead of going through cmd.exe. Needed for
// calling ourselves: the path is quoted and cmd.exe rewrites quoted paths.
bool run_capture_exe(const std::wstring& exe, const std::wstring& args, CmdResult& res,
                     std::string& err);

}  // namespace hwid::win
