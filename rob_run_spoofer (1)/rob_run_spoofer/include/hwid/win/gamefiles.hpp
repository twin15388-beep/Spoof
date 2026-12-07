// Leftovers of the game and of previous anti-cheat installs.
//
// Why this can matter: some installs keep a client-generated id on disk. Reinstall
// or full cleanup then really does change what the game sends, which is why the
// "delete the game files and verify through Steam" advice circulates and sometimes
// works. What it can never do is change a hardware serial.
//
// The search is deliberately narrow: only names that clearly belong to the game or
// its anti-cheat. Nothing is deleted until the user confirms, and nothing outside
// those patterns is ever touched.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace hwid::win {


struct FoundPath {
    std::wstring path;
    bool is_dir = false;
    uint64_t bytes = 0;
    std::string why;  // which pattern matched and where it was found
};

// Looks in Steam libraries, %LOCALAPPDATA%, %APPDATA%, %PROGRAMDATA%, Documents,
// Saved Games, Desktop, Downloads and the root of every fixed drive.
std::vector<FoundPath> find_game_leftovers();

// True for the program's own folder, its backups and its reports. Exported so the
// report can say how many candidates were refused instead of silently dropping them.
bool is_ours(const std::wstring& path);

// Removes exactly the paths from the list above. Returns one line per path.
bool delete_found(const std::vector<FoundPath>& items, std::vector<std::string>& results,
                  std::string& err);

// Steam install roots, for the report.
std::vector<std::wstring> steam_roots();

// What the uninstall registry says. This is the most reliable way to find the game
// wherever the user put it, because it does not depend on the folder name: the
// display name is written by the installer itself.
struct InstallEntry {
    std::wstring display;
    std::wstring location;   // InstallLocation, may be empty
    std::wstring uninstall;  // UninstallString, for the report
    std::wstring key;        // full registry path
};

std::vector<InstallEntry> find_game_installs();

}  // namespace hwid::win
