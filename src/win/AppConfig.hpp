#pragma once

#include "Inspectors.hpp"
#include "WinError.hpp"
#include "spoof/IdentifierCatalog.hpp"
#include "spoof/PlatformResolver.hpp"

#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace spoof::win {

struct RuntimeConfig {
    std::filesystem::path configDir;
    CatalogLoadResult catalog;
    ResolverLoadResult resolver;
    std::vector<std::string> resolverHostNotes;
    bool ok = false;
};

std::filesystem::path GetExecutableDirectory();
std::filesystem::path ResolveConfigDir(const std::filesystem::path& overrideDir = {});
RuntimeConfig LoadRuntimeConfig(const std::filesystem::path& overrideDir, const HostPlatformInfo& host);
std::vector<std::filesystem::path> ListProfileFiles(const std::filesystem::path& configDir);

std::string SerializeFullInspectionJson(
    const FullInspection& inspection,
    const CatalogLoadResult& catalog,
    const ResolverLoadResult& resolver,
    const std::vector<std::string>& resolverNotes);

bool WriteUtf8TextFile(const std::filesystem::path& path, std::string_view content, WinError& err);

// Writes UTF-8 to a console via WriteConsoleW when attached to a console, or raw UTF-8 bytes when redirected.
void WriteConsoleUtf8(DWORD stdHandle, std::string_view utf8);

} // namespace spoof::win
