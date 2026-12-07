#include "hwid/win/hosts.hpp"

#include "hwid/win/util.hpp"

#include <filesystem>
#include <fstream>
#include <sstream>

namespace fs = std::filesystem;
using namespace hwid;

namespace hwid::win {
namespace {

constexpr const wchar_t* kHostsPath = L"C:\\Windows\\System32\\drivers\\etc\\hosts";
constexpr const char* kBegin = "# >>> rob_run_spoofer xbox block";
constexpr const char* kEnd = "# <<< rob_run_spoofer xbox block";

const char* const kDomains[] = {
    "xboxlive.com",
    "xbox.com",
    "www.xbox.com",
    "xsts.auth.xboxlive.com",
    "device.auth.xboxlive.com",
    "user.auth.xboxlive.com",
    "title.mgt.xboxlive.com",
    "licensing.xboxlive.com",
    "notifications.xboxlive.com",
    "gssv.xboxlive.com",
    "xboxabsservice.xboxlive.com",
};

std::vector<std::string> read_lines(std::string& err) {
    std::vector<std::string> lines;
    std::ifstream f(fs::path(kHostsPath), std::ios::binary);
    if (!f) {
        err = "не читается hosts";
        return lines;
    }
    std::string line;
    while (std::getline(f, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        lines.push_back(line);
    }
    return lines;
}

bool write_lines(const std::vector<std::string>& lines, std::string& err) {
    std::ofstream f(fs::path(kHostsPath), std::ios::binary | std::ios::trunc);
    if (!f) {
        err = "hosts не открывается на запись (нужен админ)";
        return false;
    }
    for (const auto& line : lines) f << line << "\r\n";
    if (!f) {
        err = "ошибка записи hosts";
        return false;
    }
    return true;
}

// Drops our block if it is there; returns true when something was removed.
bool strip_block(std::vector<std::string>& lines) {
    std::vector<std::string> kept;
    bool inside = false;
    bool removed = false;
    for (const auto& line : lines) {
        if (line.find(kBegin) != std::string::npos) {
            inside = true;
            removed = true;
            continue;
        }
        if (line.find(kEnd) != std::string::npos) {
            inside = false;
            continue;
        }
        if (!inside) kept.push_back(line);
    }
    lines = kept;
    return removed;
}

}  // namespace

bool hosts_apply_xbox_block(std::vector<std::string>& lines_added, std::string& err) {
    lines_added.clear();
    std::vector<std::string> lines = read_lines(err);
    if (!err.empty()) return false;

    strip_block(lines);

    const fs::path bak = fs::path(kHostsPath).parent_path() / "hosts.bak";
    std::error_code ec;
    if (!fs::exists(bak, ec)) {
        std::error_code cp_ec;
        fs::copy_file(fs::path(kHostsPath), bak, cp_ec);
    }

    while (!lines.empty() && lines.back().empty()) lines.pop_back();
    lines.push_back(std::string(kBegin) + " - managed, do not edit by hand");
    for (const char* domain : kDomains) {
        const std::string entry = "127.0.0.1 " + std::string(domain);
        lines.push_back(entry);
        lines_added.push_back(entry);
    }
    lines.push_back(kEnd);

    return write_lines(lines, err);
}

bool hosts_remove_block(bool& found, std::string& err) {
    found = false;
    std::vector<std::string> lines = read_lines(err);
    if (!err.empty()) return false;
    found = strip_block(lines);
    if (!found) return true;
    return write_lines(lines, err);
}

}  // namespace hwid::win
