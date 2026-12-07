#include "hwid/win/backup.hpp"

#include "hwid/win/volume.hpp"

#include <cstdio>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <sstream>

namespace hwid::win {
namespace {

constexpr char kSep = '|';

std::string escape(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        switch (c) {
            case '\\': out += "\\\\"; break;
            case '|': out += "\\p"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            default: out.push_back(c);
        }
    }
    return out;
}

std::string unescape(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] != '\\' || i + 1 >= s.size()) {
            out.push_back(s[i]);
            continue;
        }
        switch (s[++i]) {
            case 'p': out.push_back('|'); break;
            case 'n': out.push_back('\n'); break;
            case 'r': out.push_back('\r'); break;
            case '\\': out.push_back('\\'); break;
            default: out.push_back(s[i]); break;
        }
    }
    return out;
}

std::vector<std::string> split(const std::string& line) {
    std::vector<std::string> fields;
    std::string cur;
    for (size_t i = 0; i < line.size(); ++i) {
        if (line[i] == kSep) {
            fields.push_back(unescape(cur));
            cur.clear();
            continue;
        }
        cur.push_back(line[i]);
    }
    fields.push_back(unescape(cur));
    return fields;
}

std::string stamp() {
    std::time_t t = std::time(nullptr);
    std::tm tm{};
    ::localtime_s(&tm, &t);
    char buf[32];
    std::snprintf(buf, sizeof buf, "%04d%02d%02d-%02d%02d%02d", tm.tm_year + 1900, tm.tm_mon + 1,
                  tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec);
    return buf;
}

std::string hex32(DWORD v) {
    char buf[16];
    std::snprintf(buf, sizeof buf, "%08lX", static_cast<unsigned long>(v));
    return buf;
}

std::string hex64(uint64_t v) {
    char buf[24];
    std::snprintf(buf, sizeof buf, "%016llX", static_cast<unsigned long long>(v));
    return buf;
}

bool parse_hex64(const std::string& s, uint64_t& out) {
    if (s.empty() || s.size() > 16) return false;
    uint64_t v = 0;
    for (char c : s) {
        v <<= 4;
        if (c >= '0' && c <= '9') v |= static_cast<uint64_t>(c - '0');
        else if (c >= 'A' && c <= 'F') v |= static_cast<uint64_t>(c - 'A' + 10);
        else if (c >= 'a' && c <= 'f') v |= static_cast<uint64_t>(c - 'a' + 10);
        else return false;
    }
    out = v;
    return true;
}

bool parse_hex32(const std::string& s, DWORD& out) {
    if (s.size() != 8) return false;
    unsigned long v = 0;
    for (char c : s) {
        v <<= 4;
        if (c >= '0' && c <= '9') v |= static_cast<unsigned long>(c - '0');
        else if (c >= 'A' && c <= 'F') v |= static_cast<unsigned long>(c - 'A' + 10);
        else if (c >= 'a' && c <= 'f') v |= static_cast<unsigned long>(c - 'a' + 10);
        else return false;
    }
    out = static_cast<DWORD>(v);
    return true;
}

HKEY root_from(const std::string& s) {
    if (s == "HKLM") return HKEY_LOCAL_MACHINE;
    if (s == "HKCU") return HKEY_CURRENT_USER;
    return nullptr;
}

}  // namespace

bool Journal::open(const std::wstring& root_dir, std::string& err) {
    std::filesystem::path base(root_dir);
    std::filesystem::path dir = base / "backup" / stamp();
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    if (ec) {
        err = "create_directories: " + ec.message();
        return false;
    }
    dir_ = dir.wstring();
    open_ = true;
    lines_.push_back("# rob_run_spoofer journal v1");
    lines_.push_back("# dir " + to_utf8(dir_));
    return true;
}

void Journal::reg_change(HKEY root, const RegValue& original) {
    std::ostringstream os;
    os << "REG" << kSep << escape(to_utf8(root_name(root))) << kSep
       << escape(to_utf8(original.subkey)) << kSep << escape(to_utf8(original.name)) << kSep;
    if (!original.exists) {
        os << "ABSENT" << kSep;
    } else if (original.type == REG_SZ || original.type == REG_EXPAND_SZ) {
        // Both are stored as SZ and restored as REG_SZ; none of the targets of
        // this tool are expandable strings, so the type change is not a risk
        // here, but the journal does not preserve REG_EXPAND_SZ.
        os << "SZ" << kSep << escape(to_utf8(reg_value_text(original)));
    } else if (original.type == REG_DWORD && original.data.size() == sizeof(DWORD)) {
        DWORD v = 0;
        std::memcpy(&v, original.data.data(), sizeof v);
        os << "DWORD" << kSep << hex32(v);
    } else {
        os << "TYPE" << original.type << kSep;
        static const char* kHex = "0123456789ABCDEF";
        for (uint8_t b : original.data) {
            os << kHex[b >> 4] << kHex[b & 0xF];
        }
    }
    lines_.push_back(os.str());
}

void Journal::volume_change(const std::wstring& root, uint64_t original_serial) {
    // 16 hex digits: the full NTFS volume ID, not just the low DWORD that
    // GetVolumeInformation reports. Restoring the low half alone would leave the
    // high half different from what was there before.
    lines_.push_back(std::string("VOL") + kSep + escape(to_utf8(root)) + kSep +
                     hex64(original_serial));
}

void Journal::mac_change(const std::wstring& class_subkey, const std::wstring& original) {
    lines_.push_back(std::string("MAC") + kSep + escape(to_utf8(class_subkey)) + kSep +
                     (original.empty() ? std::string("ABSENT") : escape(to_utf8(original))));
}

void Journal::smbios_export(const std::wstring& path) {
    lines_.push_back(std::string("SMB") + kSep + escape(to_utf8(path)));
}

void Journal::note(const std::string& text) { lines_.push_back("# " + escape(text)); }

bool Journal::flush(std::string& err) {
    if (!open_) {
        err = "journal not open";
        return false;
    }
    const std::filesystem::path path = std::filesystem::path(dir_) / "journal.txt";
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) {
        err = "cannot write " + path.string();
        return false;
    }
    for (const auto& line : lines_) f << line << "\n";
    f.flush();
    if (!f) {
        err = "write failed for " + path.string();
        return false;
    }
    return true;
}

bool journal_append_hostname(const std::wstring& journal_dir, const std::wstring& old_name,
                             std::string& err) {
    if (journal_dir.empty()) {
        err = "журнал не найден";
        return false;
    }
    const std::filesystem::path path =
        std::filesystem::path(journal_dir) / "journal.txt";
    std::ofstream f(path, std::ios::binary | std::ios::app);
    if (!f) {
        err = "journal.txt не открывается на дозапись";
        return false;
    }
    f << "HOST|" << escape(to_utf8(old_name)) << "\n";
    if (!f) {
        err = "ошибка записи в journal.txt";
        return false;
    }
    return true;
}

bool restore_from(const std::wstring& journal_path, std::vector<std::string>& results,
                  std::string& err) {
    std::ifstream f(std::filesystem::path(journal_path), std::ios::binary);
    if (!f) {
        err = "cannot read " + to_utf8(journal_path);
        return false;
    }
    std::vector<std::vector<std::string>> records;
    std::string line;
    while (std::getline(f, line)) {
        if (line.empty() || line[0] == '#') continue;
        records.push_back(split(line));
    }

    // Reverse order: the last thing changed is the first thing undone.
    for (auto it = records.rbegin(); it != records.rend(); ++it) {
        const auto& r = *it;
        if (r.empty()) continue;
        if (r[0] == "REG" && r.size() >= 6) {
            HKEY root = root_from(r[1]);
            if (!root) {
                results.push_back("REG " + r[1] + "\\" + r[2] + ": unknown root, skipped");
                continue;
            }
            const std::wstring subkey = to_wide(r[2]);
            const std::wstring name = to_wide(r[3]);
            std::string e;
            if (r[4] == "ABSENT") {
                if (reg_delete_value(root, subkey, name, e)) {
                    results.push_back("REG " + r[1] + "\\" + r[2] + "\\" + r[3] + ": deleted");
                } else {
                    results.push_back("REG " + r[1] + "\\" + r[2] + "\\" + r[3] + ": " + e);
                }
            } else if (r[4] == "SZ") {
                if (reg_write_string(root, subkey, name, to_wide(r[5]), e)) {
                    results.push_back("REG " + r[2] + "\\" + r[3] + ": restored to \"" + r[5] + "\"");
                } else {
                    results.push_back("REG " + r[2] + "\\" + r[3] + ": " + e);
                }
            } else if (r[4] == "DWORD") {
                DWORD v = 0;
                if (!parse_hex32(r[5], v)) {
                    results.push_back("REG " + r[2] + "\\" + r[3] + ": bad dword payload");
                } else if (reg_write_dword(root, subkey, name, v, e)) {
                    results.push_back("REG " + r[2] + "\\" + r[3] + ": restored");
                } else {
                    results.push_back("REG " + r[2] + "\\" + r[3] + ": " + e);
                }
            } else {
                results.push_back("REG " + r[2] + "\\" + r[3] + ": type " + r[4] +
                                  " not restorable from journal, set manually");
            }
        } else if (r[0] == "HOST" && r.size() >= 2) {
            const std::wstring old_name = to_wide(r[1]);
            if (::SetComputerNameExW(ComputerNamePhysicalDnsHostname, old_name.c_str())) {
                results.push_back("HOST: restored to \"" + r[1] +
                                  "\" (takes effect after reboot)");
            } else {
                results.push_back("HOST: " + last_error());
            }
        } else if (r[0] == "VOL" && r.size() >= 3) {
            uint64_t serial = 0;
            std::string e;
            if (!parse_hex64(r[2], serial)) {
                results.push_back("VOL " + r[1] + ": bad serial in journal");
            } else if (volume_set_boot_serial(to_wide(r[1]), serial, e)) {
                results.push_back("VOL " + r[1] + ": restored to " + r[2]);
            } else {
                results.push_back("VOL " + r[1] + ": " + e);
            }
        } else if (r[0] == "MAC" && r.size() >= 3) {
            std::string e;
            const std::wstring subkey = to_wide(r[1]);
            if (r[2] == "ABSENT") {
                if (reg_delete_value(HKEY_LOCAL_MACHINE, subkey, L"NetworkAddress", e)) {
                    results.push_back("MAC " + r[1] + ": value removed");
                } else {
                    results.push_back("MAC " + r[1] + ": " + e);
                }
            } else if (reg_write_string(HKEY_LOCAL_MACHINE, subkey, L"NetworkAddress", to_wide(r[2]),
                                        e)) {
                results.push_back("MAC " + r[1] + ": restored to " + r[2]);
            } else {
                results.push_back("MAC " + r[1] + ": " + e);
            }
        } else if (r[0] == "SMB") {
            results.push_back("SMB: original table kept at " + (r.size() > 1 ? r[1] : "?") +
                              " (nothing to write back without the driver)");
        }
    }
    return true;
}

}  // namespace hwid::win
