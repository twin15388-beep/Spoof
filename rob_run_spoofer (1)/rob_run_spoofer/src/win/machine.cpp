#include "hwid/win/machine.hpp"

#include "hwid/win/util.hpp"

#include <array>
#include <cctype>

namespace hwid::win {

std::wstring computer_name() {
    wchar_t buf[256] = {};
    DWORD size = 256;
    if (::GetComputerNameExW(ComputerNamePhysicalDnsHostname, buf, &size)) {
        return std::wstring(buf, size);
    }
    return std::wstring();
}

bool rename_computer(const std::string& new_name, std::string& err) {
    if (new_name.empty() || new_name.size() > 15) {
        err = "имя ПК: 1..15 символов, сейчас " + std::to_string(new_name.size());
        return false;
    }
    bool all_digits = true;
    for (char c : new_name) {
        const unsigned char uc = static_cast<unsigned char>(c);
        const bool ok = std::isalnum(uc) != 0 || c == '-';
        if (!ok) {
            err = "имя ПК: только буквы, цифры и дефис";
            return false;
        }
        if (std::isdigit(uc) == 0) all_digits = false;
    }
    if (all_digits) {
        err = "имя ПК не может состоять только из цифр";
        return false;
    }

    const std::wstring wide = to_wide(new_name);
    if (!::SetComputerNameExW(ComputerNamePhysicalDnsHostname, wide.c_str())) {
        err = "SetComputerNameExW: " + last_error();
        return false;
    }
    return true;
}

std::string generate_computer_name(uint64_t seed) {
    static const char kChars[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    uint64_t x = seed ? seed : 0x9E3779B97F4A7C15ull;
    std::string name = "DESKTOP-";
    for (int i = 0; i < 7; ++i) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        name.push_back(kChars[x % (sizeof(kChars) - 1)]);
    }
    return name;
}

}  // namespace hwid::win
