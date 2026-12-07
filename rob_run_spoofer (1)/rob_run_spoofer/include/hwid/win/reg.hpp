#pragma once

#include "hwid/win/util.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace hwid::win {

struct RegValue {
    std::wstring subkey;
    std::wstring name;
    DWORD type = REG_NONE;
    std::vector<uint8_t> data;
    bool exists = false;
};

// 64-bit view is forced: on a WOW64 build the 32-bit view holds different
// MachineGuid/ProductId copies and patching the wrong one changes nothing the
// game sees.
bool reg_read(HKEY root, const std::wstring& subkey, const std::wstring& name, RegValue& out,
              std::string& err);

bool reg_write_string(HKEY root, const std::wstring& subkey, const std::wstring& name,
                      const std::wstring& value, std::string& err);

bool reg_write_dword(HKEY root, const std::wstring& subkey, const std::wstring& name,
                     DWORD value, std::string& err);

bool reg_delete_value(HKEY root, const std::wstring& subkey, const std::wstring& name,
                      std::string& err);

// REG_SZ / REG_EXPAND_SZ payload as text, no trailing NUL.
std::wstring reg_value_text(const RegValue& v);

std::wstring root_name(HKEY root);

}  // namespace hwid::win
