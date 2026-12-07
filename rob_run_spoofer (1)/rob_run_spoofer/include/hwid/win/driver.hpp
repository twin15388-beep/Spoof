#pragma once

#include "hwid/win/driver_ioctl.h"
#include "hwid/win/util.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace hwid::win {

struct DriverStatus {
    uint32_t table_loaded = 0;
    uint32_t hook_installed = 0;
    uint32_t signature_match = 0;
    uint32_t copies_patched = 0;
    uint32_t build = 0;
    uint32_t prologue_first = 0;
};

// Client for driver/hwid_filter. Returns false with a readable error when the
// device is not there, which is the normal state until the driver is loaded.
class DriverClient {
public:
    DriverClient() = default;
    ~DriverClient();
    DriverClient(const DriverClient&) = delete;
    DriverClient& operator=(const DriverClient&) = delete;

    bool open(std::string& err);
    bool is_open() const { return handle_ != nullptr; }

    // Sends both tables. Sizes must match; the driver refuses otherwise.
    bool set_table(const std::vector<uint8_t>& original, const std::vector<uint8_t>& patched,
                   std::string& err);
    bool patch(std::string& err);
    bool clear(std::string& err);
    bool status(DriverStatus& out, std::string& err);
    bool read_prologue(std::vector<uint8_t>& out, std::string& err);

private:
    void* handle_ = nullptr;  // HANDLE, kept void* so this header stays light
};

}  // namespace hwid::win
