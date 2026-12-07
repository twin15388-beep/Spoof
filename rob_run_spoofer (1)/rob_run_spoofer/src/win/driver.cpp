#include "hwid/win/driver.hpp"

#include <cstring>

namespace hwid::win {
namespace {

bool ioctl(HANDLE device, DWORD code, void* in, DWORD in_len, void* out, DWORD out_len,
           DWORD* returned, std::string& err) {
    DWORD got = 0;
    if (!::DeviceIoControl(device, code, in, in_len, out, out_len, &got, nullptr)) {
        err = "DeviceIoControl(0x" + std::to_string(code) + "): " + last_error();
        return false;
    }
    if (returned != nullptr) *returned = got;
    return true;
}

}  // namespace

DriverClient::~DriverClient() {
    if (handle_ != nullptr) {
        ::CloseHandle(static_cast<HANDLE>(handle_));
        handle_ = nullptr;
    }
}

bool DriverClient::open(std::string& err) {
    if (handle_ != nullptr) return true;
    HANDLE h = ::CreateFileW(HWID_SYMLINK_PATH, GENERIC_READ | GENERIC_WRITE,
                             FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0,
                             nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        err = "CreateFileW(" + to_utf8(HWID_SYMLINK_PATH) + "): " + last_error() +
              " -- driver not loaded";
        return false;
    }
    handle_ = h;
    return true;
}

bool DriverClient::set_table(const std::vector<uint8_t>& original,
                             const std::vector<uint8_t>& patched, std::string& err) {
    if (!is_open()) {
        err = "driver not open";
        return false;
    }
    if (original.size() != patched.size()) {
        err = "sizes differ: original " + std::to_string(original.size()) + ", patched " +
              std::to_string(patched.size()) + " -- in-place patch needs equal lengths";
        return false;
    }
    if (original.empty() || original.size() > HWID_MAX_TABLE) {
        err = "table size " + std::to_string(original.size()) + " outside 1.." +
              std::to_string(HWID_MAX_TABLE);
        return false;
    }

    HWID_SET_TABLE_HEADER header{};
    header.original_size = static_cast<unsigned long>(original.size());
    header.patched_size = static_cast<unsigned long>(patched.size());

    std::vector<uint8_t> buffer(sizeof header + original.size() + patched.size(), 0);
    std::memcpy(buffer.data(), &header, sizeof header);
    std::memcpy(buffer.data() + sizeof header, original.data(), original.size());
    std::memcpy(buffer.data() + sizeof header + original.size(), patched.data(), patched.size());

    return ioctl(static_cast<HANDLE>(handle_), HWID_IOCTL_SET_TABLE, buffer.data(),
                 static_cast<DWORD>(buffer.size()), nullptr, 0, nullptr, err);
}

bool DriverClient::patch(std::string& err) {
    if (!is_open()) {
        err = "driver not open";
        return false;
    }
    return ioctl(static_cast<HANDLE>(handle_), HWID_IOCTL_PATCH, nullptr, 0, nullptr, 0, nullptr,
                 err);
}

bool DriverClient::clear(std::string& err) {
    if (!is_open()) {
        err = "driver not open";
        return false;
    }
    return ioctl(static_cast<HANDLE>(handle_), HWID_IOCTL_CLEAR, nullptr, 0, nullptr, 0, nullptr,
                 err);
}

bool DriverClient::status(DriverStatus& out, std::string& err) {
    if (!is_open()) {
        err = "driver not open";
        return false;
    }
    HWID_STATUS raw{};
    DWORD got = 0;
    if (!ioctl(static_cast<HANDLE>(handle_), HWID_IOCTL_STATUS, nullptr, 0, &raw, sizeof raw, &got,
               err)) {
        return false;
    }
    if (got < sizeof raw) {
        err = "short status reply: " + std::to_string(got) + " bytes";
        return false;
    }
    out.table_loaded = raw.table_loaded;
    out.hook_installed = raw.hook_installed;
    out.signature_match = raw.signature_match;
    out.copies_patched = raw.copies_patched;
    out.build = raw.build;
    out.prologue_first = raw.prologue_first;
    return true;
}

bool DriverClient::read_prologue(std::vector<uint8_t>& out, std::string& err) {
    if (!is_open()) {
        err = "driver not open";
        return false;
    }
    out.assign(HWID_MAX_PROLOGUE, 0);
    DWORD got = 0;
    if (!ioctl(static_cast<HANDLE>(handle_), HWID_IOCTL_PROLOGUE, nullptr, 0, out.data(),
               static_cast<DWORD>(out.size()), &got, err)) {
        return false;
    }
    out.resize(got);
    return true;
}

}  // namespace hwid::win
