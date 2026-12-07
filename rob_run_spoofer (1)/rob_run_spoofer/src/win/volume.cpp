#include "hwid/win/volume.hpp"

#include "hwid/portable/volume_detect.hpp"

#include <cstdio>
#include <cstring>
#include <cwchar>
#include <iterator>

namespace hwid::win {
namespace {

// A little past the first sector keeps reads aligned on 4K-native volumes.
constexpr DWORD kProbeSize = 4096;

std::wstring device_path(const std::wstring& root) {
    std::wstring device = L"\\\\.\\";
    device += root.substr(0, 2);
    return device;
}

bool read_sector0(const std::wstring& root, std::vector<uint8_t>& out, std::string& err) {
    const std::wstring device = device_path(root);
    HANDLE h = ::CreateFileW(device.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                             nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        err = "CreateFileW(read, " + to_utf8(device) + "): " + last_error();
        return false;
    }
    out.assign(kProbeSize, 0);
    DWORD got = 0;
    const BOOL ok = ::ReadFile(h, out.data(), kProbeSize, &got, nullptr);
    const DWORD code = ok ? ERROR_SUCCESS : ::GetLastError();
    ::CloseHandle(h);
    if (!ok) {
        err = "ReadFile(" + to_utf8(device) + "): " + last_error(code);
        out.clear();
        return false;
    }
    if (got < 512) {
        err = "short read from " + to_utf8(device) + ": " + std::to_string(got) + " bytes";
        out.clear();
        return false;
    }
    out.resize(got);
    return true;
}

bool write_sector0(const std::wstring& root, const std::vector<uint8_t>& sector,
                   std::string& err) {
    const std::wstring device = device_path(root);
    HANDLE h = ::CreateFileW(device.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                             nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        err = "CreateFileW(write, " + to_utf8(device) + "): " + last_error();
        return false;
    }
    LARGE_INTEGER zero{};
    if (!::SetFilePointerEx(h, zero, nullptr, FILE_BEGIN)) {
        err = "SetFilePointerEx: " + last_error();
        ::CloseHandle(h);
        return false;
    }
    DWORD written = 0;
    const BOOL ok =
        ::WriteFile(h, sector.data(), static_cast<DWORD>(sector.size()), &written, nullptr);
    const DWORD code = ok ? ERROR_SUCCESS : ::GetLastError();
    ::CloseHandle(h);
    if (!ok) {
        err = "WriteFile(" + to_utf8(device) + "): " + last_error(code);
        return false;
    }
    if (written != sector.size()) {
        err = "short write to " + to_utf8(device) + ": " + std::to_string(written) + " of " +
              std::to_string(sector.size()) + " bytes";
        return false;
    }
    return true;
}

}  // namespace

std::vector<std::wstring> volume_list() {
    std::vector<std::wstring> out;
    wchar_t buf[512] = {};
    const DWORD n = ::GetLogicalDriveStringsW(static_cast<DWORD>(std::size(buf) - 1), buf);
    if (n == 0) return out;
    for (const wchar_t* p = buf; *p; p += std::wcslen(p) + 1) {
        std::wstring root(p);
        if (::GetDriveTypeW(root.c_str()) != DRIVE_FIXED) continue;
        out.push_back(root);
    }
    return out;
}

bool volume_serial(const std::wstring& root, DWORD& out, std::string& err) {
    wchar_t fs[64] = {};
    DWORD serial = 0;
    if (!::GetVolumeInformationW(root.c_str(), nullptr, 0, &serial, nullptr, nullptr, fs,
                                 static_cast<DWORD>(std::size(fs)))) {
        err = "GetVolumeInformationW(" + to_utf8(root) + "): " + last_error();
        return false;
    }
    out = serial;
    return true;
}

bool volume_boot_serial(const std::wstring& root, VolumeSerialSlot& out, std::string& err) {
    out = VolumeSerialSlot{};
    std::vector<uint8_t> sector;
    if (!read_sector0(root, sector, err)) return false;
    const volume::Slot slot = volume::detect(sector.data(), sector.size());
    if (slot.fs == volume::Fs::Unknown) {
        err = "boot sector of " + to_utf8(root) +
              " matched no NTFS/FAT/exFAT signature and BPB sanity check";
        return false;
    }
    out.fs = slot.fs;
    out.offset = slot.offset;
    out.size = slot.size;
    out.sector_size = slot.sector_size;
    out.value = slot.value;
    out.writable = slot.writable;
    return true;
}

bool volume_set_boot_serial(const std::wstring& root, uint64_t value, std::string& err) {
    std::vector<uint8_t> sector;
    if (!read_sector0(root, sector, err)) return false;

    const volume::Slot slot = volume::detect(sector.data(), sector.size());
    if (slot.fs == volume::Fs::Unknown) {
        err = "unsupported filesystem on " + to_utf8(root);
        return false;
    }
    if (!slot.writable) {
        char off[8];
        std::snprintf(off, sizeof off, "0x%02X", slot.offset);
        err = std::string(volume::fs_name(slot.fs)) + " serial at " + off +
              " is covered by a boot-region checksum; not implemented, volume untouched";
        return false;
    }

    const size_t sector_len = slot.sector_size != 0 ? slot.sector_size : 512;
    if (sector.size() < sector_len) {
        err = "read " + std::to_string(sector.size()) + " bytes, sector size is " +
              std::to_string(sector_len);
        return false;
    }
    std::vector<uint8_t> patched(sector.begin(),
                                 sector.begin() + static_cast<std::ptrdiff_t>(sector_len));
    volume::store(patched.data(), slot, value);

    if (!write_sector0(root, patched, err)) return false;

    // Read back from the volume, not from a cache: the only claim worth making is
    // that the bytes on disk changed.
    std::vector<uint8_t> after;
    std::string read_err;
    if (!read_sector0(root, after, read_err)) {
        err = "written, but read-back failed: " + read_err;
        return false;
    }
    const volume::Slot verify = volume::detect(after.data(), after.size());
    if (verify.fs != slot.fs || verify.offset != slot.offset || verify.size != slot.size) {
        err = "read-back found a different filesystem layout than before the write";
        return false;
    }
    const uint64_t expected = slot.size == 8 ? value : (value & 0xFFFFFFFFull);
    if (verify.value != expected) {
        char got[24], want[24];
        std::snprintf(got, sizeof got, "%016llX", static_cast<unsigned long long>(verify.value));
        std::snprintf(want, sizeof want, "%016llX", static_cast<unsigned long long>(expected));
        err = std::string("read-back mismatch: on disk ") + got + ", wanted " + want;
        return false;
    }
    return true;
}

}  // namespace hwid::win
