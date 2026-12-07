#include "hwid/win/storage.hpp"

#include "hwid/win/util.hpp"

#include <windows.h>
#include <winioctl.h>

#include <cstring>
#include <vector>

namespace hwid::win {
namespace {

// Offsets inside STORAGE_DEVICE_DESCRIPTOR are byte offsets from the start of the
// buffer and can be zero, which means "no such field".
std::string field_at(const std::vector<uint8_t>& buf, DWORD offset) {
    if (offset == 0 || offset >= buf.size()) return std::string();
    const char* p = reinterpret_cast<const char*>(buf.data() + offset);
    const size_t max_len = buf.size() - offset;
    std::string s(p, ::strnlen(p, max_len));
    // Firmware pads serials: a Seagate reports "            Z2AAT9F1". Trimming
    // only the tail leaves those eleven spaces in the report.
    while (!s.empty() && (s.back() == ' ' || s.back() == '\0')) s.pop_back();
    size_t first = 0;
    while (first < s.size() && (s[first] == ' ' || s[first] == '\t')) ++first;
    return s.substr(first);
}

std::string bus_name(uint8_t type) {
    switch (type) {
        case BusTypeScsi: return "SCSI";
        case BusTypeAtapi: return "ATAPI";
        case BusTypeAta: return "ATA";
        case BusType1394: return "1394";
        case BusTypeUsb: return "USB";
        case BusTypeRAID: return "RAID";
        case BusTypeSas: return "SAS";
        case BusTypeSata: return "SATA";
        case BusTypeNvme: return "NVMe";
        case BusTypeSd: return "SD";
        case BusTypeMmc: return "MMC";
        case BusTypeVirtual: return "Virtual";
        case BusTypeFileBackedVirtual: return "FileBackedVirtual";
        default: return "other(" + std::to_string(type) + ")";
    }
}

}  // namespace

std::vector<DiskInfo> storage_disks() {
    std::vector<DiskInfo> out;

    for (uint32_t i = 0; i < 16; ++i) {
        const std::wstring path = L"\\\\.\\PhysicalDrive" + std::to_wstring(i);
        // Zero access rights is enough for a query property ioctl and avoids
        // needing admin.
        HANDLE h = ::CreateFileW(path.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                 OPEN_EXISTING, 0, nullptr);
        if (h == INVALID_HANDLE_VALUE) continue;

        DiskInfo info;
        info.index = i;
        info.opened = true;

        std::vector<uint8_t> buf(1024);
        STORAGE_PROPERTY_QUERY query{};
        query.PropertyId = StorageDeviceProperty;
        query.QueryType = PropertyStandardQuery;

        DWORD returned = 0;
        if (::DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &query, sizeof query, buf.data(),
                              static_cast<DWORD>(buf.size()), &returned, nullptr)) {
            if (returned >= sizeof(STORAGE_DEVICE_DESCRIPTOR)) {
                const auto* desc = reinterpret_cast<const STORAGE_DEVICE_DESCRIPTOR*>(buf.data());
                info.vendor = field_at(buf, desc->VendorIdOffset);
                info.model = field_at(buf, desc->ProductIdOffset);
                info.serial = field_at(buf, desc->SerialNumberOffset);
                info.bus = bus_name(desc->BusType);
            }
        }

        // GET_LENGTH_INFORMATION needs read access, and opening a raw disk for read
        // needs elevation. STORAGE_READ_CAPACITY does not, so it is tried first and
        // GET_LENGTH is the fallback for older stacks.
        STORAGE_READ_CAPACITY cap{};
        cap.Version = sizeof cap;
        DWORD cap_returned = 0;
        if (::DeviceIoControl(h, IOCTL_STORAGE_READ_CAPACITY, nullptr, 0, &cap, sizeof cap,
                              &cap_returned, nullptr)) {
            info.size_bytes = static_cast<uint64_t>(cap.DiskLength.QuadPart);
        } else {
            GET_LENGTH_INFORMATION len{};
            DWORD len_returned = 0;
            if (::DeviceIoControl(h, IOCTL_DISK_GET_LENGTH_INFO, nullptr, 0, &len, sizeof len,
                                  &len_returned, nullptr)) {
                info.size_bytes = static_cast<uint64_t>(len.Length.QuadPart);
            }
        }

        ::CloseHandle(h);
        // A disk with no bus type came back as an empty descriptor; still worth
        // reporting, because "opened but nothing" is itself information.
        out.push_back(info);
    }
    return out;
}

}  // namespace hwid::win
