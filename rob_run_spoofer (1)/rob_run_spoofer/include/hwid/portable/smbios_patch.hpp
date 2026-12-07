// SMBIOS raw-table parser and patcher.
//
// Works on the exact bytes GetSystemFirmwareTable('RSMB') returns, and on the
// bytes a kernel component would serve instead of them. Nothing here touches
// Windows: the whole thing is testable against synthetic tables.
//
// Layout reference: DMTF SMBIOS 3.x, sections 6.1 (structure header), 7.1
// (System Information), 7.2 (Baseboard), 7.3 (Chassis), 7.5 (Processor),
// 7.18 (Memory Device).
#pragma once

#include "hwid/portable/idgen.hpp"

#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace smbios {

// GetSystemFirmwareTable('RSMB') does NOT return the bare structure table: the
// buffer starts with a RawSMBIOSData header (used-20-calling-method, major,
// minor, DMI revision, uint32 length, then the structures). Parsing at offset 0
// reads the major version byte as a structure length - that is the "structure at
// offset 0 has length 3" failure on a real machine.
constexpr size_t kRawHeaderSize = 8;

struct RawHeader {
    uint8_t used20_calling_method = 0;
    uint8_t major = 0;
    uint8_t minor = 0;
    uint8_t dmi_revision = 0;
    uint32_t length = 0;  // size of the structure table that follows the header
};

bool split_raw(const std::vector<uint8_t>& full, RawHeader& hdr, std::vector<uint8_t>& table,
               std::string& err);

// Header plus table, with `length` rewritten to match the table. This is the
// exact byte layout a kernel component has to hand back to callers.
std::vector<uint8_t> join_raw(const RawHeader& hdr, const std::vector<uint8_t>& table);

struct PatchRequest {
    std::string system_serial;             // Type 1, string field 0x07
    std::string system_sku;                // Type 1, string field 0x19
    std::array<uint8_t, 16> system_uuid{}; // Type 1, binary field 0x08
    bool patch_uuid = false;
    std::string baseboard_serial;          // Type 2, string field 0x07
    std::string baseboard_asset;           // Type 2, string field 0x08
    std::string chassis_serial;            // Type 3, string field 0x07
    std::string chassis_asset;             // Type 3, string field 0x08
    // Type 4 layout, straight from the SMBIOS spec: 0x20 Serial Number,
    // 0x21 Asset Tag, 0x22 Part Number, 0x23 Core Count. An earlier version of
    // this file used 0x23 for the serial, which is the core count byte - on a
    // 6-core CPU it happened to read as string index 6 and silently patched the
    // Part Number instead. Fixed, and the test fixture that hid it is fixed too.
    std::string processor_serial;          // Type 4, string field 0x20
    std::string processor_asset;           // Type 4, string field 0x21
    std::string memory_serial;             // Type 17, string field 0x18
    // Optional per-DIMM values, used in order. Two DIMMs carrying the identical
    // serial is a tell, so the caller passes one value per Type 17 structure.
    std::vector<std::string> memory_serials;
    std::vector<std::string> memory_assets;  // Type 17, string field 0x19
};

struct PatchReport {
    std::vector<uint8_t> table;
    std::vector<std::string> applied;
    std::vector<std::string> skipped;
    size_t structure_count = 0;
    bool parsed_clean = true;
};

enum class Strict { No, Yes };

// Parse and re-serialize with the requested fields replaced. Fields whose
// structure is absent, or too short to contain the field, are reported in
// `skipped` and left alone. Everything outside the patched fields is preserved
// byte for byte, including unknown structure types and vendor padding.
PatchReport apply(const std::vector<uint8_t>& raw, const PatchRequest& req,
                  Strict strict = Strict::No);

// Read back one field of the first structure of the given type. Used by
// `spoofer dump` so it reports measured values, not assumptions.
std::string read_string_field(const std::vector<uint8_t>& raw, uint8_t type, uint8_t field_off);

std::vector<uint8_t> read_bytes_field(const std::vector<uint8_t>& raw, uint8_t type,
                                      uint8_t field_off, size_t len);

// Every string a field of the given type points at, in structure order. Needed
// when a type repeats (two DIMMs) and each copy has to be handled separately.
std::vector<std::string> read_string_fields(const std::vector<uint8_t>& raw, uint8_t type,
                                            uint8_t field_off);

// Fill a request whose replacements occupy exactly as many bytes as the values
// already in the table. apply() output is then byte-length identical to its
// input, which is what makes an in-place patch of the kernel's cached copy
// possible at all: no allocation, no pointer swap, no size change.
//
// Fields that are empty (string index 0) are left alone, because giving them a
// value would grow the structure. Those cases are reported in `notes`.
bool make_same_length_request(const std::vector<uint8_t>& table, hwid::Rng& rng,
                              PatchRequest& req,
                              std::vector<std::string>& notes);

// Number of structures of a given type in the table.
size_t count_structures(const std::vector<uint8_t>& raw, uint8_t type);

// Human readable summary: type, handle, length, declared string count.
std::vector<std::string> describe(const std::vector<uint8_t>& raw);

}  // namespace smbios
