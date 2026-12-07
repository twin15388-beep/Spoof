// Isolated checks for the platform-independent core: the SMBIOS parser/patcher
// and the identifier generator. No Windows, no game.
#include <cassert>
#include <cstdio>
#include <cstring>
#include <set>
#include <string>
#include <vector>

#include "hwid/portable/idgen.hpp"
#include "hwid/portable/pe.hpp"
#include "hwid/portable/smbios_patch.hpp"
#include "hwid/portable/volume_detect.hpp"

namespace {

int g_failures = 0;
int g_checks = 0;

void check(bool cond, const std::string& what) {
    ++g_checks;
    if (!cond) {
        ++g_failures;
        std::printf("FAIL  %s\n", what.c_str());
    }
}

void check_eq(const std::string& got, const std::string& want, const std::string& what) {
    ++g_checks;
    if (got != want) {
        ++g_failures;
        std::printf("FAIL  %s\n        got  \"%s\"\n        want \"%s\"\n", what.c_str(),
                    got.c_str(), want.c_str());
    }
}

void push_str(std::vector<uint8_t>& t, const std::string& s) {
    t.insert(t.end(), s.begin(), s.end());
    t.push_back(0);
}

// Minimal but structurally correct table: BIOS, System, Baseboard, Chassis,
// Processor, Memory Device, End Of Table.
std::vector<uint8_t> make_table() {
    std::vector<uint8_t> t;

    // Type 0 BIOS: len 0x18, strings: vendor, version, date
    {
        std::vector<uint8_t> h(0x18, 0);
        h[0] = 0x00; h[1] = 0x18; h[2] = 0x00; h[3] = 0x00;
        h[0x04] = 1; h[0x05] = 2; h[0x08] = 3;
        t.insert(t.end(), h.begin(), h.end());
        push_str(t, "American Megatrends Inc.");
        push_str(t, "1.14");
        push_str(t, "06/12/2025");
        t.push_back(0);
    }
    // Type 1 System: len 0x1B, strings: manufacturer, product, version, serial, sku, family
    {
        std::vector<uint8_t> h(0x1B, 0);
        h[0] = 0x01; h[1] = 0x1B; h[2] = 0x01; h[3] = 0x00;
        h[0x04] = 1; h[0x05] = 2; h[0x06] = 3; h[0x07] = 4; h[0x19] = 5; h[0x1A] = 6;
        for (int i = 0; i < 16; ++i) h[0x08 + i] = static_cast<uint8_t>(0xA0 + i);
        t.insert(t.end(), h.begin(), h.end());
        push_str(t, "ASUSTeK COMPUTER INC.");
        push_str(t, "PRIME B550-PLUS");
        push_str(t, "Rev X.0x");
        push_str(t, "System Serial Number");
        push_str(t, "SKU-ORIGINAL");
        push_str(t, "To be filled by O.E.M.");
        t.push_back(0);
    }
    // Type 2 Baseboard: len 0x0F, strings: manufacturer, product, version, serial, asset
    {
        std::vector<uint8_t> h(0x0F, 0);
        h[0] = 0x02; h[1] = 0x0F; h[2] = 0x02; h[3] = 0x00;
        h[0x04] = 1; h[0x05] = 2; h[0x06] = 3; h[0x07] = 4; h[0x08] = 5;
        t.insert(t.end(), h.begin(), h.end());
        push_str(t, "ASUSTeK COMPUTER INC.");
        push_str(t, "PRIME B550-PLUS");
        push_str(t, "Rev X.0x");
        push_str(t, "Base Board Serial Number");
        push_str(t, "Default string");
        t.push_back(0);
    }
    // Type 3 Chassis: len 0x15, strings: manufacturer, version, serial, asset
    {
        std::vector<uint8_t> h(0x15, 0);
        h[0] = 0x03; h[1] = 0x15; h[2] = 0x03; h[3] = 0x00;
        h[0x04] = 1; h[0x05] = 0x03; h[0x06] = 2; h[0x07] = 3; h[0x08] = 4;
        t.insert(t.end(), h.begin(), h.end());
        push_str(t, "Default string");
        push_str(t, "Default string");
        push_str(t, "Chassis Serial Number");
        push_str(t, "Default string");
        t.push_back(0);
    }
    // Type 4 Processor: len 0x30 (2.6+), strings: socket, manufacturer, version, serial, asset, part
    {
        std::vector<uint8_t> h(0x30, 0);
        h[0] = 0x04; h[1] = 0x30; h[2] = 0x04; h[3] = 0x00;
        h[0x04] = 1; h[0x07] = 2; h[0x10] = 3;
        // Spec layout: 0x20 serial, 0x21 asset, 0x22 part, 0x23 core count.
        // Getting this wrong is what the old fixture did, and it hid a real bug.
        h[0x20] = 4; h[0x21] = 5; h[0x22] = 6;
        h[0x23] = 8; h[0x24] = 8; h[0x25] = 12;
        for (int i = 0; i < 8; ++i) h[0x08 + i] = static_cast<uint8_t>(0x30 + i);
        t.insert(t.end(), h.begin(), h.end());
        push_str(t, "AM4");
        push_str(t, "Advanced Micro Devices, Inc.");
        push_str(t, "AMD Ryzen 7 5800X 8-Core Processor");
        push_str(t, "Processor Serial");
        push_str(t, "Processor Asset");
        push_str(t, "Processor Part");
        t.push_back(0);
    }
    // Type 17 Memory Device: len 0x28, strings: locator, bank, manufacturer, serial, asset, part
    {
        std::vector<uint8_t> h(0x28, 0);
        h[0] = 0x11; h[1] = 0x28; h[2] = 0x05; h[3] = 0x00;
        h[0x10] = 1; h[0x11] = 2; h[0x17] = 3; h[0x18] = 4; h[0x19] = 5; h[0x1A] = 6;
        t.insert(t.end(), h.begin(), h.end());
        push_str(t, "DIMM_A1");
        push_str(t, "BANK 0");
        push_str(t, "Corsair");
        push_str(t, "00000000");
        push_str(t, "Asset Tag");
        push_str(t, "CMK16GX4M2B3200C16");
        t.push_back(0);
    }
    // Type 127 End Of Table: len 4, no strings
    {
        std::vector<uint8_t> h = {0x7F, 0x04, 0xFE, 0x00};
        t.insert(t.end(), h.begin(), h.end());
        t.push_back(0);
        t.push_back(0);
    }
    return t;
}

void test_smbios_roundtrip() {
    const auto table = make_table();
    const auto lines = smbios::describe(table);
    check(!lines.empty(), "describe returns lines");
    check(lines[0].find("BIOS") != std::string::npos, "describe names type 0 as BIOS");

    // No patches requested: byte-identical output.
    smbios::PatchRequest empty;
    const auto rep = smbios::apply(table, empty, smbios::Strict::Yes);
    check(rep.parsed_clean, "clean parse of synthetic table");
    check(rep.structure_count == 7, "seven structures parsed, got " + std::to_string(rep.structure_count));
    check(rep.table == table, "identity patch reproduces the table byte for byte");
}

void test_smbios_patch_strings() {
    const auto table = make_table();
    smbios::PatchRequest req;
    req.system_serial = "SYS0000001";
    req.system_sku = "SKU0000001";
    req.baseboard_serial = "BRD0000001";
    req.chassis_serial = "CHS0000001";
    req.chassis_asset = "AST0000001";
    req.processor_serial = "CPU0000001";
    req.memory_serial = "MEM0000001";

    const auto rep = smbios::apply(table, req, smbios::Strict::Yes);
    check(rep.parsed_clean, "parse clean while patching");
    check(rep.applied.size() == 7, "seven fields applied, got " + std::to_string(rep.applied.size()));
    check(rep.skipped.empty(), "nothing skipped");

    // Re-parse the patched table and read the strings back through the fields.
    const auto again = smbios::apply(rep.table, smbios::PatchRequest{}, smbios::Strict::Yes);
    check(again.parsed_clean, "patched table still parses");
    check(again.structure_count == rep.structure_count, "structure count preserved");

    const std::string text(rep.table.begin(), rep.table.end());
    check(text.find("SYS0000001") != std::string::npos, "system serial present");
    check(text.find("MEM0000001") != std::string::npos, "memory serial present");
    check(text.find("System Serial Number") == std::string::npos, "old system serial gone");
}

void test_smbios_uuid() {
    const auto table = make_table();
    smbios::PatchRequest req;
    req.patch_uuid = true;
    req.system_uuid = {0x01,0x02,0x03,0x04,0x05,0x06,0x47,0x08,0x89,0x0A,0x0B,0x0C,0x0D,0x0E,0x0F,0x10};

    const auto rep = smbios::apply(table, req, smbios::Strict::Yes);
    check(rep.applied.size() == 1, "uuid patch applied once");

    // Locate Type 1 in the patched table and compare field 0x08.
    size_t pos = 0;
    bool found = false;
    while (pos + 4 < rep.table.size()) {
        const uint8_t type = rep.table[pos];
        const uint8_t len = rep.table[pos + 1];
        if (type == 1) {
            check_eq(hwid::hex_upper(&rep.table[pos + 0x08], 16),
                     "0102030405064708890A0B0C0D0E0F10", "uuid bytes written at 0x08");
            found = true;
            break;
        }
        size_t cursor = pos + len;
        while (cursor + 1 < rep.table.size() &&
               !(rep.table[cursor] == 0 && rep.table[cursor + 1] == 0)) {
            ++cursor;
        }
        pos = cursor + 2;
    }
    check(found, "type 1 located in patched table");
}

void test_smbios_short_structure() {
    // Chassis table without the asset tag field: the patch must be refused, not
    // written out of bounds.
    std::vector<uint8_t> t;
    {
        std::vector<uint8_t> h(0x08, 0);
        h[0] = 0x03; h[1] = 0x08; h[2] = 0x00; h[3] = 0x00;
        h[0x04] = 1; h[0x07] = 2;
        t.insert(t.end(), h.begin(), h.end());
        push_str(t, "Vendor");
        push_str(t, "Old chassis serial");
        t.push_back(0);
    }
    t.insert(t.end(), {0x7F, 0x04, 0xFE, 0x00, 0x00, 0x00});

    smbios::PatchRequest req;
    req.chassis_serial = "CHS9999999";
    req.chassis_asset = "AST9999999";

    const auto rep = smbios::apply(t, req, smbios::Strict::No);
    check(rep.applied.size() == 1, "only the in-range field is applied");
    check(rep.skipped.size() == 1, "asset tag reported as skipped");
    check(rep.skipped[0].find("outside structure length") != std::string::npos,
          "skip reason names the length problem");
}

void test_smbios_garbage() {
    std::vector<uint8_t> junk = {0x01, 0x02, 0x03};
    const auto rep = smbios::apply(junk, smbios::PatchRequest{}, smbios::Strict::No);
    check(rep.table.empty(), "garbage input yields no table");
    check(!rep.parsed_clean, "garbage input flagged");

    std::vector<uint8_t> truncated = {0x01, 0x40, 0x00, 0x00, 'A', 0x00};
    const auto rep2 = smbios::apply(truncated, smbios::PatchRequest{}, smbios::Strict::No);
    check(rep2.table.empty(), "over-long structure rejected");
}

void test_idgen() {
    hwid::Rng a(0x12345678ull), b(0x12345678ull);
    check(a.next() == b.next(), "same seed, same stream");

    hwid::Rng rng(42);
    const auto uuid = hwid::make_uuid_v4(rng);
    check((uuid[7] & 0xF0) == 0x40, "uuid version nibble is 4");
    check((uuid[8] & 0xC0) == 0x80, "uuid variant bits are RFC 4122");

    const std::string g = hwid::format_guid_lower(uuid);
    check_eq(std::to_string(g.size()), "36", "guid string length");
    check(g[8] == '-' && g[13] == '-' && g[18] == '-' && g[23] == '-', "guid dashes in place");
    // Field order check against a known vector.
    std::array<uint8_t, 16> v = {0x33,0x22,0x11,0x00, 0x55,0x44, 0x77,0x66,
                                 0x88,0x99, 0xAA,0xBB,0xCC,0xDD,0xEE,0xFF};
    check_eq(hwid::format_guid_lower(v), "00112233-4455-6677-8899-aabbccddeeff",
             "guid mixed-endian field swap");

    // Serials are unique across a run and free of ambiguous characters.
    std::set<std::string> seen;
    hwid::Rng r2(7);
    for (int i = 0; i < 5000; ++i) {
        const std::string s = hwid::make_serial(r2, 12);
        check_eq(std::to_string(s.size()), "12", "serial length");
        check(s.find_first_of("01IO") == std::string::npos, "serial avoids ambiguous chars");
        seen.insert(s);
    }
    check(seen.size() == 5000, "5000 serials collision free, got " + std::to_string(seen.size()));

    // MAC formatting and flags.
    hwid::Rng r3(99);
    const std::array<uint8_t, 3> oui = {0x00, 0x1A, 0x2B};
    for (int i = 0; i < 1000; ++i) {
        const std::string mac = hwid::make_mac(r3, oui);
        check_eq(std::to_string(mac.size()), "12", "mac length");
        check(mac.find_first_not_of("0123456789ABCDEF") == std::string::npos, "mac is uppercase hex");
        const unsigned first = std::stoul(mac.substr(0, 2), nullptr, 16);
        check((first & 0x02) != 0, "mac locally administered bit set");
        check((first & 0x01) == 0, "mac not multicast");
    }

    // Volume serials never hit the two values FSCTL_SET_VOLUME_SERIAL trips on.
    hwid::Rng r4(5);
    for (int i = 0; i < 10000; ++i) {
        const uint32_t v = hwid::make_volume_serial(r4);
        check(v != 0 && v != 0xFFFFFFFFu, "volume serial valid");
    }

    // range() is inclusive on both ends and never leaves the span.
    hwid::Rng r5(11);
    bool saw_lo = false, saw_hi = false;
    for (int i = 0; i < 20000; ++i) {
        const uint32_t v = r5.range(3, 9);
        check(v >= 3 && v <= 9, "range inside bounds");
        if (v == 3) saw_lo = true;
        if (v == 9) saw_hi = true;
    }
    check(saw_lo && saw_hi, "range hits both endpoints");
}


void test_read_fields() {
    const auto table = make_table();
    check_eq(smbios::read_string_field(table, 1, 0x07), "System Serial Number", "read type 1 serial");
    check_eq(smbios::read_string_field(table, 2, 0x07), "Base Board Serial Number", "read type 2 serial");
    check_eq(smbios::read_string_field(table, 3, 0x08), "Default string", "read type 3 asset tag");
    check_eq(smbios::read_string_field(table, 4, 0x20), "Processor Serial", "read type 4 serial");
    check_eq(smbios::read_string_field(table, 4, 0x21), "Processor Asset", "read type 4 asset");
    check_eq(smbios::read_string_field(table, 17, 0x18), "00000000", "read type 17 serial");
    check_eq(smbios::read_string_field(table, 99, 0x00), "", "absent type returns empty");
    check_eq(smbios::read_string_field(table, 1, 0x40), "", "out-of-range field returns empty");

    const auto uuid = smbios::read_bytes_field(table, 1, 0x08, 16);
    check(uuid.size() == 16, "uuid field is 16 bytes");
    check(uuid.size() == 16 && uuid[0] == 0xA0 && uuid[15] == 0xAF, "uuid bytes match table");
    check(smbios::read_bytes_field(table, 1, 0x08, 4096).empty(), "oversized read refused");
}

void test_patch_readback() {
    const auto table = make_table();
    smbios::PatchRequest req;
    req.system_serial = "SYS0000002";
    req.patch_uuid = true;
    req.system_uuid = {0xDE,0xAD,0xBE,0xEF,0x01,0x02,0x43,0x04,0x85,0x06,0x07,0x08,0x09,0x0A,0x0B,0x0C};
    const auto rep = smbios::apply(table, req, smbios::Strict::Yes);
    check_eq(smbios::read_string_field(rep.table, 1, 0x07), "SYS0000002", "patched serial reads back");
    const auto uuid = smbios::read_bytes_field(rep.table, 1, 0x08, 16);
    check(uuid.size() == 16 && uuid[0] == 0xDE && uuid[12] == 0x09, "patched uuid reads back");
    // Untouched neighbours stay untouched.
    check_eq(smbios::read_string_field(rep.table, 2, 0x07), "Base Board Serial Number",
             "baseboard serial preserved");
    check_eq(smbios::read_string_field(rep.table, 1, 0x04), "ASUSTeK COMPUTER INC.",
             "manufacturer string preserved");
}


void test_raw_header() {
    const auto table = make_table();
    // What GetSystemFirmwareTable('RSMB') actually returns: a RawSMBIOSData
    // header, then the structures.
    const std::vector<uint8_t> header = {0x00, 0x03, 0x02, 0x03,
                                         static_cast<uint8_t>(table.size() & 0xFF),
                                         static_cast<uint8_t>((table.size() >> 8) & 0xFF), 0x00,
                                         0x00};
    std::vector<uint8_t> full = header;
    full.insert(full.end(), table.begin(), table.end());

    smbios::RawHeader hdr;
    std::vector<uint8_t> got;
    std::string err;
    check(smbios::split_raw(full, hdr, got, err), "split_raw accepts a valid buffer");
    check(!got.empty(), "split_raw produced a table");
    check(got == table, "split_raw returns exactly the table bytes");
    check(hdr.major == 3 && hdr.minor == 2 && hdr.dmi_revision == 3, "header fields parsed");
    check(hdr.length == table.size(), "header length matches");

    // Round trip: join then split again.
    const auto rejoined = smbios::join_raw(hdr, got);
    check(rejoined == full, "join_raw reproduces the original buffer");

    // A table that grew must get a corrected length field.
    auto bigger = got;
    bigger.push_back(0x7F);
    const auto relaid = smbios::join_raw(hdr, bigger);
    smbios::RawHeader hdr2;
    std::vector<uint8_t> table2;
    check(smbios::split_raw(relaid, hdr2, table2, err), "split_raw accepts the regrown buffer");
    check(hdr2.length == bigger.size(), "join_raw rewrote the length field");
    check(table2 == bigger, "regrown table survives the round trip");

    // Rejections.
    std::vector<uint8_t> tiny = {0x00, 0x03};
    check(!smbios::split_raw(tiny, hdr2, table2, err), "buffer under 8 bytes rejected");

    auto bad_major = full;
    bad_major[1] = 0x07;
    check(!smbios::split_raw(bad_major, hdr2, table2, err), "implausible major version rejected");

    auto zero_len = full;
    zero_len[4] = 0x00; zero_len[5] = 0x00; zero_len[6] = 0x00; zero_len[7] = 0x00;
    check(!smbios::split_raw(zero_len, hdr2, table2, err), "zero length rejected");

    auto too_long = full;
    too_long[4] = 0xFF; too_long[5] = 0xFF;
    check(!smbios::split_raw(too_long, hdr2, table2, err), "length past buffer end rejected");
}

void test_patched_table_through_header() {
    // End to end: split, patch, join, split again, read the patched field back.
    const auto table = make_table();
    std::vector<uint8_t> full = {0x00, 0x03, 0x02, 0x03,
                                 static_cast<uint8_t>(table.size() & 0xFF),
                                 static_cast<uint8_t>((table.size() >> 8) & 0xFF), 0x00, 0x00};
    full.insert(full.end(), table.begin(), table.end());

    smbios::RawHeader hdr;
    std::vector<uint8_t> bare;
    std::string err;
    check(smbios::split_raw(full, hdr, bare, err), "split before patch");

    smbios::PatchRequest req;
    req.system_serial = "SYS1234567";
    req.patch_uuid = true;
    req.system_uuid = {0x11,0x22,0x33,0x44,0x55,0x66,0x47,0x88,0x89,0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,0x00};
    const auto rep = smbios::apply(bare, req, smbios::Strict::Yes);
    check(rep.parsed_clean, "patch of a bare table parses");

    const auto served = smbios::join_raw(hdr, rep.table);
    smbios::RawHeader hdr2;
    std::vector<uint8_t> bare2;
    check(smbios::split_raw(served, hdr2, bare2, err), "split after join");
    check_eq(smbios::read_string_field(bare2, 1, 0x07), "SYS1234567",
             "patched serial visible through the served buffer");
}


void test_volume_detect() {
    // NTFS: "NTFS    " at 0x03, serial 8 bytes at 0x48.
    std::vector<uint8_t> ntfs(512, 0);
    std::memcpy(&ntfs[3], "NTFS    ", 8);
    ntfs[11] = 0x00; ntfs[12] = 0x02;  // 512 bytes per sector
    const uint64_t ntfs_serial = 0xB4E09C61E09C2C1Cull;
    for (int i = 0; i < 8; ++i) ntfs[0x48 + i] = static_cast<uint8_t>((ntfs_serial >> (8 * i)) & 0xFF);
    ntfs[510] = 0x55; ntfs[511] = 0xAA;

    auto slot = volume::detect(ntfs.data(), ntfs.size());
    check(slot.fs == volume::Fs::Ntfs, "detects NTFS");
    check(slot.offset == 0x48 && slot.size == 8, "NTFS serial at 0x48, 8 bytes");
    check(slot.writable, "NTFS writable");
    check(slot.value == ntfs_serial, "NTFS serial value read little-endian");
    check_eq(std::string(volume::fs_name(slot.fs)), "NTFS", "fs_name NTFS");

    // Round trip through store().
    auto copy = ntfs;
    volume::store(copy.data(), slot, 0x1122334455667788ull);
    check(volume::detect(copy.data(), copy.size()).value == 0x1122334455667788ull,
          "store writes NTFS serial little-endian");

    // FAT32: BPB with a cluster count above the FAT32 threshold, serial at 0x43.
    std::vector<uint8_t> fat32(512, 0);
    fat32[0] = 0xEB; fat32[1] = 0x76; fat32[2] = 0x90;
    auto wr16 = [](std::vector<uint8_t>& v, size_t off, uint16_t x) {
        v[off] = static_cast<uint8_t>(x & 0xFF);
        v[off + 1] = static_cast<uint8_t>((x >> 8) & 0xFF);
    };
    auto wr32 = [](std::vector<uint8_t>& v, size_t off, uint32_t x) {
        for (int i = 0; i < 4; ++i) v[off + i] = static_cast<uint8_t>((x >> (8 * i)) & 0xFF);
    };
    wr16(fat32, 11, 512);
    fat32[13] = 1;            // sectors per cluster
    wr16(fat32, 14, 32);      // reserved
    fat32[16] = 2;            // number of FATs
    wr16(fat32, 17, 0);       // root entries
    wr16(fat32, 19, 0);       // total16
    fat32[21] = 0xF8;         // media
    wr16(fat32, 22, 0);       // fat_sz16
    wr32(fat32, 32, 200000);  // total32
    wr32(fat32, 36, 1000);    // fat_sz32
    fat32[510] = 0x55; fat32[511] = 0xAA;
    wr32(fat32, 0x43, 0xDEADBEEF);
    slot = volume::detect(fat32.data(), fat32.size());
    check(slot.fs == volume::Fs::Fat32, "detects FAT32 by cluster count");
    check(slot.offset == 0x43 && slot.size == 4, "FAT32 serial at 0x43, 4 bytes");
    check(slot.value == 0xDEADBEEFull, "FAT32 serial value");

    // FAT16: same BPB shape, cluster count in the FAT16 band.
    std::vector<uint8_t> fat16(512, 0);
    fat16[0] = 0xEB; fat16[1] = 0x3C; fat16[2] = 0x90;
    wr16(fat16, 11, 512);
    fat16[13] = 4;
    wr16(fat16, 14, 1);
    fat16[16] = 2;
    wr16(fat16, 17, 512);
    wr16(fat16, 19, 65000);
    fat16[21] = 0xF8;
    wr16(fat16, 22, 32);
    fat16[510] = 0x55; fat16[511] = 0xAA;
    wr32(fat16, 0x27, 0x12345678);
    slot = volume::detect(fat16.data(), fat16.size());
    check(slot.fs == volume::Fs::Fat16, "detects FAT16");
    check(slot.offset == 0x27 && slot.size == 4, "FAT16 serial at 0x27, 4 bytes");
    check(slot.value == 0x12345678ull, "FAT16 serial value");

    // FAT12: 1.44M floppy geometry.
    std::vector<uint8_t> fat12(512, 0);
    fat12[0] = 0xEB; fat12[1] = 0x3C; fat12[2] = 0x90;
    wr16(fat12, 11, 512);
    fat12[13] = 1;
    wr16(fat12, 14, 1);
    fat12[16] = 2;
    wr16(fat12, 17, 224);
    wr16(fat12, 19, 2880);
    fat12[21] = 0xF0;
    wr16(fat12, 22, 9);
    fat12[510] = 0x55; fat12[511] = 0xAA;
    slot = volume::detect(fat12.data(), fat12.size());
    check(slot.fs == volume::Fs::Fat12, "detects FAT12");

    // exFAT: recognised, and refused for writing.
    std::vector<uint8_t> exfat(512, 0);
    exfat[0] = 0xEB; exfat[1] = 0x76; exfat[2] = 0x90;
    std::memcpy(&exfat[3], "EXFAT   ", 8);
    wr32(exfat, 0x64, 0xCAFEBABE);
    exfat[510] = 0x55; exfat[511] = 0xAA;
    slot = volume::detect(exfat.data(), exfat.size());
    check(slot.fs == volume::Fs::ExFat, "detects exFAT");
    check(slot.offset == 0x64 && slot.size == 4, "exFAT serial at 0x64, 4 bytes");
    check(!slot.writable, "exFAT refused for writing");

    // Garbage and short buffers.
    std::vector<uint8_t> junk(512, 0x41);
    slot = volume::detect(junk.data(), junk.size());
    check(slot.fs == volume::Fs::Unknown, "garbage sector not misdetected");
    check(slot.size == 0 && !slot.writable, "garbage gives no writable slot");
    std::vector<uint8_t> tiny(64, 0);
    check(volume::detect(tiny.data(), tiny.size()).fs == volume::Fs::Unknown,
          "short buffer rejected");
    check(volume::detect(nullptr, 0).fs == volume::Fs::Unknown, "null buffer rejected");
}

void test_count_structures_and_dimms() {
    const auto table = make_table();
    check(smbios::count_structures(table, 1) == 1, "one type 1 structure");
    check(smbios::count_structures(table, 127) == 1, "one end-of-table marker");
    check(smbios::count_structures(table, 99) == 0, "absent type counts zero");

    smbios::PatchRequest req;
    req.memory_serial = "FALLBACK";
    req.memory_serials = {"DIMM0001", "DIMM0002"};
    const auto rep = smbios::apply(table, req, smbios::Strict::Yes);
    check(rep.applied.size() == 1, "single DIMM patched once");
    check_eq(smbios::read_string_field(rep.table, 17, 0x18), "DIMM0001",
             "first DIMM gets the first per-DIMM serial");

    // Two DIMMs: distinct values, in order.
    auto two = make_table();
    // Duplicate the Type 17 structure by inserting a copy before the end marker.
    size_t pos = 0;
    size_t t17 = 0, t17_len = 0;
    while (pos + 4 < two.size()) {
        if (two[pos] == 17) { t17 = pos; t17_len = two[pos + 1]; break; }
        size_t cursor = pos + two[pos + 1];
        while (cursor + 1 < two.size() && !(two[cursor] == 0 && two[cursor + 1] == 0)) ++cursor;
        pos = cursor + 2;
    }
    check(t17 != 0, "type 17 located for duplication");
    size_t cursor = t17 + t17_len;
    while (cursor + 1 < two.size() && !(two[cursor] == 0 && two[cursor + 1] == 0)) ++cursor;
    const size_t struct_end = cursor + 2;
    std::vector<uint8_t> dup(two.begin() + static_cast<std::ptrdiff_t>(t17),
                             two.begin() + static_cast<std::ptrdiff_t>(struct_end));
    dup[3] = 0x06;  // distinct handle
    two.insert(two.begin() + static_cast<std::ptrdiff_t>(struct_end), dup.begin(), dup.end());
    check(smbios::count_structures(two, 17) == 2, "duplicated table has two DIMMs");

    const auto rep2 = smbios::apply(two, req, smbios::Strict::Yes);
    check(rep2.applied.size() == 2, "both DIMMs patched");
    const std::string text(rep2.table.begin(), rep2.table.end());
    check(text.find("DIMM0001") != std::string::npos, "first DIMM serial present");
    check(text.find("DIMM0002") != std::string::npos, "second DIMM serial present");
}

}  // namespace


// The property the driver depends on: after make_same_length_request(), apply()
// returns a table of exactly the same byte length as the input. If this ever
// breaks, an in-place patch of the cached copy stops being possible.
void test_same_length_request() {
    const auto table = make_table();
    hwid::Rng rng(0x5EED1234ULL);
    smbios::PatchRequest req;
    std::vector<std::string> notes;
    const bool any = smbios::make_same_length_request(table, rng, req, notes);
    check(any, "same-length: at least one field patched");

    const auto rep = smbios::apply(table, req, smbios::Strict::No);
    check(rep.parsed_clean, "same-length: table still parses");
    check(rep.table.size() == table.size(), "same-length: length unchanged");
    check(!rep.applied.empty(), "same-length: something was applied");
    check(rep.skipped.empty(), "same-length: nothing skipped");

    // Every replaced string keeps the byte count of the value it replaced.
    const auto before = smbios::read_string_fields(table, 1, 0x07);
    const auto after = smbios::read_string_fields(rep.table, 1, 0x07);
    check(before.size() == 1 && after.size() == 1, "same-length: system serial present");
    if (before.size() == 1 && after.size() == 1) {
        check(before[0].size() == after[0].size(), "same-length: system serial byte count");
        check(before[0] != after[0], "same-length: system serial value changed");
    }

    // UUID occupies a fixed 16 bytes, so it is patched without any growth.
    const auto uuid_before = smbios::read_string_field(table, 1, 0x08);
    check(rep.table.size() == table.size(), "same-length: uuid did not grow the table");

    // And the whole thing survives a trip through the RawSMBIOSData header.
    smbios::RawHeader hdr;
    hdr.major = 3;
    hdr.minor = 2;
    hdr.length = static_cast<uint32_t>(table.size());
    const auto raw_in = smbios::join_raw(hdr, table);
    const auto raw_out = smbios::join_raw(hdr, rep.table);
    check(raw_in.size() == raw_out.size(), "same-length: RawSMBIOSData length unchanged");

    smbios::RawHeader hdr2;
    std::vector<uint8_t> bare2;
    std::string err;
    check(smbios::split_raw(raw_out, hdr2, bare2, err), "same-length: patched raw splits");
    check(bare2.size() == table.size(), "same-length: split table length unchanged");
    (void)uuid_before;
}


// A synthetic PE32+ with exactly one export, so the reader can be checked without
// shipping a 12 MB ntoskrnl.exe in the repository.
std::vector<uint8_t> make_pe(const std::string& export_name, const std::vector<uint8_t>& body) {
    const uint32_t kRawPtr = 0x200;
    const uint32_t kVa = 0x1000;
    auto rva = [&](size_t off) { return static_cast<uint32_t>(off - kRawPtr + kVa); };

    std::vector<uint8_t> img(0x600, 0);
    auto put32 = [&](size_t off, uint32_t v) {
        img[off] = static_cast<uint8_t>(v & 0xFF);
        img[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFF);
        img[off + 2] = static_cast<uint8_t>((v >> 16) & 0xFF);
        img[off + 3] = static_cast<uint8_t>((v >> 24) & 0xFF);
    };
    auto put16 = [&](size_t off, uint16_t v) {
        img[off] = static_cast<uint8_t>(v & 0xFF);
        img[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFF);
    };

    img[0] = 'M';
    img[1] = 'Z';
    put32(0x3C, 0x40);
    put32(0x40, 0x00004550u);
    const size_t coff = 0x44;
    put16(coff, 0x8664);        // machine
    put16(coff + 2, 1);         // sections
    put32(coff + 4, 0x5EEDBEEF);  // timestamp
    put16(coff + 16, 240);      // optional header size (PE32+)
    const size_t opt = coff + 20;
    put16(opt, 0x20B);
    const size_t dirs = opt + 112;
    put32(dirs, kVa);      // export directory RVA
    put32(dirs + 4, 40);   // export directory size

    const size_t sec = opt + 240;
    // name is written below; section covers the whole raw area
    put32(sec + 8, 0x400);  // virtual size
    put32(sec + 12, kVa);
    put32(sec + 16, 0x400);  // raw size
    put32(sec + 20, kRawPtr);

    const size_t dir = kRawPtr;
    const size_t names_arr = dir + 0x30;   // 1 entry
    const size_t ords_arr = dir + 0x34;    // 1 entry
    const size_t funcs_arr = dir + 0x38;   // 1 entry
    const size_t name_str = dir + 0x40;
    const size_t body_at = dir + 0x80;

    put32(dir + 12, rva(name_str));  // Name RVA of the dll
    put32(dir + 24, 1);              // NumberOfNames
    put32(dir + 28, rva(funcs_arr)); // AddressOfFunctions
    put32(dir + 32, rva(names_arr)); // AddressOfNames
    put32(dir + 36, rva(ords_arr));  // AddressOfNameOrdinals

    put32(names_arr, rva(name_str));
    put16(ords_arr, 0);
    put32(funcs_arr, rva(body_at));

    for (size_t i = 0; i < export_name.size(); ++i) {
        img[name_str + i] = static_cast<uint8_t>(export_name[i]);
    }
    for (size_t i = 0; i < body.size(); ++i) {
        img[body_at + i] = body[i];
    }
    return img;
}

void test_pe_export() {
    const std::vector<uint8_t> body = {0x48, 0x8B, 0xC4, 0x48, 0x89, 0x58, 0x08,
                                       0x48, 0x89, 0x70, 0x10, 0x48, 0x83, 0xEC, 0x20, 0x90};
    const auto img = make_pe("NtQuerySystemInformation", body);

    hwid::pe::ExportInfo info;
    std::string err;
    check(hwid::pe::find_export(img, "NtQuerySystemInformation", info, err), "pe: export found");
    check(info.machine == 0x8664, "pe: machine is x64");
    check(std::string(hwid::pe::machine_name(info.machine)) == "x64", "pe: machine name");
    check(info.rva != 0 && info.file_offset != 0, "pe: rva and offset filled");

    std::vector<uint8_t> bytes;
    check(hwid::pe::export_bytes(img, "NtQuerySystemInformation", 16, bytes, err),
          "pe: bytes read");
    check(bytes.size() == 16, "pe: 16 bytes");
    check(bytes == body, "pe: bytes match the body");

    // Clamped to what the file actually holds, never past the end.
    std::vector<uint8_t> big;
    check(hwid::pe::export_bytes(img, "NtQuerySystemInformation", 100000, big, err),
          "pe: over-long read clamps");
    check(big.size() <= img.size(), "pe: clamp stays inside the file");

    check(!hwid::pe::find_export(img, "NtQuerySystemTime", info, err), "pe: missing export fails");
    check(!err.empty(), "pe: missing export has a reason");

    const std::vector<uint8_t> garbage(64, 0x41);
    check(!hwid::pe::find_export(garbage, "x", info, err), "pe: garbage rejected");
    const std::vector<uint8_t> tiny = {'M', 'Z'};
    check(!hwid::pe::find_export(tiny, "x", info, err), "pe: short image rejected");
}


// Regression for the offset bug: Type 4 Serial Number is at 0x20, not 0x23.
// 0x23 is Core Count, and patching it as a string index corrupts the record.
void test_processor_offsets() {
    const auto table = make_table();
    smbios::PatchRequest req;
    req.processor_serial = "CPUSERIAL0000000";
    req.processor_asset = "CPUASSET0000000";
    const auto rep = smbios::apply(table, req, smbios::Strict::Yes);
    check(rep.parsed_clean, "type 4: table parses");

    check_eq(smbios::read_string_field(rep.table, 4, 0x20), "CPUSERIAL0000000",
             "type 4: serial written at 0x20");
    check_eq(smbios::read_string_field(rep.table, 4, 0x21), "CPUASSET0000000",
             "type 4: asset written at 0x21");

    // The part number must be untouched: that is what the old offset hit.
    check_eq(smbios::read_string_field(rep.table, 4, 0x22), "Processor Part",
             "type 4: part number untouched");

    // And the core count byte must still be a number, not a string index.
    size_t at = 0;
    bool found = false;
    for (size_t i = 0; i + 4 < rep.table.size(); ++i) {
        if (rep.table[i] == 0x04 && rep.table[i + 1] == 0x30) {
            at = i;
            found = true;
            break;
        }
    }
    check(found, "type 4: structure located");
    if (found) {
        check(rep.table[at + 0x23] == 8, "type 4: core count byte untouched");
        check(rep.table[at + 0x25] == 12, "type 4: thread count byte untouched");
    }
    check(rep.table.size() == table.size(), "type 4: length unchanged");
}

int main() {
    test_smbios_roundtrip();
    test_smbios_patch_strings();
    test_smbios_uuid();
    test_smbios_short_structure();
    test_smbios_garbage();
    test_read_fields();
    test_patch_readback();
    test_raw_header();
    test_patched_table_through_header();
    test_volume_detect();
    test_count_structures_and_dimms();
    test_same_length_request();
    test_pe_export();
    test_processor_offsets();
    test_idgen();

    std::printf("\n%d checks, %d failures\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
