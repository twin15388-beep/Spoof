#include "hwid/portable/smbios_patch.hpp"

#include <cstdio>
#include <utility>

namespace smbios {
namespace {

struct Structure {
    uint8_t type = 0;
    uint16_t handle = 0;
    std::vector<uint8_t> header;     // `len` bytes, copied out of the raw table
    std::vector<std::string> strings;
};

const char* type_name(uint8_t t) {
    switch (t) {
        case 0: return "BIOS";
        case 1: return "System";
        case 2: return "Baseboard";
        case 3: return "Chassis";
        case 4: return "Processor";
        case 7: return "Cache";
        case 8: return "Port Connector";
        case 16: return "Physical Memory Array";
        case 17: return "Memory Device";
        case 19: return "Memory Array Mapped Address";
        case 32: return "System Boot";
        case 127: return "End Of Table";
        default: return "OEM/Other";
    }
}

std::string hex_byte(uint8_t v) {
    char buf[5];
    std::snprintf(buf, sizeof buf, "0x%02X", static_cast<unsigned>(v));
    return std::string(buf);
}

// Firmware in the wild carries junk after the end-of-table marker and the odd
// over-long structure. Parse what we can, report the rest, and never throw the
// whole table away.
bool parse_table(const std::vector<uint8_t>& raw, std::vector<Structure>& out, std::string& err) {
    const size_t n = raw.size();
    size_t pos = 0;

    while (pos + 4 <= n) {
        const uint8_t type = raw[pos];
        const uint8_t len = raw[pos + 1];
        if (len < 4) {
            err = "structure at offset " + std::to_string(pos) + " has length " +
                  std::to_string(static_cast<int>(len));
            return false;
        }
        if (pos + len > n) {
            err = "structure at offset " + std::to_string(pos) + " runs past end of table";
            return false;
        }

        Structure s;
        s.type = type;
        s.handle = static_cast<uint16_t>(raw[pos + 2] | (raw[pos + 3] << 8));
        s.header.assign(raw.begin() + static_cast<std::ptrdiff_t>(pos),
                        raw.begin() + static_cast<std::ptrdiff_t>(pos + len));

        // String set: NUL-terminated strings, closed by one extra NUL. A
        // structure with no strings starts with that extra NUL immediately, so
        // the terminator is a double NUL there and a single NUL after the last
        // string. Getting this wrong silently eats the next structure's header.
        size_t cursor = pos + len;
        if (cursor >= n) {
            err = "no room for string set in structure at offset " + std::to_string(pos);
            return false;
        }
        if (raw[cursor] == 0) {
            if (cursor + 1 >= n || raw[cursor + 1] != 0) {
                err = "empty string set without terminator at offset " + std::to_string(pos);
                return false;
            }
            cursor += 2;
        } else {
            for (;;) {
                size_t end = cursor;
                while (end < n && raw[end] != 0) ++end;
                if (end >= n) {
                    err = "unterminated string at offset " + std::to_string(cursor);
                    return false;
                }
                s.strings.emplace_back(reinterpret_cast<const char*>(&raw[cursor]), end - cursor);
                cursor = end + 1;
                if (cursor >= n) {
                    err = "unterminated string set for structure at offset " + std::to_string(pos);
                    return false;
                }
                if (raw[cursor] == 0) {
                    ++cursor;
                    break;
                }
            }
        }

        out.push_back(std::move(s));
        pos = cursor;
        if (type == 127) break;
    }

    if (out.empty()) {
        err = "no structures parsed";
        return false;
    }
    return true;
}

bool set_string_field(Structure& s, uint8_t field_off, const std::string& value,
                      const std::string& label, PatchReport& rep) {
    if (value.empty()) return false;
    if (field_off >= s.header.size()) {
        rep.skipped.push_back(label + ": field " + hex_byte(field_off) +
                              " outside structure length " +
                              std::to_string(s.header.size()));
        return false;
    }
    if (value.size() > 64) {
        rep.skipped.push_back(label + ": value longer than 64 bytes");
        return false;
    }

    const uint8_t idx = s.header[field_off];
    if (idx == 0) {
        // Empty field: append a string and repoint the field at it.
        s.strings.push_back(value);
        const size_t new_idx = s.strings.size();
        if (new_idx > 255) {
            s.strings.pop_back();
            rep.skipped.push_back(label + ": string table full");
            return false;
        }
        s.header[field_off] = static_cast<uint8_t>(new_idx);
        rep.applied.push_back(label + ": (empty) -> \"" + value + "\"");
        return true;
    }
    if (idx > s.strings.size()) {
        rep.skipped.push_back(label + ": field points at missing string index " +
                              std::to_string(static_cast<int>(idx)));
        return false;
    }
    rep.applied.push_back(label + ": \"" + s.strings[idx - 1] + "\" -> \"" + value + "\"");
    s.strings[idx - 1] = value;
    return true;
}

bool set_binary_field(Structure& s, uint8_t field_off, const std::vector<uint8_t>& bytes,
                      const std::string& label, PatchReport& rep) {
    if (static_cast<size_t>(field_off) + bytes.size() > s.header.size()) {
        rep.skipped.push_back(label + ": field " + hex_byte(field_off) + " + " +
                              std::to_string(bytes.size()) + " bytes outside structure length " +
                              std::to_string(s.header.size()));
        return false;
    }
    std::copy(bytes.begin(), bytes.end(), s.header.begin() + field_off);
    rep.applied.push_back(label + ": replaced " + std::to_string(bytes.size()) + " bytes");
    return true;
}

void serialize(const std::vector<Structure>& structures, std::vector<uint8_t>& out) {
    for (const auto& s : structures) {
        out.insert(out.end(), s.header.begin(), s.header.end());
        for (const auto& str : s.strings) {
            out.insert(out.end(), str.begin(), str.end());
            out.push_back(0);
        }
        // Empty string set needs the double NUL up front, not one NUL.
        out.push_back(0);
        if (s.strings.empty()) out.push_back(0);
    }
}

std::string label_for(uint8_t type, const char* field) {
    return std::string(type_name(type)) + " (" + std::to_string(static_cast<int>(type)) +
           ") " + field;
}

}  // namespace

bool split_raw(const std::vector<uint8_t>& full, RawHeader& hdr, std::vector<uint8_t>& table,
               std::string& err) {
    table.clear();
    if (full.size() < kRawHeaderSize) {
        err = "buffer is " + std::to_string(full.size()) + " bytes, raw SMBIOS header alone is " +
              std::to_string(kRawHeaderSize);
        return false;
    }
    hdr.used20_calling_method = full[0];
    hdr.major = full[1];
    hdr.minor = full[2];
    hdr.dmi_revision = full[3];
    hdr.length = static_cast<uint32_t>(full[4]) | (static_cast<uint32_t>(full[5]) << 8) |
                 (static_cast<uint32_t>(full[6]) << 16) |
                 (static_cast<uint32_t>(full[7]) << 24);

    if (hdr.major != 2 && hdr.major != 3) {
        err = "implausible SMBIOS major version " + std::to_string(static_cast<int>(hdr.major));
        return false;
    }
    const size_t available = full.size() - kRawHeaderSize;
    if (hdr.length == 0) {
        err = "raw header length field is zero";
        return false;
    }
    if (hdr.length > available) {
        err = "raw header length " + std::to_string(hdr.length) + " exceeds the " +
              std::to_string(available) + " bytes actually present";
        return false;
    }
    table.assign(full.begin() + static_cast<std::ptrdiff_t>(kRawHeaderSize),
                 full.begin() + static_cast<std::ptrdiff_t>(kRawHeaderSize + hdr.length));
    return true;
}

std::vector<uint8_t> join_raw(const RawHeader& hdr, const std::vector<uint8_t>& table) {
    std::vector<uint8_t> out;
    out.reserve(kRawHeaderSize + table.size());
    out.push_back(hdr.used20_calling_method);
    out.push_back(hdr.major);
    out.push_back(hdr.minor);
    out.push_back(hdr.dmi_revision);
    const uint32_t len = static_cast<uint32_t>(table.size());
    out.push_back(static_cast<uint8_t>(len & 0xFF));
    out.push_back(static_cast<uint8_t>((len >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>((len >> 16) & 0xFF));
    out.push_back(static_cast<uint8_t>((len >> 24) & 0xFF));
    out.insert(out.end(), table.begin(), table.end());
    return out;
}

PatchReport apply(const std::vector<uint8_t>& raw, const PatchRequest& req, Strict strict) {
    PatchReport rep;

    std::vector<Structure> structures;
    std::string err;
    if (!parse_table(raw, structures, err)) {
        rep.skipped.push_back("parse failed: " + err);
        rep.parsed_clean = false;
        if (strict == Strict::Yes) return rep;
        return rep;  // nothing safe to patch
    }
    rep.structure_count = structures.size();

    size_t mem_index = 0;
    for (auto& s : structures) {
        switch (s.type) {
            case 1:
                set_string_field(s, 0x07, req.system_serial, label_for(1, "Serial Number"), rep);
                set_string_field(s, 0x19, req.system_sku, label_for(1, "SKU Number"), rep);
                if (req.patch_uuid) {
                    set_binary_field(s, 0x08,
                                     std::vector<uint8_t>(req.system_uuid.begin(),
                                                          req.system_uuid.end()),
                                     label_for(1, "UUID"), rep);
                }
                break;
            case 2:
                set_string_field(s, 0x07, req.baseboard_serial, label_for(2, "Serial Number"), rep);
                set_string_field(s, 0x08, req.baseboard_asset, label_for(2, "Asset Tag"), rep);
                break;
            case 3:
                set_string_field(s, 0x07, req.chassis_serial, label_for(3, "Serial Number"), rep);
                set_string_field(s, 0x08, req.chassis_asset, label_for(3, "Asset Tag"), rep);
                break;
            case 4:
                // Serial 0x20, Asset Tag 0x21. 0x23 is Core Count and must not be
                // touched - it is a number, not a string index.
                set_string_field(s, 0x20, req.processor_serial, label_for(4, "Serial Number"), rep);
                set_string_field(s, 0x21, req.processor_asset, label_for(4, "Asset Tag"), rep);
                break;
            case 17: {
                const std::string& value =
                    mem_index < req.memory_serials.size() ? req.memory_serials[mem_index]
                                                          : req.memory_serial;
                set_string_field(s, 0x18, value, label_for(17, "Serial Number"), rep);
                const std::string& asset =
                    mem_index < req.memory_assets.size() ? req.memory_assets[mem_index]
                                                         : std::string();
                set_string_field(s, 0x19, asset, label_for(17, "Asset Tag"), rep);
                ++mem_index;
                break;
            }
            default:
                break;
        }
    }

    serialize(structures, rep.table);
    return rep;
}

size_t count_structures(const std::vector<uint8_t>& raw, uint8_t type) {
    std::vector<Structure> structures;
    std::string err;
    if (!parse_table(raw, structures, err)) return 0;
    size_t n = 0;
    for (const auto& s : structures) {
        if (s.type == type) ++n;
    }
    return n;
}

std::vector<std::string> read_string_fields(const std::vector<uint8_t>& raw, uint8_t type,
                                            uint8_t field_off) {
    std::vector<std::string> values;
    std::vector<Structure> structures;
    std::string err;
    if (!parse_table(raw, structures, err)) return values;
    for (const auto& s : structures) {
        if (s.type != type) continue;
        if (field_off >= s.header.size()) {
            values.emplace_back();
            continue;
        }
        const uint8_t idx = s.header[field_off];
        if (idx == 0 || idx > s.strings.size()) {
            values.emplace_back();
            continue;
        }
        values.push_back(s.strings[idx - 1]);
    }
    return values;
}

bool make_same_length_request(const std::vector<uint8_t>& table, hwid::Rng& rng, PatchRequest& req,
                              std::vector<std::string>& notes) {
    req = PatchRequest{};
    bool any = false;

    auto one = [&](uint8_t type, uint8_t off, const char* label, std::string* out) {
        const std::vector<std::string> values = read_string_fields(table, type, off);
        if (values.empty()) return;
        const std::string& current = values.front();
        if (current.empty()) {
            notes.push_back(std::string(label) + ": empty in firmware, left alone");
            return;
        }
        *out = hwid::make_serial(rng, current.size());
        any = true;
    };

    one(1, 0x07, "System serial", &req.system_serial);
    one(1, 0x19, "System SKU", &req.system_sku);
    one(2, 0x07, "Baseboard serial", &req.baseboard_serial);
    one(2, 0x08, "Baseboard asset", &req.baseboard_asset);
    one(3, 0x07, "Chassis serial", &req.chassis_serial);
    one(3, 0x08, "Chassis asset", &req.chassis_asset);
    one(4, 0x20, "Processor serial", &req.processor_serial);
    one(4, 0x21, "Processor asset", &req.processor_asset);

    const std::vector<std::string> dimms = read_string_fields(table, 17, 0x18);
    const std::vector<std::string> dimm_assets = read_string_fields(table, 17, 0x19);
    for (size_t i = 0; i < dimms.size(); ++i) {
        const std::string& current = dimms[i];
        if (current.empty()) {
            notes.push_back("Memory serial: empty in firmware, left alone");
            req.memory_serials.emplace_back();
        } else {
            req.memory_serials.push_back(hwid::make_serial(rng, current.size()));
            any = true;
        }
        // "9876543210" is the classic placeholder asset tag: keeping it while the
        // serial changed is a giveaway.
        if (i < dimm_assets.size() && !dimm_assets[i].empty()) {
            req.memory_assets.push_back(hwid::make_serial(rng, dimm_assets[i].size()));
            any = true;
        } else {
            req.memory_assets.emplace_back();
        }
    }

    // The UUID is a fixed 16-byte binary field, so replacing it never changes the
    // table length.
    const std::vector<uint8_t> uuid = read_bytes_field(table, 1, 0x08, 16);
    if (uuid.size() == 16) {
        req.system_uuid = hwid::make_uuid_v4(rng);
        req.patch_uuid = true;
        any = true;
    }
    return any;
}

std::string read_string_field(const std::vector<uint8_t>& raw, uint8_t type, uint8_t field_off) {
    std::vector<Structure> structures;
    std::string err;
    if (!parse_table(raw, structures, err)) return {};
    for (const auto& s : structures) {
        if (s.type != type) continue;
        if (field_off >= s.header.size()) return {};
        const uint8_t idx = s.header[field_off];
        if (idx == 0 || idx > s.strings.size()) return {};
        return s.strings[idx - 1];
    }
    return {};
}

std::vector<uint8_t> read_bytes_field(const std::vector<uint8_t>& raw, uint8_t type,
                                      uint8_t field_off, size_t len) {
    std::vector<Structure> structures;
    std::string err;
    if (!parse_table(raw, structures, err)) return {};
    for (const auto& s : structures) {
        if (s.type != type) continue;
        if (static_cast<size_t>(field_off) + len > s.header.size()) return {};
        return std::vector<uint8_t>(s.header.begin() + field_off,
                                   s.header.begin() + field_off + static_cast<ptrdiff_t>(len));
    }
    return {};
}

std::vector<std::string> describe(const std::vector<uint8_t>& raw) {
    std::vector<std::string> lines;
    std::vector<Structure> structures;
    std::string err;
    if (!parse_table(raw, structures, err)) {
        lines.push_back("parse failed: " + err);
        return lines;
    }
    char buf[256];
    for (const auto& s : structures) {
        std::snprintf(buf, sizeof buf, "type %3u %-26s handle 0x%04X len %3u strings %zu", 
                      static_cast<unsigned>(s.type), type_name(s.type),
                      static_cast<unsigned>(s.handle), static_cast<unsigned>(s.header.size()),
                      s.strings.size());
        lines.push_back(buf);
        for (size_t i = 0; i < s.strings.size(); ++i) {
            lines.push_back("    [" + std::to_string(i + 1) + "] " + s.strings[i]);
        }
    }
    return lines;
}

}  // namespace smbios
