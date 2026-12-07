#include "spoof/SmbiosParser.hpp"

#include <algorithm>
#include <cstring>

namespace spoof {

namespace {

uint16_t ReadLe16(const uint8_t* p) {
    return static_cast<uint16_t>(static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8));
}

uint32_t ReadLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

std::string SanitizeSmbiosString(std::span<const uint8_t> raw) {
    std::string out;
    out.reserve(raw.size());
    for (uint8_t b : raw) {
        if (b >= 0x20u && b < 0x7Fu) {
            out.push_back(static_cast<char>(b));
        } else {
            out.push_back('.');
        }
    }
    return out;
}

void AddStringField(std::vector<SmbiosFieldEntry>& out, const SmbiosStructure& s, size_t offset, std::string name) {
    const auto f = ReadSmbiosString(s, offset);
    SmbiosFieldEntry entry;
    entry.name = std::move(name);
    entry.offset = offset;
    entry.value = f.value;
    if (!f.fieldPresent) {
        entry.note = "field absent in this structure length";
    } else if (f.rawIndex == 0) {
        entry.note = "not specified (string index 0)";
    } else if (!f.indexValid) {
        entry.note = "invalid string index";
    }
    out.push_back(std::move(entry));
}

void AddByteField(std::vector<SmbiosFieldEntry>& out, const SmbiosStructure& s, size_t offset, std::string name) {
    SmbiosFieldEntry entry;
    entry.name = std::move(name);
    entry.offset = offset;
    if (offset < s.formatted.size()) {
        entry.value = std::to_string(s.formatted[offset]);
    } else {
        entry.note = "field absent in this structure length";
    }
    out.push_back(std::move(entry));
}

} // namespace

std::optional<RawSmbiosHeader> ParseRawSmbiosHeader(std::span<const uint8_t> rsmbBuffer) {
    if (rsmbBuffer.size() < kRawSmbiosHeaderSize || rsmbBuffer.size() > kMaxSmbiosBlobBytes) {
        return std::nullopt;
    }
    RawSmbiosHeader h;
    h.used20CallingMethod = rsmbBuffer[0];
    h.majorVersion = rsmbBuffer[1];
    h.minorVersion = rsmbBuffer[2];
    h.dmiRevision = rsmbBuffer[3];
    h.length = ReadLe32(rsmbBuffer.data() + 4);
    if (h.length > rsmbBuffer.size() - kRawSmbiosHeaderSize) {
        return std::nullopt;
    }
    if (h.majorVersion < 2 || h.majorVersion > 4) {
        return std::nullopt;
    }
    return h;
}

SmbiosTable ParseSmbiosTableData(std::span<const uint8_t> tableData, RawSmbiosHeader header) {
    SmbiosTable out;
    out.header = header;
    std::array<size_t, 256> typeCounts{};

    size_t pos = 0;
    while (pos < tableData.size()) {
        if (out.structures.size() >= kMaxSmbiosStructures) {
            out.malformed = true;
            out.error = "structure count exceeded bound";
            break;
        }
        if (tableData.size() - pos < 4) {
            out.malformed = true;
            out.error = "truncated structure header";
            break;
        }

        const uint8_t type = tableData[pos];
        const uint8_t length = tableData[pos + 1];
        const uint16_t handle = ReadLe16(tableData.data() + pos + 2);
        if (length < 4) {
            out.malformed = true;
            out.error = "formatted length < 4";
            break;
        }
        if (static_cast<size_t>(length) > tableData.size() - pos) {
            out.malformed = true;
            out.error = "formatted area exceeds table bounds";
            break;
        }

        SmbiosStructure s;
        s.type = type;
        s.formattedLength = length;
        s.handle = handle;
        s.tableOffset = pos;
        s.occurrence = typeCounts[type]++;
        s.formatted.assign(tableData.begin() + static_cast<std::ptrdiff_t>(pos),
                           tableData.begin() + static_cast<std::ptrdiff_t>(pos + length));

        // Unformed string-set follows the formatted area and ends at a double-NUL (DMTF DSP0134 6.1).
        size_t cursor = pos + length;
        bool terminated = false;
        while (cursor < tableData.size()) {
            if (tableData[cursor] == 0) {
                if (cursor + 1 < tableData.size() && tableData[cursor + 1] == 0) {
                    cursor += 2;
                    terminated = true;
                    break;
                }
                ++cursor;
                continue;
            }
            const size_t start = cursor;
            while (cursor < tableData.size() && tableData[cursor] != 0) {
                ++cursor;
            }
            if (cursor >= tableData.size()) {
                break;
            }
            // `cursor` is at the NUL ending this string; if the following byte is also NUL, these
            // two bytes ARE the double-NUL set terminator (DMTF DSP0134 6.1: "str\0\0", not "str\0\0\0").
            if (cursor + 1 < tableData.size() && tableData[cursor + 1] == 0) {
                s.strings.push_back(SanitizeSmbiosString(tableData.subspan(start, cursor - start)));
                cursor += 2;
                terminated = true;
                break;
            }
            s.strings.push_back(SanitizeSmbiosString(tableData.subspan(start, cursor - start)));
            ++cursor; // skip single NUL between strings
        }

        if (!terminated) {
            out.malformed = true;
            out.error = "unterminated string-set (missing double-NUL)";
            break;
        }

        s.totalLength = cursor - pos;
        out.structures.push_back(std::move(s));
        pos = cursor;
        out.bytesConsumed = pos;

        if (type == kSmbiosEndOfTableType) {
            out.reachedEndOfTable = true;
            break;
        }
    }

    if (!out.malformed && !out.reachedEndOfTable && pos < tableData.size()) {
        out.malformed = true;
        out.error = "table ended without Type 127 End-of-Table marker";
    }
    return out;
}

SmbiosTable ParseRawSmbiosBuffer(std::span<const uint8_t> rsmbBuffer) {
    const auto header = ParseRawSmbiosHeader(rsmbBuffer);
    if (!header) {
        SmbiosTable out;
        out.malformed = true;
        out.error = "invalid RawSMBIOSData header or length";
        return out;
    }
    auto table = ParseSmbiosTableData(
        rsmbBuffer.subspan(kRawSmbiosHeaderSize, header->length), *header);
    if (header->length == 0) {
        table.malformed = true;
        table.error = "empty SMBIOS structure table";
    }
    return table;
}

SmbiosStringField ReadSmbiosString(const SmbiosStructure& s, size_t fieldOffset) {
    SmbiosStringField out;
    if (fieldOffset >= s.formatted.size()) {
        return out;
    }
    out.fieldPresent = true;
    out.rawIndex = s.formatted[fieldOffset];
    if (out.rawIndex == 0) {
        return out;
    }
    const size_t idx = static_cast<size_t>(out.rawIndex) - 1;
    if (idx < s.strings.size()) {
        out.indexValid = true;
        out.value = s.strings[idx];
    }
    return out;
}

SmbiosUuidField ReadSystemUuid(const SmbiosStructure& type1, uint8_t majorVersion, uint8_t minorVersion) {
    SmbiosUuidField out;
    // Type 1 UUID is 16 bytes at offset 08h (present when formatted Length >= 0x18).
    if (type1.type != 1 || type1.formatted.size() < 0x18) {
        return out;
    }
    std::copy_n(type1.formatted.begin() + 0x08, 16, out.wireBytes.begin());

    const bool allZero = std::all_of(out.wireBytes.begin(), out.wireBytes.end(), [](uint8_t b) { return b == 0x00u; });
    const bool allFf = std::all_of(out.wireBytes.begin(), out.wireBytes.end(), [](uint8_t b) { return b == 0xFFu; });
    if (allZero) {
        out.state = SmbiosUuidState::NotPresentAllZero;
        return out;
    }
    if (allFf) {
        out.state = SmbiosUuidState::SettableAllFf;
        return out;
    }
    out.state = SmbiosUuidState::Present;

    std::array<uint8_t, 16> id = out.wireBytes;
    // DMTF DSP0134 7.2.1: from SMBIOS 2.6 onward first three fields use little-endian wire format.
    if (majorVersion > 2 || (majorVersion == 2 && minorVersion >= 6)) {
        std::reverse(id.begin() + 0, id.begin() + 4);
        std::reverse(id.begin() + 4, id.begin() + 6);
        std::reverse(id.begin() + 6, id.begin() + 8);
    }

    static constexpr char kDigits[] = "0123456789abcdef";
    std::string text;
    text.reserve(36);
    for (size_t i = 0; i < id.size(); ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10) {
            text.push_back('-');
        }
        text.push_back(kDigits[id[i] >> 4]);
        text.push_back(kDigits[id[i] & 0x0Fu]);
    }
    out.canonical = std::move(text);
    return out;
}

std::string_view SmbiosTypeName(uint8_t type) {
    switch (type) {
    case 0: return "BIOS Information (Type 0)";
    case 1: return "System Information (Type 1)";
    case 2: return "Baseboard Information (Type 2)";
    case 3: return "Chassis Information (Type 3)";
    case 4: return "Processor Information (Type 4)";
    case 17: return "Memory Device (Type 17)";
    case 127: return "End-of-Table (Type 127)";
    default: return "Other SMBIOS Structure";
    }
}

std::vector<SmbiosStructureSummary> SummarizeSmbios(const SmbiosTable& table) {
    std::vector<SmbiosStructureSummary> out;
    for (const auto& s : table.structures) {
        SmbiosStructureSummary summary;
        summary.type = s.type;
        summary.occurrence = s.occurrence;
        summary.handle = s.handle;
        summary.typeName = std::string(SmbiosTypeName(s.type));

        switch (s.type) {
        case 0:
            AddStringField(summary.fields, s, 0x04, "Vendor");
            AddStringField(summary.fields, s, 0x05, "Version");
            AddStringField(summary.fields, s, 0x08, "Release Date");
            AddByteField(summary.fields, s, 0x14, "BIOS Major Release");
            AddByteField(summary.fields, s, 0x15, "BIOS Minor Release");
            break;
        case 1: {
            AddStringField(summary.fields, s, 0x04, "Manufacturer");
            AddStringField(summary.fields, s, 0x05, "Product Name");
            AddStringField(summary.fields, s, 0x06, "Version");
            AddStringField(summary.fields, s, 0x07, "Serial Number");
            const auto uuid = ReadSystemUuid(s, table.header.majorVersion, table.header.minorVersion);
            SmbiosFieldEntry u;
            u.name = "UUID";
            u.offset = 0x08;
            u.value = uuid.canonical;
            switch (uuid.state) {
            case SmbiosUuidState::Present: break;
            case SmbiosUuidState::NotPresentAllZero: u.note = "all 00h (not present)"; break;
            case SmbiosUuidState::SettableAllFf: u.note = "all FFh (settable, not present)"; break;
            case SmbiosUuidState::FieldAbsent: u.note = "field absent in this structure length"; break;
            }
            summary.fields.push_back(std::move(u));
            AddStringField(summary.fields, s, 0x19, "SKU Number");
            AddStringField(summary.fields, s, 0x1A, "Family");
            break;
        }
        case 2:
            AddStringField(summary.fields, s, 0x04, "Manufacturer");
            AddStringField(summary.fields, s, 0x05, "Product");
            AddStringField(summary.fields, s, 0x06, "Version");
            AddStringField(summary.fields, s, 0x07, "Serial Number");
            AddStringField(summary.fields, s, 0x08, "Asset Tag");
            break;
        case 3: {
            AddStringField(summary.fields, s, 0x04, "Manufacturer");
            AddByteField(summary.fields, s, 0x05, "Chassis Type (with lock bit)");
            AddStringField(summary.fields, s, 0x06, "Version");
            AddStringField(summary.fields, s, 0x07, "Serial Number");
            AddStringField(summary.fields, s, 0x08, "Asset Tag");
            // DMTF DSP0134 7.4: SKU Number sits after Contained Elements (count at 13h, rec len at 14h).
            if (s.formatted.size() >= 0x15) {
                const size_t elemBytes = static_cast<size_t>(s.formatted[0x13]) * static_cast<size_t>(s.formatted[0x14]);
                const size_t skuOffset = 0x15 + elemBytes;
                if (skuOffset < s.formatted.size()) {
                    AddStringField(summary.fields, s, skuOffset, "SKU Number");
                }
            }
            break;
        }
        case 4:
            AddStringField(summary.fields, s, 0x04, "Socket Designation");
            AddStringField(summary.fields, s, 0x07, "Manufacturer");
            AddStringField(summary.fields, s, 0x10, "Version");
            AddStringField(summary.fields, s, 0x20, "Serial Number");
            AddStringField(summary.fields, s, 0x21, "Asset Tag");
            AddStringField(summary.fields, s, 0x22, "Part Number");
            break;
        case 17: {
            AddStringField(summary.fields, s, 0x10, "Device Locator");
            AddStringField(summary.fields, s, 0x11, "Bank Locator");
            const bool populated = s.formatted.size() >= 0x0E && ReadLe16(s.formatted.data() + 0x0C) != 0;
            if (populated) {
                AddStringField(summary.fields, s, 0x17, "Manufacturer");
                AddStringField(summary.fields, s, 0x18, "Serial Number");
                AddStringField(summary.fields, s, 0x19, "Asset Tag");
                AddStringField(summary.fields, s, 0x1A, "Part Number");
            } else {
                SmbiosFieldEntry note;
                note.name = "Module";
                note.offset = 0x0C;
                note.note = s.formatted.size() >= 0x0E ? "no module installed" : "size field absent";
                summary.fields.push_back(std::move(note));
            }
            break;
        }
        default:
            continue;
        }
        out.push_back(std::move(summary));
    }
    return out;
}

std::optional<std::vector<uint8_t>> RebuildRawSmbiosWithStrings(
    const SmbiosTable& parsed,
    const std::map<SmbiosFieldKey, std::string>& replacements,
    std::string* errorOut) {
    auto setError = [&](const char* msg) {
        if (errorOut) *errorOut = msg;
        return std::optional<std::vector<uint8_t>>{};
    };
    if (parsed.malformed) {
        return setError("refusing to rebuild a malformed SMBIOS table");
    }

    std::vector<uint8_t> tableBytes;
    for (const auto& s : parsed.structures) {
        std::vector<std::string> strings = s.strings;
        for (size_t offset = 4; offset < s.formatted.size(); ++offset) {
            const auto it = replacements.find(SmbiosFieldKey{s.type, s.occurrence, offset});
            if (it == replacements.end()) {
                continue;
            }
            const uint8_t idx = s.formatted[offset];
            if (idx == 0 || static_cast<size_t>(idx) > strings.size()) {
                return setError("replacement targets an absent or invalid string index");
            }
            if (it->second.empty() || it->second.size() > 255 ||
                it->second.find('\0') != std::string::npos) {
                return setError("replacement string must be 1..255 non-NUL bytes");
            }
            strings[idx - 1] = it->second;
        }

        tableBytes.insert(tableBytes.end(), s.formatted.begin(), s.formatted.end());
        if (strings.empty()) {
            tableBytes.push_back(0);
            tableBytes.push_back(0);
        } else {
            for (const auto& str : strings) {
                tableBytes.insert(tableBytes.end(), str.begin(), str.end());
                tableBytes.push_back(0);
            }
            tableBytes.push_back(0);
        }
    }

    if (tableBytes.size() > kMaxSmbiosBlobBytes - kRawSmbiosHeaderSize) {
        return setError("rebuilt SMBIOS table exceeds maximum size");
    }

    std::vector<uint8_t> out;
    out.reserve(kRawSmbiosHeaderSize + tableBytes.size());
    out.push_back(parsed.header.used20CallingMethod);
    out.push_back(parsed.header.majorVersion);
    out.push_back(parsed.header.minorVersion);
    out.push_back(parsed.header.dmiRevision);
    const uint32_t len = static_cast<uint32_t>(tableBytes.size());
    out.push_back(static_cast<uint8_t>(len & 0xFFu));
    out.push_back(static_cast<uint8_t>((len >> 8) & 0xFFu));
    out.push_back(static_cast<uint8_t>((len >> 16) & 0xFFu));
    out.push_back(static_cast<uint8_t>((len >> 24) & 0xFFu));
    out.insert(out.end(), tableBytes.begin(), tableBytes.end());
    return out;
}

} // namespace spoof
