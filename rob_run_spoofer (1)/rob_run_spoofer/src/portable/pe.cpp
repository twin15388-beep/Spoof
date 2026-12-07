#include "hwid/portable/pe.hpp"

#include <cstring>

namespace hwid::pe {
namespace {

uint16_t rd16(const std::vector<uint8_t>& b, size_t off) {
    if (off + 2 > b.size()) return 0;
    return static_cast<uint16_t>(b[off] | (b[off + 1] << 8));
}

uint32_t rd32(const std::vector<uint8_t>& b, size_t off) {
    if (off + 4 > b.size()) return 0;
    return static_cast<uint32_t>(b[off]) | (static_cast<uint32_t>(b[off + 1]) << 8) |
           (static_cast<uint32_t>(b[off + 2]) << 16) | (static_cast<uint32_t>(b[off + 3]) << 24);
}

struct Section {
    uint32_t va = 0;
    uint32_t vsize = 0;
    uint32_t raw_size = 0;
    uint32_t raw_ptr = 0;
};

// RVA to file offset, the only way to read anything that lives in a section.
bool rva_to_offset(const std::vector<Section>& sections, uint32_t rva, uint32_t& out) {
    for (const auto& s : sections) {
        const uint32_t span = s.vsize > s.raw_size ? s.vsize : s.raw_size;
        if (rva >= s.va && rva < s.va + span) {
            const uint32_t delta = rva - s.va;
            if (delta >= s.raw_size) return false;  // in .bss, not backed by file bytes
            out = s.raw_ptr + delta;
            return true;
        }
    }
    return false;
}

}  // namespace

const char* machine_name(uint32_t machine) {
    switch (machine) {
        case 0x8664: return "x64";
        case 0x014C: return "x86";
        case 0xAA64: return "arm64";
        default: return "?";
    }
}

bool find_export(const std::vector<uint8_t>& image, const std::string& name, ExportInfo& out,
                 std::string& err) {
    out = ExportInfo{};
    if (image.size() < 0x40 || image[0] != 'M' || image[1] != 'Z') {
        err = "not an MZ image";
        return false;
    }
    const uint32_t pe_off = rd32(image, 0x3C);
    if (pe_off + 24 > image.size() || rd32(image, pe_off) != 0x00004550u) {
        err = "no PE signature";
        return false;
    }

    const uint32_t coff = pe_off + 4;
    out.machine = rd16(image, coff);
    const uint16_t section_count = rd16(image, coff + 2);
    out.timestamp = rd32(image, coff + 4);
    const uint16_t opt_size = rd16(image, coff + 16);
    const uint32_t opt = coff + 20;
    if (opt + opt_size > image.size()) {
        err = "optional header runs past the file";
        return false;
    }

    const uint16_t magic = rd16(image, opt);
    uint32_t dirs = 0;
    if (magic == 0x20B) {
        dirs = opt + 112;
    } else if (magic == 0x10B) {
        dirs = opt + 96;
    } else {
        err = "unknown optional header magic";
        return false;
    }
    const uint32_t export_rva = rd32(image, dirs);
    const uint32_t export_size = rd32(image, dirs + 4);
    if (export_rva == 0 || export_size == 0) {
        err = "no export directory";
        return false;
    }

    std::vector<Section> sections;
    const uint32_t sec_table = opt + opt_size;
    for (uint16_t i = 0; i < section_count; ++i) {
        const size_t at = sec_table + static_cast<size_t>(i) * 40;
        if (at + 40 > image.size()) {
            err = "section table runs past the file";
            return false;
        }
        Section s;
        s.vsize = rd32(image, at + 8);
        s.va = rd32(image, at + 12);
        s.raw_size = rd32(image, at + 16);
        s.raw_ptr = rd32(image, at + 20);
        sections.push_back(s);
    }

    uint32_t dir_off = 0;
    if (!rva_to_offset(sections, export_rva, dir_off)) {
        err = "export directory is not backed by file bytes";
        return false;
    }
    const uint32_t name_count = rd32(image, dir_off + 24);
    // All three are RVAs, not file offsets. Converting them is not optional: on a
    // real ntoskrnl they point megabytes away from the header.
    uint32_t funcs = 0;
    uint32_t names = 0;
    uint32_t ords = 0;
    if (!rva_to_offset(sections, rd32(image, dir_off + 28), funcs) ||
        !rva_to_offset(sections, rd32(image, dir_off + 32), names) ||
        !rva_to_offset(sections, rd32(image, dir_off + 36), ords)) {
        err = "export name/function tables are not backed by file bytes";
        return false;
    }
    if (name_count > 0x10000) {
        err = "implausible export count";
        return false;
    }

    for (uint32_t i = 0; i < name_count; ++i) {
        uint32_t name_off = 0;
        if (!rva_to_offset(sections, rd32(image, names + i * 4), name_off)) continue;
        if (name_off >= image.size()) continue;
        const char* s = reinterpret_cast<const char*>(image.data() + name_off);
        const size_t max_len = image.size() - name_off;
        const size_t len = ::strnlen(s, max_len);
        if (len == 0 || len == max_len) continue;
        if (std::string(s, len) != name) continue;

        const uint16_t ordinal = rd16(image, ords + i * 2);
        out.rva = rd32(image, funcs + static_cast<uint32_t>(ordinal) * 4);
        if (out.rva == 0) {
            err = "export is forwarded to another module: " + name;
            return false;
        }
        if (!rva_to_offset(sections, out.rva, out.file_offset)) {
            err = "export entry is not backed by file bytes";
            return false;
        }
        out.name = name;
        return true;
    }

    err = "export not found: " + name;
    return false;
}

bool export_bytes(const std::vector<uint8_t>& image, const std::string& name, size_t count,
                  std::vector<uint8_t>& out, std::string& err) {
    out.clear();
    ExportInfo info;
    if (!find_export(image, name, info, err)) return false;
    if (info.file_offset >= image.size()) {
        err = "export offset past the end of the file";
        return false;
    }
    size_t avail = image.size() - info.file_offset;
    if (count > avail) count = avail;
    out.assign(image.begin() + info.file_offset, image.begin() + info.file_offset + count);
    return true;
}

}  // namespace hwid::pe
