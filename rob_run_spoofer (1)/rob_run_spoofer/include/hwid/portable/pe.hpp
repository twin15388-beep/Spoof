// Minimal PE reader: find an exported function and hand back the bytes at its
// entry, straight from the file on disk.
//
// Why this exists: capturing the prologue of NtQuerySystemInformation used to
// require the driver to be loaded already, which is a chicken-and-egg problem -
// the driver is what needs the prologue. ntoskrnl.exe sits on disk, its export
// table is readable from user mode, so the bytes can be had without any driver.
//
// Caveat that has to be stated: the file holds the pre-relocation image. If the
// kernel or a boot-time patch rewrote that entry, the bytes in memory differ
// from the bytes here, and the signature simply will not match - which the
// driver reports as signature_match = 0 instead of crashing.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace hwid::pe {

struct ExportInfo {
    uint32_t rva = 0;
    uint32_t file_offset = 0;
    uint32_t machine = 0;
    uint32_t timestamp = 0;
    std::string name;
};

// Parses `image` and fills `out` for the given export name. Returns false with a
// readable reason when the name is not exported or the file is not a PE.
bool find_export(const std::vector<uint8_t>& image, const std::string& name, ExportInfo& out,
                 std::string& err);

// `count` bytes at the export entry, clamped to the end of the file.
bool export_bytes(const std::vector<uint8_t>& image, const std::string& name, size_t count,
                  std::vector<uint8_t>& out, std::string& err);

// "x64", "x86", "arm64" or "?"
const char* machine_name(uint32_t machine);

}  // namespace hwid::pe
