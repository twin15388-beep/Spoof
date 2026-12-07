#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <tuple>
#include <vector>

namespace spoof {

// SMBIOS structure and field offsets are specification constants (DMTF DSP0134 3.x),
// not Windows-build-dependent addresses. Provenance: RESEARCH.md R-SMB-01 .. R-SMB-04.
inline constexpr size_t kRawSmbiosHeaderSize = 8;
inline constexpr uint8_t kSmbiosEndOfTableType = 127;
inline constexpr size_t kMaxSmbiosStructures = 4096;
inline constexpr size_t kMaxSmbiosBlobBytes = 16u * 1024u * 1024u;

struct RawSmbiosHeader {
    uint8_t used20CallingMethod = 0;
    uint8_t majorVersion = 0;
    uint8_t minorVersion = 0;
    uint8_t dmiRevision = 0;
    uint32_t length = 0;
};

struct SmbiosStructure {
    uint8_t type = 0;
    uint8_t formattedLength = 0;
    uint16_t handle = 0;
    size_t tableOffset = 0;
    size_t totalLength = 0;
    size_t occurrence = 0; // 0-based index among structures of the same type
    std::vector<uint8_t> formatted;
    std::vector<std::string> strings; // index 0 in this vector == SMBIOS string #1
};

struct SmbiosTable {
    RawSmbiosHeader header;
    std::vector<SmbiosStructure> structures;
    bool reachedEndOfTable = false;
    bool malformed = false;
    std::string error;
    size_t bytesConsumed = 0;
};

struct SmbiosStringField {
    bool fieldPresent = false;  // formattedLength covers fieldOffset
    bool indexValid = false;    // non-zero index resolves inside string-set
    uint8_t rawIndex = 0;
    std::optional<std::string> value;
};

enum class SmbiosUuidState {
    Present,
    NotPresentAllZero,
    SettableAllFf,
    FieldAbsent
};

struct SmbiosUuidField {
    SmbiosUuidState state = SmbiosUuidState::FieldAbsent;
    std::array<uint8_t, 16> wireBytes{};
    std::optional<std::string> canonical;
};

struct SmbiosFieldEntry {
    std::string name;
    size_t offset = 0;
    std::optional<std::string> value; // nullopt == absent / not specified / unset
    std::string note;
};

struct SmbiosStructureSummary {
    uint8_t type = 0;
    size_t occurrence = 0;
    uint16_t handle = 0;
    std::string typeName;
    std::vector<SmbiosFieldEntry> fields;
};

// Key: (structure type, occurrence among that type, formatted byte offset of string index).
using SmbiosFieldKey = std::tuple<uint8_t, size_t, size_t>;

std::optional<RawSmbiosHeader> ParseRawSmbiosHeader(std::span<const uint8_t> rsmbBuffer);
SmbiosTable ParseSmbiosTableData(std::span<const uint8_t> tableData, RawSmbiosHeader header = {});
SmbiosTable ParseRawSmbiosBuffer(std::span<const uint8_t> rsmbBuffer);

SmbiosStringField ReadSmbiosString(const SmbiosStructure& s, size_t fieldOffset);
SmbiosUuidField ReadSystemUuid(const SmbiosStructure& type1, uint8_t majorVersion, uint8_t minorVersion);
std::string_view SmbiosTypeName(uint8_t type);
std::vector<SmbiosStructureSummary> SummarizeSmbios(const SmbiosTable& table);

// Pure offline rebuilder for a saved RSMB blob (preview / lab fixtures / backup comparison).
// Does NOT alter what GetSystemFirmwareTable('RSMB') returns to this or any other process.
std::optional<std::vector<uint8_t>> RebuildRawSmbiosWithStrings(
    const SmbiosTable& parsed,
    const std::map<SmbiosFieldKey, std::string>& replacements,
    std::string* errorOut = nullptr);

} // namespace spoof
