#pragma once

#include "spoof/Generators.hpp"
#include "spoof/Types.hpp"

#include <optional>
#include <string>
#include <vector>

namespace spoof {

struct SourceCitation {
    std::string id;
    std::string title;
    std::string url;
    std::string author;
    std::string date;
    std::string sourceKind; // microsoft_learn | wdk | dmtf_spec | ms_protocol | open_source | community | unverified
};

struct CatalogEntry {
    IdentifierCategory category = IdentifierCategory::CustomRegistry;
    std::string displayName;
    std::string readPath;
    std::string writePath;
    SupportStatus defaultSupport = SupportStatus::Unverified;
    uint32_t expectedRegType = kRegNone;
    std::string registryRoot;
    std::string registrySubkey;
    std::string registryValue;
    GuidStyle guidStyle = GuidStyle::LowerNoBraces;
    std::string verificationStatus; // "documented_not_measured_on_host" | "measured_on_host" | "unverified"
    std::string manualVerificationRecipe;
    std::vector<std::string> readSourceIds;
    std::vector<std::string> writeSourceIds;
    std::string notes;
};

struct CatalogLoadResult {
    bool ok = false;
    std::vector<SourceCitation> sources;
    std::vector<CatalogEntry> entries;
    std::vector<std::string> errors;

    const CatalogEntry* Find(IdentifierCategory category) const;
    const SourceCitation* FindSource(const std::string& id) const;
};

CatalogLoadResult ParseIdentifierCatalog(std::string_view jsonText);
CatalogLoadResult LoadIdentifierCatalogFile(const std::string& path);

} // namespace spoof
