#include "spoof/IdentifierCatalog.hpp"

#include "JsonUtil.hpp"

namespace spoof {

const CatalogEntry* CatalogLoadResult::Find(IdentifierCategory category) const {
    for (const auto& e : entries) {
        if (e.category == category) {
            return &e;
        }
    }
    return nullptr;
}

const SourceCitation* CatalogLoadResult::FindSource(const std::string& id) const {
    for (const auto& s : sources) {
        if (s.id == id) {
            return &s;
        }
    }
    return nullptr;
}

CatalogLoadResult ParseIdentifierCatalog(std::string_view jsonText) {
    using namespace jsonutil;
    CatalogLoadResult out;

    Json root = Json::parse(jsonText, nullptr, false);
    if (root.is_discarded() || !root.is_object()) {
        out.errors.push_back("catalog: invalid JSON object");
        return out;
    }

    const auto version = ReqString(root, "schema_version", "catalog", out.errors);
    if (!version.empty() && version != "1.0.0") {
        out.errors.push_back("catalog: unsupported schema_version '" + version + "'");
    }

    if (root.contains("sources") && root["sources"].is_array() && root["sources"].size() <= 512) {
        size_t i = 0;
        for (const auto& js : root["sources"]) {
            const std::string ctx = "catalog.sources[" + std::to_string(i++) + "]";
            if (!js.is_object()) {
                out.errors.push_back(ctx + ": must be an object");
                continue;
            }
            SourceCitation s;
            s.id = ReqString(js, "id", ctx, out.errors);
            s.title = ReqString(js, "title", ctx, out.errors);
            s.url = OptString(js, "url", "", ctx, out.errors);
            s.author = ReqString(js, "author", ctx, out.errors);
            s.date = ReqString(js, "date", ctx, out.errors);
            s.sourceKind = OptString(js, "kind", "unverified", ctx, out.errors);
            if (s.sourceKind != "unverified" && s.url.rfind("https://", 0) != 0 && s.url.rfind("http://", 0) != 0) {
                out.errors.push_back(ctx + ": non-unverified source requires an http(s) URL");
            }
            if (out.FindSource(s.id) != nullptr) {
                out.errors.push_back(ctx + ": duplicate source id '" + s.id + "'");
            }
            out.sources.push_back(std::move(s));
        }
    } else {
        out.errors.push_back("catalog.sources: missing or unbounded array");
    }

    if (root.contains("identifiers") && root["identifiers"].is_array() && root["identifiers"].size() <= 256) {
        size_t i = 0;
        for (const auto& je : root["identifiers"]) {
            const std::string ctx = "catalog.identifiers[" + std::to_string(i++) + "]";
            if (!je.is_object()) {
                out.errors.push_back(ctx + ": must be an object");
                continue;
            }
            CatalogEntry e;
            const auto catStr = ReqString(je, "category", ctx, out.errors);
            e.category = IdentifierCategoryFromString(catStr);
            if (catStr != ToString(e.category)) {
                out.errors.push_back(ctx + ": unknown category '" + catStr + "'");
            }
            if (out.Find(e.category) != nullptr) {
                out.errors.push_back(ctx + ": duplicate category '" + catStr + "'");
            }
            e.displayName = ReqString(je, "display_name", ctx, out.errors);
            e.readPath = ReqString(je, "read_path", ctx, out.errors);
            e.writePath = OptString(je, "write_path", "", ctx, out.errors);
            const auto supportStr = ReqString(je, "default_support", ctx, out.errors);
            e.defaultSupport = SupportStatusFromString(supportStr);
            if (supportStr != ToString(e.defaultSupport)) {
                out.errors.push_back(ctx + ": unknown default_support '" + supportStr + "'");
            }
            e.expectedRegType = OptU32(je, "expected_reg_type", ctx, out.errors).value_or(kRegNone);
            e.registryRoot = OptString(je, "registry_root", "", ctx, out.errors);
            e.registrySubkey = OptString(je, "registry_subkey", "", ctx, out.errors);
            e.registryValue = OptString(je, "registry_value", "", ctx, out.errors);
            const auto guidStyle = OptString(je, "guid_style", "lower_no_braces", ctx, out.errors);
            e.guidStyle = (guidStyle == "upper_braces") ? GuidStyle::UpperBraces : GuidStyle::LowerNoBraces;
            e.verificationStatus = OptString(je, "verification_status", "unverified", ctx, out.errors);
            e.manualVerificationRecipe = OptString(je, "manual_verification_recipe", "", ctx, out.errors);
            e.readSourceIds = OptStringArray(je, "read_sources", ctx, out.errors);
            e.writeSourceIds = OptStringArray(je, "write_sources", ctx, out.errors);
            e.notes = OptString(je, "notes", "", ctx, out.errors);

            if (e.readSourceIds.empty()) {
                out.errors.push_back(ctx + ": read_sources must not be empty");
            }
            for (const auto& sid : e.readSourceIds) {
                if (out.FindSource(sid) == nullptr) {
                    out.errors.push_back(ctx + ": unknown read source '" + sid + "'");
                }
            }
            for (const auto& sid : e.writeSourceIds) {
                if (out.FindSource(sid) == nullptr) {
                    out.errors.push_back(ctx + ": unknown write source '" + sid + "'");
                }
            }
            if (e.defaultSupport == SupportStatus::Supported || e.defaultSupport == SupportStatus::SupportedRequiresReboot) {
                if (e.writeSourceIds.empty()) {
                    out.errors.push_back(ctx + ": supported identifier requires write_sources");
                }
            }
            out.entries.push_back(std::move(e));
        }
    } else {
        out.errors.push_back("catalog.identifiers: missing or unbounded array");
    }

    out.ok = out.errors.empty();
    return out;
}

CatalogLoadResult LoadIdentifierCatalogFile(const std::string& path) {
    CatalogLoadResult out;
    std::string text;
    std::string error;
    if (!jsonutil::ReadTextFileBounded(path, 4u * 1024u * 1024u, text, error)) {
        out.errors.push_back(error);
        return out;
    }
    return ParseIdentifierCatalog(text);
}

} // namespace spoof
