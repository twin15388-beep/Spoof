#include "spoof/PlatformResolver.hpp"

#include "JsonUtil.hpp"

namespace spoof {

std::string_view ToString(ValueAddressKind kind) {
    switch (kind) {
    case ValueAddressKind::Unset: return "unset";
    case ValueAddressKind::SpecConstant: return "spec_constant";
    case ValueAddressKind::FileOffset: return "file_offset";
    case ValueAddressKind::Rva: return "rva";
    case ValueAddressKind::RuntimeVa: return "runtime_va";
    case ValueAddressKind::RegistryPath: return "registry_path";
    }
    return "unset";
}

namespace {

using jsonutil::Json;

std::optional<ValueAddressKind> KindFromString(const std::string& s) {
    if (s == "unset") return ValueAddressKind::Unset;
    if (s == "spec_constant") return ValueAddressKind::SpecConstant;
    if (s == "file_offset") return ValueAddressKind::FileOffset;
    if (s == "rva") return ValueAddressKind::Rva;
    if (s == "runtime_va") return ValueAddressKind::RuntimeVa;
    if (s == "registry_path") return ValueAddressKind::RegistryPath;
    return std::nullopt;
}

} // namespace

ResolverLoadResult ParsePlatformResolverJson(std::string_view jsonText) {
    using namespace jsonutil;
    ResolverLoadResult out;
    Json root = Json::parse(jsonText, nullptr, false);
    if (root.is_discarded() || !root.is_object()) {
        out.errors.push_back("platform_resolver: invalid JSON object");
        return out;
    }
    const auto ver = ReqString(root, "schema_version", "platform_resolver", out.errors);
    if (ver != "1.0.0") {
        out.errors.push_back("platform_resolver: unsupported schema_version '" + ver + "'");
    }
    if (!root.contains("values") || !root["values"].is_object() || root["values"].size() > 1024) {
        out.errors.push_back("platform_resolver.values: missing or unbounded object");
        return out;
    }

    for (auto it = root["values"].begin(); it != root["values"].end(); ++it) {
        const std::string name = it.key();
        const std::string ctx = "platform_resolver.values." + name;
        if (!it.value().is_object()) {
            out.errors.push_back(ctx + ": expected object");
            continue;
        }
        const auto& jv = it.value();
        BuildScopedValue v;
        const auto kindStr = OptString(jv, "kind", "unset", ctx, out.errors);
        const auto kind = KindFromString(kindStr);
        if (!kind) {
            out.errors.push_back(ctx + ": invalid kind '" + kindStr + "'");
            continue;
        }
        v.kind = *kind;
        v.value = OptU64(jv, "value", ctx, out.errors);
        v.measuredOnBuild = OptU32(jv, "measured_on_build", ctx, out.errors).value_or(0);
        v.moduleName = OptString(jv, "module", "", ctx, out.errors);
        v.moduleSize = OptU64(jv, "module_size", ctx, out.errors);
        v.sourceId = OptString(jv, "source_id", "", ctx, out.errors);
        v.note = OptString(jv, "note", "", ctx, out.errors);

        if (v.kind == ValueAddressKind::Unset && v.value.has_value()) {
            out.errors.push_back(ctx + ": kind 'unset' must not carry a numeric value (use 0 with kind file_offset/rva for real zero)");
        }
        if ((v.kind == ValueAddressKind::Rva || v.kind == ValueAddressKind::RuntimeVa) && v.value.has_value()) {
            if (v.moduleName.empty() || v.measuredOnBuild == 0) {
                out.errors.push_back(ctx + ": RVA/VA requires module name and non-zero measured_on_build");
            }
        }
        out.config.values.emplace(name, std::move(v));
    }

    out.ok = out.errors.empty();
    return out;
}

ResolverLoadResult LoadPlatformResolverFile(const std::string& path) {
    ResolverLoadResult out;
    std::string text;
    std::string error;
    if (!jsonutil::ReadTextFileBounded(path, 4u * 1024u * 1024u, text, error)) {
        out.errors.push_back(error);
        return out;
    }
    return ParsePlatformResolverJson(text);
}

std::string SerializePlatformResolverJson(const PlatformResolverConfig& cfg) {
    Json root = Json::object();
    root["schema_version"] = cfg.schemaVersion;
    Json values = Json::object();
    for (const auto& [name, v] : cfg.values) {
        Json jv = Json::object();
        jv["kind"] = ToString(v.kind);
        if (v.value.has_value()) {
            jv["value"] = *v.value;
        } else {
            jv["value"] = "unset";
        }
        jv["measured_on_build"] = v.measuredOnBuild;
        if (!v.moduleName.empty()) jv["module"] = v.moduleName;
        jv["module_size"] = v.moduleSize.has_value() ? Json(*v.moduleSize) : Json("unset");
        jv["source_id"] = v.sourceId;
        jv["note"] = v.note;
        values[name] = std::move(jv);
    }
    root["values"] = std::move(values);
    return root.dump(2);
}

std::vector<std::string> ValidateResolverForHost(const PlatformResolverConfig& cfg, const OsBuildInfo& host) {
    std::vector<std::string> errors;
    for (const auto& [name, v] : cfg.values) {
        if (!v.value.has_value()) {
            continue;
        }
        if (v.kind == ValueAddressKind::Rva || v.kind == ValueAddressKind::RuntimeVa) {
            if (host.build == 0) {
                errors.push_back(name + ": host build unknown; refusing build-dependent address");
                continue;
            }
            if (v.measuredOnBuild != host.build) {
                errors.push_back(name + ": measured on build " + std::to_string(v.measuredOnBuild) +
                                 " but host build is " + std::to_string(host.build));
            }
            if (v.moduleSize.has_value() && *v.value >= *v.moduleSize) {
                errors.push_back(name + ": address outside expected module range [0, " + std::to_string(*v.moduleSize) + ")");
            }
            if (v.kind == ValueAddressKind::RuntimeVa && *v.value == 0) {
                errors.push_back(name + ": runtime VA of 0 is implausible");
            }
        }
    }
    return errors;
}

} // namespace spoof
