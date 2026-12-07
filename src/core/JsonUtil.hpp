#pragma once

#include "spoof/Encoding.hpp"

#include <nlohmann/json.hpp>

#include <cstdint>
#include <fstream>
#include <limits>
#include <optional>
#include <string>
#include <vector>

namespace spoof::jsonutil {

using Json = nlohmann::json;

inline bool ReadTextFileBounded(const std::string& path, size_t maxBytes, std::string& out, std::string& error) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in) {
        error = "cannot open file: " + path;
        return false;
    }
    const std::streampos end = in.tellg();
    if (end < 0) {
        error = "cannot determine file size: " + path;
        return false;
    }
    const auto size = static_cast<uint64_t>(end);
    if (size > maxBytes) {
        error = "file exceeds size bound (" + std::to_string(maxBytes) + " bytes): " + path;
        return false;
    }
    out.resize(static_cast<size_t>(size));
    in.seekg(0, std::ios::beg);
    if (size > 0) {
        in.read(out.data(), static_cast<std::streamsize>(size));
        if (!in || static_cast<uint64_t>(in.gcount()) != size) {
            error = "partial read from file: " + path;
            return false;
        }
    }
    if (!IsValidUtf8(out)) {
        error = "file is not valid UTF-8: " + path;
        return false;
    }
    return true;
}

inline std::string ReqString(const Json& obj, const char* key, const std::string& ctx, std::vector<std::string>& errors) {
    if (!obj.contains(key) || !obj[key].is_string()) {
        errors.push_back(ctx + ": missing or non-string field '" + key + "'");
        return {};
    }
    return obj[key].get<std::string>();
}

inline std::string OptString(const Json& obj, const char* key, std::string fallback, const std::string& ctx, std::vector<std::string>& errors) {
    if (!obj.contains(key)) {
        return fallback;
    }
    if (!obj[key].is_string()) {
        errors.push_back(ctx + ": field '" + key + "' must be a string");
        return fallback;
    }
    return obj[key].get<std::string>();
}

inline bool OptBool(const Json& obj, const char* key, bool fallback, const std::string& ctx, std::vector<std::string>& errors) {
    if (!obj.contains(key)) {
        return fallback;
    }
    if (!obj[key].is_boolean()) {
        errors.push_back(ctx + ": field '" + key + "' must be a boolean");
        return fallback;
    }
    return obj[key].get<bool>();
}

inline std::optional<uint32_t> OptU32(const Json& obj, const char* key, const std::string& ctx, std::vector<std::string>& errors) {
    if (!obj.contains(key) || obj[key].is_null() || (obj[key].is_string() && obj[key].get<std::string>() == "unset")) {
        return std::nullopt;
    }
    if (obj[key].is_number_unsigned()) {
        const auto v = obj[key].get<uint64_t>();
        if (v > std::numeric_limits<uint32_t>::max()) {
            errors.push_back(ctx + ": field '" + key + "' is out of uint32 range");
            return std::nullopt;
        }
        return static_cast<uint32_t>(v);
    }
    if (!obj[key].is_number_integer()) {
        errors.push_back(ctx + ": field '" + key + "' must be an unsigned integer");
        return std::nullopt;
    }
    const auto v = obj[key].get<int64_t>();
    if (v < 0 || static_cast<uint64_t>(v) > std::numeric_limits<uint32_t>::max()) {
        errors.push_back(ctx + ": field '" + key + "' is out of uint32 range");
        return std::nullopt;
    }
    return static_cast<uint32_t>(v);
}

inline std::optional<uint64_t> OptU64(const Json& obj, const char* key, const std::string& ctx, std::vector<std::string>& errors) {
    if (!obj.contains(key) || obj[key].is_null() || (obj[key].is_string() && obj[key].get<std::string>() == "unset")) {
        return std::nullopt;
    }
    // nlohmann stores values >= 2^63 as number_unsigned: reading them via get<int64_t>() wraps negative
    // and falsely rejected ~50% of NTFS 64-bit serials (e.g. DE0E-1DF7-8BAD-5178) on manifest reload.
    if (obj[key].is_number_unsigned()) {
        return obj[key].get<uint64_t>();
    }
    if (!obj[key].is_number_integer()) {
        errors.push_back(ctx + ": field '" + key + "' must be an unsigned integer");
        return std::nullopt;
    }
    const auto v = obj[key].get<int64_t>();
    if (v < 0) {
        errors.push_back(ctx + ": field '" + key + "' must be non-negative");
        return std::nullopt;
    }
    return static_cast<uint64_t>(v);
}

inline std::vector<std::string> OptStringArray(const Json& obj, const char* key, const std::string& ctx, std::vector<std::string>& errors) {
    std::vector<std::string> out;
    if (!obj.contains(key)) {
        return out;
    }
    if (!obj[key].is_array() || obj[key].size() > 1024) {
        errors.push_back(ctx + ": field '" + key + "' must be a bounded array");
        return out;
    }
    for (const auto& item : obj[key]) {
        if (!item.is_string()) {
            errors.push_back(ctx + ": field '" + key + "' must contain only strings");
            continue;
        }
        out.push_back(item.get<std::string>());
    }
    return out;
}

} // namespace spoof::jsonutil
