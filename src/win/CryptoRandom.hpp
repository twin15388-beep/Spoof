#pragma once

#include "WinError.hpp"

#include <cstdint>
#include <span>

namespace spoof::win {

bool FillRandomBytes(std::span<uint8_t> out, WinError* err = nullptr);
std::string GetUtcTimestampIso8601();

} // namespace spoof::win
