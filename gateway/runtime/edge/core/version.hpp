#pragma once

#include <string_view>

namespace tau::edge
{
// The embedded CLI and C API report the host's release, independently of WAVE.
#ifdef TAU_HOST_VERSION
inline constexpr std::string_view product = "tauEDGE";
inline constexpr std::string_view version = TAU_HOST_VERSION;
#else
inline constexpr std::string_view product = "tauWAVE";
inline constexpr std::string_view version = "0.1.0-alpha.3";
#endif
} // namespace tau::edge
