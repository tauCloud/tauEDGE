#pragma once

#include <edge/core/outbound/direct.hpp>

namespace tau::edge
{
/// Restrict each newly opened socket to a kernel-managed VPN link of the requested kind.
/// Configuration checks may run offline, but the socket hook always enforces the binding.
[[nodiscard]] direct_options vpn_options(std::string type, std::string name, bool require_live);
} // namespace tau::edge
