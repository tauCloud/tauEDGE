#pragma once

#include <array>
#include <cstdint>

#include <tau/tun/address.hpp>

namespace tau::tun::detail
{
/// Contiguous network mask bytes for a prefix length.
std::array<std::uint8_t, 16> prefix_mask(ip_version version, std::uint8_t length) noexcept;
} // namespace tau::tun::detail
