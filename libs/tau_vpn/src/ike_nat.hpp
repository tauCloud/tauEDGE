#pragma once

#include <array>
#include <optional>
#include <span>

#include <tau/vpn/ike_responder.hpp>

namespace tau::vpn::ikev2::wire
{
struct nat_detection
{
    std::optional<bool> translated;
    std::array<std::byte, 24> source{};
    std::array<std::byte, 24> destination{};
};

/// Process optional status notifications after SA, KE and Ni. Reject malformed or critical extensions.
std::optional<nat_detection> detect_nat(
    std::span<const payload_view> extensions,
    const std::optional<nat_endpoints>& endpoints,
    std::uint64_t spi_i,
    std::uint64_t spi_r,
    bool established = false
);
} // namespace tau::vpn::ikev2::wire
