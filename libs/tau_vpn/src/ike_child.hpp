#pragma once

#include <array>
#include <expected>
#include <span>
#include <vector>

#include <tau/vpn/ike_responder.hpp>

namespace tau::vpn::ikev2::wire
{
struct child_selection
{
    std::uint32_t initiator_spi;
    std::array<std::byte, 32> proposal;
    std::vector<std::byte> tsi;
    std::vector<std::byte> tsr;
};

enum class child_notify : std::uint16_t
{
    no_proposal_chosen = 14,
    ts_unacceptable = 38,
};

void validate(const first_child_policy& policy);

std::expected<child_selection, child_notify> select_child(
    const std::optional<first_child_policy>& policy,
    std::span<const std::byte> offer,
    std::span<const std::byte> tsi,
    std::span<const std::byte> tsr
);
} // namespace tau::vpn::ikev2::wire
