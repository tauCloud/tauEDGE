#pragma once

#include <cstdint>
#include <expected>
#include <span>
#include <vector>

#include <tau/vpn/ike_responder.hpp>

namespace tau::vpn::ikev2::wire
{
struct child_selection
{
    std::uint32_t initiator_spi;
    std::vector<std::byte> proposal;
    std::vector<std::byte> tsi;
    std::vector<std::byte> tsr;
    std::vector<std::byte> configuration{};
};

enum class child_notify : std::uint16_t
{
    no_proposal_chosen = 14,
    internal_address_failure = 36,
    ts_unacceptable = 38,
};

std::vector<std::byte> host_selector(std::span<const std::byte> ip);
std::vector<std::byte> responder_selector(const first_child_policy& policy);
void validate(const first_child_policy& policy);

std::expected<child_selection, child_notify> select_child(
    const std::optional<first_child_policy>& policy,
    std::span<const std::byte> offer,
    std::span<const std::byte> tsi,
    std::span<const std::byte> tsr,
    std::optional<std::span<const std::byte>> configuration = {}
);
} // namespace tau::vpn::ikev2::wire
