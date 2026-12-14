#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <vector>

#include <tau/vpn/ike_keys.hpp>

namespace tau::vpn::ikev2::wire
{
struct esp_spis
{
    std::uint32_t initiator; // Zero accepts the peer's choice.
    std::uint32_t responder;
};

struct proposal_choice
{
    std::uint32_t peer_spi;
    std::uint64_t ike_spi;
    std::vector<std::byte> response;
};

/// Select one complete proposal. A missing SPI pair requests IKE, otherwise ESP.
std::optional<proposal_choice> select_proposal(
    std::span<const std::byte> offers,
    aes_gcm_16 cipher,
    std::optional<esp_spis> esp = std::nullopt,
    std::uint64_t rekey_spi = 0
);
} // namespace tau::vpn::ikev2::wire
