#pragma once

#include <cstdint>
#include <optional>
#include <span>
#include <vector>

#include <tau/vpn/ike_keys.hpp>

namespace tau::vpn::ikev2::wire
{
// Validate the KE wire width before any expensive operation. The chosen
// group must also occur in the selected proposal.
std::optional<std::uint16_t> exchange_group(std::span<const std::byte> ke);

struct exchange_result
{
    std::vector<std::byte> response;
    pace::crypto::secret_buffer shared;
};

std::optional<exchange_result> exchange_keys(std::span<const std::byte> ke);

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

std::vector<std::byte> ike_offer(cipher_suite cipher, std::uint64_t spi);
std::vector<std::byte> child_offer(cipher_suite cipher, std::uint32_t spi);

/// Select one complete proposal. A missing SPI pair requests IKE, otherwise ESP.
std::optional<proposal_choice> select_proposal(
    std::span<const std::byte> offers,
    cipher_suite cipher,
    std::optional<esp_spis> esp = std::nullopt,
    std::uint64_t rekey_spi = 0,
    std::uint16_t group = 19
);
} // namespace tau::vpn::ikev2::wire
