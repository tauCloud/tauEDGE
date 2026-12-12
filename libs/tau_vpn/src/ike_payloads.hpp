#pragma once

#include <tau/vpn/ikev2.hpp>

namespace tau::vpn::ikev2::wire
{
bool valid_header(const header& fields) noexcept;
void write_header(std::span<std::byte> out, const header& fields);

// Shared by the outer IKE message and the authenticated plaintext inside SK.
std::expected<std::vector<payload_view>, error> parse(payload_type first, std::span<const std::byte> data, bool inner);
std::expected<std::size_t, error> measure(std::span<const payload_view> payloads, bool response, bool inner);
void write(std::byte& first, std::span<std::byte> out, std::span<const payload_view> payloads);
} // namespace tau::vpn::ikev2::wire
