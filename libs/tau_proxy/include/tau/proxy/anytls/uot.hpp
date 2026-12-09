#pragma once

// sing-box UDP-over-TCP (sagernet/sing common/uot), as carried by AnyTLS (and other sing-box protocols) in a stream
// whose destination is "sp.v2.udp-over-tcp.arpa" (version 2) or "sp.udp-over-tcp.arpa" (legacy version 1).
//
// Version 2 request, client to server, once at the start: is_connect (1 byte, 0 or 1), destination (SOCKS form:
// type 1/3/4, address, port). Then packets in both directions:
//   not connected: address (type 0 = IPv4, 1 = IPv6, 2 = domain; address; port), length (u16 BE), payload
//   connected:     length (u16 BE), payload  -- the peer is the request's destination
// Version 1 has no request and always uses the not-connected packet form.

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <vector>

#include <tau/proxy/address.hpp>

namespace tau::proxy::anytls::uot
{
/// Address type bytes of UoT packets (sing's AddrParser), which differ from the request's SOCKS codes.
inline constexpr address_codes packet_address_codes{0, 2, 1};

/// The version 2 request.
struct request
{
    bool is_connect = false;
    tau::proxy::destination destination;
};

struct decoded_request
{
    uot::request request;
    std::size_t consumed = 0;
};

/// One packet's header: the peer (not-connected form only) and the payload length.
struct packet_header
{
    tau::proxy::destination peer; ///< Unset (default) in the connected form.
    std::uint16_t length = 0;
    std::size_t consumed = 0; ///< Header bytes; the payload follows.
};

/// Appends a version 2 request. Throws std::length_error for a domain longer than 255 bytes.
void encode_request(std::vector<std::byte>& out, const request& value);
/// Decodes a request at the start of `in`. decode_error::need_more when incomplete; a first byte other than 0 or 1
/// is decode_error::unknown_type (sing reads it with binary.Read into a bool, which accepts any non-zero value, but
/// no client sends one).
[[nodiscard]] std::expected<decoded_request, decode_error> decode_request(std::span<const std::byte> in);

/// Appends a packet header for a payload of `length` bytes; `peer` is ignored in the connected form. Throws
/// std::length_error for a domain longer than 255 bytes.
void encode_packet_header(std::vector<std::byte>& out, bool connected, const destination& peer, std::uint16_t length);
/// Decodes a packet header at the start of `in` (the payload is not required to be present).
[[nodiscard]] std::expected<packet_header, decode_error> decode_packet_header(
    std::span<const std::byte> in,
    bool connected
);
} // namespace tau::proxy::anytls::uot
