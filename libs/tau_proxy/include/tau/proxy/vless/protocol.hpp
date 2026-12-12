#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <tau/proxy/address.hpp>
#include <tau/proxy/uuid.hpp>

/// VLESS wire format (Xray-core proxy/vless/encoding, sing-vmess vless). Pure functions over byte spans: every decoder
/// takes the bytes received so far and either decodes a complete item or reports need_more, so they are safe to run
/// on untrusted input and easy to fuzz.
namespace tau::proxy::vless
{
/// The only VLESS version in use.
inline constexpr std::uint8_t protocol_version = 0;
/// The XTLS Vision flow name, as clients send it in the request addons and as user tables configure it.
inline constexpr std::string_view flow_vision = "xtls-rprx-vision";

/// The lookup key of a configured or received UUID. Xray reserves bytes 6 and 7 for vlessRoute.
[[nodiscard]] constexpr uuid user_key(uuid id) noexcept
{
    id.bytes[6] = id.bytes[7] = 0;
    return id;
}

/// The request command byte.
enum class command : std::uint8_t
{
    tcp = 1,     ///< A TCP stream to the request's destination.
    udp = 2,     ///< UDP to the request's destination, as 2-byte length-prefixed packets.
    mux = 3,     ///< Mux.Cool (and XUDP) frames; the request carries no destination.
    reverse = 4, ///< Xray reverse proxy (v1.rvs.cool); the request carries no destination. Not served.
};

/// A decoded or to-be-encoded VLESS request header.
struct request_header
{
    /// Request version; always 0 when encoding.
    std::uint8_t version = protocol_version;
    /// The user id as sent on the wire.
    tau::proxy::uuid id;
    /// The addons' flow ("" or flow_vision).
    std::string flow;
    tau::proxy::vless::command command = command::tcp;
    /// The destination for tcp and udp; unused (default) for mux and reverse.
    tau::proxy::destination target;
};

/// Why a decoder refused its input.
enum class parse_error
{
    need_more,           ///< The buffer ends inside the item; read more and retry.
    unsupported_version, ///< The version byte is not 0.
    invalid_addons,      ///< The addons protobuf does not parse.
    unknown_command,     ///< A command byte other than 1-4.
    invalid_address,     ///< Unknown address type or an invalid domain.
    invalid_length,      ///< A length field out of range (e.g. a zero-length UDP packet is fine, this is not).
};

/// A successfully decoded request header and the number of bytes it occupied.
struct decoded_request
{
    request_header header;
    std::size_t consumed = 0;
};

/// Decodes a request header from the start of `in`. The user id is not checked here.
[[nodiscard]] std::expected<decoded_request, parse_error> decode_request(std::span<const std::byte> in);

/// Appends the wire form of `header` (the destination is omitted for mux and reverse). Throws std::length_error for a
/// flow longer than the addons length byte allows or a domain longer than 255 bytes.
void encode_request(std::vector<std::byte>& out, const request_header& header);

/// Appends a response header: version 0 and empty addons (what Xray and sing-box servers send).
void encode_response(std::vector<std::byte>& out);

/// Decodes a response header; returns the bytes it occupied. `expected_version` is the request's version.
[[nodiscard]] std::expected<std::size_t, parse_error> decode_response(
    std::span<const std::byte> in,
    std::uint8_t expected_version = protocol_version
);

/// Appends the addons protobuf (field 1, Flow) for `flow`: nothing for an empty flow. Throws std::length_error for a
/// flow longer than 127 bytes.
void encode_addons(std::vector<std::byte>& out, std::string_view flow);

/// Decodes an addons protobuf message and returns its Flow. Unknown fields with a valid wire type (such as the
/// obsolete Seed, field 2) are skipped.
[[nodiscard]] std::expected<std::string, parse_error> decode_addons(std::span<const std::byte> in);

/// The largest UDP payload a 2-byte length prefix carries.
inline constexpr std::size_t max_packet_size = 65535;

/// Appends one UDP packet of the udp command: a 2-byte big-endian length and the payload. Throws std::length_error for
/// a payload larger than max_packet_size.
void encode_packet(std::vector<std::byte>& out, std::span<const std::byte> payload);

/// One decoded UDP packet: a view into the input.
struct decoded_packet
{
    std::span<const std::byte> payload;
    std::size_t consumed = 0;
};

/// Decodes one length-prefixed UDP packet from the start of `in`.
[[nodiscard]] std::expected<decoded_packet, parse_error> decode_packet(std::span<const std::byte> in);

/// A VLESS user: `name` is what server_handler receives, `id` authenticates (see uuid::parse_id for Xray-style
/// string ids), `flow` is "" or flow_vision.
struct user
{
    std::string name;
    tau::proxy::uuid id;
    std::string flow;
};

} // namespace tau::proxy::vless
