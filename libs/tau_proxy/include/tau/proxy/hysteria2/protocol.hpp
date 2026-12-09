#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <tau/proxy/address.hpp>

// Hysteria 2 wire formats (https://v2.hysteria.network/docs/developers/Protocol/). Every parser is a pure function
// over a byte span, so it can face the Internet and a fuzzer alike.
namespace tau::proxy::hysteria2
{
/// QUIC varint frame type that starts every proxied TCP request stream.
inline constexpr std::uint64_t tcp_request_frame_type = 0x401;
/// Longest accepted address in a TCP request or UDP message.
inline constexpr std::size_t max_address_length = 2048;
/// Longest accepted message in a TCP response.
inline constexpr std::size_t max_message_length = 2048;
/// Longest accepted padding in a TCP request or response.
inline constexpr std::size_t max_padding_length = 4096;
/// Largest UDP message (header and payload) the reference sends; larger datagrams are dropped, not fragmented.
inline constexpr std::size_t max_udp_message_size = 4096;
/// The HTTP status of a successful authentication.
inline constexpr unsigned auth_ok_status = 233;
/// Authority and path of the authentication request: POST https://hysteria/auth.
inline constexpr std::string_view auth_authority = "hysteria";
inline constexpr std::string_view auth_path = "/auth";
/// Header names of the authentication exchange.
inline constexpr std::string_view header_auth = "Hysteria-Auth";
inline constexpr std::string_view header_udp = "Hysteria-UDP";
inline constexpr std::string_view header_cc_rx = "Hysteria-CC-RX";
inline constexpr std::string_view header_padding = "Hysteria-Padding";

/// Why a parser stopped.
enum class parse_error
{
    need_more, ///< The input ends inside the structure; read more and retry.
    invalid,   ///< The input can never become valid (bad length, wrong frame type).
};

namespace detail
{
/// Number of bytes the QUIC varint encoding of `value` takes (1, 2, 4 or 8). `value` must be below 2^62.
[[nodiscard]] std::size_t varint_size(std::uint64_t value) noexcept;
/// Appends the shortest QUIC varint encoding of `value`. Throws std::invalid_argument for 2^62 or more.
void put_varint(std::vector<std::byte>& out, std::uint64_t value);

/// A decoded varint and the bytes it took.
struct decoded_varint
{
    std::uint64_t value = 0;
    std::size_t size = 0;
};

/// Decodes a QUIC varint from the start of `in` (any length encoding is accepted, as quic-go does).
[[nodiscard]] std::expected<decoded_varint, parse_error> get_varint(std::span<const std::byte> in) noexcept;

/// `length` random characters from [a-zA-Z0-9], the alphabet of the reference's padding.
[[nodiscard]] std::string random_padding(std::size_t length);
/// A random length in [minimum, maximum).
[[nodiscard]] std::size_t random_length(std::size_t minimum, std::size_t maximum);
} // namespace detail

/// A parsed TCP request: frame type 0x401, address length, address, padding length, padding.
struct tcp_request
{
    /// "host:port" as the client wrote it.
    std::string address;
    /// Bytes of the input the request took, padding included.
    std::size_t consumed = 0;
};

/// Appends a TCP request for `address` with `padding` bytes of random padding.
void encode_tcp_request(std::vector<std::byte>& out, std::string_view address, std::size_t padding);
/// Parses a TCP request, frame type included. An empty address, a wrong frame type or an oversized length is
/// `invalid`.
[[nodiscard]] std::expected<tcp_request, parse_error> parse_tcp_request(std::span<const std::byte> in);

/// A parsed TCP response: status byte (0 = OK), message length, message, padding length, padding.
struct tcp_response
{
    bool ok = false;
    std::string message;
    /// Bytes of the input the response took, padding included.
    std::size_t consumed = 0;
};

/// Appends a TCP response with `padding` bytes of random padding.
void encode_tcp_response(std::vector<std::byte>& out, bool ok, std::string_view message, std::size_t padding);
/// Parses a TCP response. An oversized message or padding length is `invalid`.
[[nodiscard]] std::expected<tcp_response, parse_error> parse_tcp_response(std::span<const std::byte> in);

/// The fixed fields of a UDP message.
struct udp_header
{
    std::uint32_t session_id = 0;
    std::uint16_t packet_id = 0;
    std::uint8_t fragment_id = 0;
    std::uint8_t fragment_count = 1;
};

/// A parsed UDP message; `address` and `data` borrow from the input.
struct udp_message
{
    udp_header header;
    std::string_view address;
    std::span<const std::byte> data;
};

/// Bytes a UDP message header takes for an address of `address_length` bytes.
[[nodiscard]] std::size_t udp_header_size(std::size_t address_length) noexcept;
/// Appends a UDP message: session ID, packet ID, fragment ID, fragment count, address, data.
void encode_udp_message(
    std::vector<std::byte>& out,
    const udp_header& header,
    std::string_view address,
    std::span<const std::byte> data
);
/// Parses a whole QUIC datagram as a UDP message. Like the reference, it needs at least one byte of data and an
/// address of 1 to 2048 bytes; anything else is `invalid` (a datagram never grows, so there is no need_more).
[[nodiscard]] std::expected<udp_message, parse_error> parse_udp_message(std::span<const std::byte> in) noexcept;

/// The QUIC DATAGRAM the client sends as a keep-alive (PACE 1.0.0 has no QUIC keep-alive, TabNahida/PACE#54): one
/// zero byte. Every Hysteria 2 server drops it as a UDP message too short for its 8-byte header. It must not be
/// empty: while PACE offers HTTP Datagrams in the authentication exchange (TabNahida/PACE#54, item 6), a quic-go
/// server's HTTP/3 layer reads DATAGRAMs too, and it closes the connection (H3_DATAGRAM_ERROR) on one that does not
/// start with a quarter stream ID varint; to it this byte is quarter stream ID 0, the finished authentication
/// request, and it drops the datagram.
inline constexpr std::byte keep_alive_datagram[] = {std::byte{0}};

/// Splits `data` into the fragments the reference sends when a message exceeds `max_size` bytes: every fragment
/// repeats the header with fragment ID 0..count-1. Returns the data ranges, one per fragment; empty when the header
/// alone does not fit in `max_size`. A message that fits is returned as one range (the caller keeps fragment
/// count 1 and packet ID 0 then).
[[nodiscard]] std::vector<std::span<const std::byte>> fragment_udp_data(
    std::span<const std::byte> data,
    std::size_t address_length,
    std::size_t max_size
);

/// Reassembles fragmented UDP messages exactly like the reference's Defragger: one packet ID at a time; a fragment
/// of another packet (or with another count) discards the incomplete one; duplicates are ignored.
class defragmenter
{
public:
    /// A complete message: its data (owned), the address of its last fragment.
    struct message
    {
        std::vector<std::byte> data;
        std::string address;
    };

    /// Feeds one message. Returns the complete message when `in` is unfragmented or completes a packet.
    [[nodiscard]] std::optional<message> feed(const udp_message& in);

private:
    struct piece
    {
        std::vector<std::byte> data;
        bool present = false;
    };

    std::uint16_t packet_id_ = 0;
    std::vector<piece> pieces_;
    std::size_t received_ = 0;
    std::size_t size_ = 0;
};

/// "host:port" with IPv6 in brackets, the form Go's net.JoinHostPort writes.
[[nodiscard]] std::string format_address(const destination& target);
/// Parses "host:port" or "[v6]:port"; a missing or bad port fails.
[[nodiscard]] std::optional<destination> parse_address(std::string_view text);

/// The Hysteria-CC-RX value of a response: bytes per second (0 = unlimited), or nullopt for "auto". An
/// unparsable value reads as 0, as in the reference.
[[nodiscard]] std::optional<std::uint64_t> parse_cc_rx(std::string_view text) noexcept;
/// The Hysteria-UDP value: Go's strconv.ParseBool ("1", "t", "T", "true", "TRUE", "True"); anything else is false.
[[nodiscard]] bool parse_bool(std::string_view text) noexcept;
} // namespace tau::proxy::hysteria2
