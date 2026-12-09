#pragma once

// AnyTLS wire format (protocol version 2), as specified by anytls-go docs/protocol.md and implemented by
// anytls/anytls-go and sagernet/sing-anytls. Pure functions over byte spans: no I/O, safe on untrusted input.

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace tau::proxy::anytls
{
/// The protocol version this implementation speaks and announces ("v=2").
inline constexpr int protocol_version = 2;

/// Session-layer commands. Commands 7..10 exist since protocol version 2.
enum class command : std::uint8_t
{
    waste = 0,                 ///< Padding; the receiver discards the data.
    syn = 1,                   ///< Client opens a stream.
    psh = 2,                   ///< Stream data.
    fin = 3,                   ///< Stream closed (both directions; AnyTLS has no half-close).
    settings = 4,              ///< Client settings ("v", "client", "padding-md5").
    alert = 5,                 ///< Server warning text; the session ends.
    update_padding_scheme = 6, ///< Server pushes its padding scheme.
    synack = 7,                ///< Server reports the outcome of opening a stream; data = error text.
    heart_request = 8,         ///< Keep-alive probe; the peer answers heart_response.
    heart_response = 9,        ///< Answer to heart_request.
    server_settings = 10,      ///< Server settings ("v").
};

/// Size of a frame header: command (1), stream id (4, big endian), data length (2, big endian).
inline constexpr std::size_t frame_header_size = 7;
/// Largest data length one frame can carry.
inline constexpr std::size_t max_frame_data = 0xffff;
/// Size of the password hash that opens every session.
inline constexpr std::size_t password_hash_size = 32;

/// A decoded frame header. `command` is kept raw: unknown commands are legal and must be skipped by length.
struct frame_header
{
    std::uint8_t command = 0;
    std::uint32_t stream_id = 0;
    std::uint16_t length = 0;

    friend bool operator==(const frame_header&, const frame_header&) = default;
};

/// Writes a frame header into the first 7 bytes of `out` (which must hold at least 7).
void encode_frame_header(std::span<std::byte> out, command cmd, std::uint32_t stream_id, std::uint16_t length) noexcept;
/// Appends a whole frame. Throws std::length_error when `data` exceeds max_frame_data.
void append_frame(std::vector<std::byte>& out, command cmd, std::uint32_t stream_id, std::span<const std::byte> data);
/// Decodes the header at the start of `in`, or std::nullopt when fewer than 7 bytes are available.
[[nodiscard]] std::optional<frame_header> decode_frame_header(std::span<const std::byte> in) noexcept;

/// SHA-256 of the password: what the client sends and the server's user table is keyed by.
[[nodiscard]] std::array<std::byte, password_hash_size> hash_password(std::string_view password);

/// The authentication request a client sends first: sha256(password), padding length (big endian u16), padding.
struct auth_request
{
    std::array<std::byte, password_hash_size> password_hash{};
    std::uint16_t padding_length = 0;
    std::size_t consumed = 0; ///< Bytes of the input the whole request (including its padding) takes.
};

/// Appends an authentication request with `padding_length` zero bytes of padding.
void encode_auth_request(
    std::vector<std::byte>& out,
    std::span<const std::byte, password_hash_size> password_hash,
    std::uint16_t padding_length
);
/// Decodes an authentication request, or std::nullopt when `in` ends before the request (including its padding) does.
[[nodiscard]] std::optional<auth_request> decode_auth_request(std::span<const std::byte> in) noexcept;

/// The key=value lines of cmdSettings / cmdServerSettings (UTF-8, "\n" separated, split at the first '=').
using settings = std::map<std::string, std::string, std::less<>>;

/// Lines without '=' are ignored; a repeated key keeps its last value (as the Go map does).
[[nodiscard]] settings parse_settings(std::span<const std::byte> data);
/// Keys in sorted order joined by "\n", without a trailing newline (sing-anytls' encoding).
[[nodiscard]] std::string encode_settings(const settings& values);

/// Go's strconv.Atoi: an optional sign followed by decimal digits that fit in 64 bits; nothing else.
[[nodiscard]] std::optional<std::int64_t> parse_go_int(std::string_view text) noexcept;

/// The destination a client names to carry sing-box UDP-over-TCP version 2 in a stream.
inline constexpr std::string_view uot_magic_address = "sp.v2.udp-over-tcp.arpa";
/// The destination of the legacy UDP-over-TCP version 1 (no request header).
inline constexpr std::string_view uot_legacy_magic_address = "sp.udp-over-tcp.arpa";
} // namespace tau::proxy::anytls
