#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace tau::vpn::wireguard
{
/// WireGuard message types (first byte; the next three bytes are reserved zeros).
enum class message_type : std::uint8_t
{
    handshake_initiation = 1,
    handshake_response = 2,
    cookie_reply = 3,
    transport_data = 4,
};

inline constexpr std::size_t handshake_initiation_size = 148;
inline constexpr std::size_t handshake_response_size = 92;
inline constexpr std::size_t cookie_reply_size = 64;
/// Header (16 bytes) plus the 16-byte Poly1305 tag of an empty keepalive.
inline constexpr std::size_t transport_data_min_size = 32;

/// Classify a UDP payload by WireGuard's framing alone: type byte, zero reserved bytes and the fixed
/// or minimum size of each message. Transport padding can be truncated at the inner MTU.
/// Authentication is checked by the session layer.
/// Used to demultiplex WireGuard from other protocols that share one UDP port.
[[nodiscard]] std::optional<message_type> classify(std::span<const std::byte> datagram) noexcept;

/// Receiver index of a handshake response, cookie reply or transport message (little endian at offset 4),
/// used to route a datagram to its session without decrypting it.
[[nodiscard]] std::optional<std::uint32_t> receiver_index(std::span<const std::byte> datagram) noexcept;
} // namespace tau::vpn::wireguard
