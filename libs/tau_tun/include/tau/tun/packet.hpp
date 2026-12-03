#pragma once

#include <tau/tun/address.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace tau::tun
{
/// IP protocol / IPv6 next-header numbers used by the stack.
namespace ip_protocol
{
inline constexpr std::uint8_t icmp = 1;
inline constexpr std::uint8_t tcp = 6;
inline constexpr std::uint8_t udp = 17;
inline constexpr std::uint8_t icmpv6 = 58;
} // namespace ip_protocol

enum class packet_error
{
    truncated,    ///< Shorter than its headers or declared length.
    bad_version,  ///< Neither IPv4 nor IPv6.
    bad_header,   ///< Malformed header field (IHL, data offset, option length, ...).
    bad_checksum, ///< Header or transport checksum mismatch.
};

/// A parsed IP packet. `payload` is the transport payload after all IPv6 extension headers, bounded by the
/// declared length (link padding is dropped). Fragments are reported, not reassembled.
struct ip_packet
{
    ip_version version = ip_version::v4;
    ip_address source;
    ip_address destination;
    std::uint8_t protocol = 0;  ///< Upper-layer protocol (after IPv6 extension headers).
    std::uint8_t hop_limit = 0; ///< IPv4 TTL or IPv6 hop limit.
    /// IPv4 MF/offset set, or an IPv6 Fragment header that is not atomic (RFC 6946). For a fragment,
    /// `protocol` is the upper-layer protocol of the whole datagram and `payload` is this fragment's data.
    bool fragment = false;
    std::uint32_t fragment_id = 0;     ///< IPv4 identification or IPv6 Fragment header identification.
    std::uint32_t fragment_offset = 0; ///< In bytes.
    bool more_fragments = false;
    std::span<const std::byte> payload;
};

/// Validates version, lengths and the IPv4 header checksum.
[[nodiscard]] std::expected<ip_packet, packet_error> parse_ip(std::span<const std::byte> packet);

namespace tcp_flag
{
inline constexpr std::uint8_t fin = 0x01;
inline constexpr std::uint8_t syn = 0x02;
inline constexpr std::uint8_t rst = 0x04;
inline constexpr std::uint8_t psh = 0x08;
inline constexpr std::uint8_t ack = 0x10;
inline constexpr std::uint8_t urg = 0x20;
inline constexpr std::uint8_t ece = 0x40;
inline constexpr std::uint8_t cwr = 0x80;
} // namespace tcp_flag

/// TCP options the stack understands; others are skipped.
struct tcp_options
{
    std::optional<std::uint16_t> mss;
    std::optional<std::uint8_t> window_scale;
    bool sack_permitted = false;
    std::optional<std::pair<std::uint32_t, std::uint32_t>> timestamps; ///< TSval, TSecr
    std::uint8_t sack_count = 0;
    std::array<std::pair<std::uint32_t, std::uint32_t>, 4> sack{}; ///< left, right edges
};

struct tcp_segment
{
    std::uint16_t source_port = 0;
    std::uint16_t destination_port = 0;
    std::uint32_t seq = 0;
    std::uint32_t ack = 0;
    std::uint8_t flags = 0;
    std::uint16_t window = 0;
    tcp_options options;
    std::span<const std::byte> payload;

    [[nodiscard]] bool has(std::uint8_t flag) const noexcept { return (flags & flag) != 0; }
    /// Sequence space consumed: payload plus one each for SYN and FIN.
    [[nodiscard]] std::uint32_t sequence_length() const noexcept
    {
        return static_cast<std::uint32_t>(payload.size()) + (has(tcp_flag::syn) ? 1 : 0) +
               (has(tcp_flag::fin) ? 1 : 0);
    }
};

/// Parse the TCP segment of `packet` (protocol must be TCP) and verify its checksum.
[[nodiscard]] std::expected<tcp_segment, packet_error> parse_tcp(const ip_packet& packet);

struct udp_datagram
{
    std::uint16_t source_port = 0;
    std::uint16_t destination_port = 0;
    std::span<const std::byte> payload;
};

/// Parse the UDP datagram of `packet` and verify its checksum (an IPv4 zero checksum means "none").
[[nodiscard]] std::expected<udp_datagram, packet_error> parse_udp(const ip_packet& packet);

struct icmp_message
{
    std::uint8_t type = 0;
    std::uint8_t code = 0;
    std::span<const std::byte> body; ///< Everything after the 4-byte type/code/checksum header.
};

/// Parse ICMPv4 or ICMPv6 (by `packet.version`) and verify the checksum.
[[nodiscard]] std::expected<icmp_message, packet_error> parse_icmp(const ip_packet& packet);

/// Fields of an outgoing TCP header. Options are only written when set.
struct tcp_header
{
    std::uint32_t seq = 0;
    std::uint32_t ack = 0;
    std::uint8_t flags = 0;
    std::uint16_t window = 0;
    std::optional<std::uint16_t> mss;
    std::optional<std::uint8_t> window_scale;
    bool sack_permitted = false;
    std::optional<std::pair<std::uint32_t, std::uint32_t>> timestamps; ///< TSval, TSecr (RFC 7323)
    std::uint8_t sack_count = 0;                                       ///< SACK blocks to send (RFC 2018)
    std::array<std::pair<std::uint32_t, std::uint32_t>, 4> sack{};
};

/// Bytes of TCP options build_tcp() writes for `header` (always a multiple of 4, at most 40).
[[nodiscard]] std::size_t tcp_options_size(const tcp_header& header) noexcept;

/// Build complete IP packets into `out` (cleared first). IPv4 packets carry DF and identification 0
/// (RFC 6864 atomic datagrams). Addresses must share one IP version.
void build_tcp(std::vector<std::byte>& out, const endpoint& source, const endpoint& destination,
               const tcp_header& header, std::span<const std::byte> payload, std::uint8_t hop_limit = 64);
void build_udp(std::vector<std::byte>& out, const endpoint& source, const endpoint& destination,
               std::span<const std::byte> payload, std::uint8_t hop_limit = 64);
/// ICMPv4 or ICMPv6 by address version; `body` follows the type/code/checksum header.
void build_icmp(std::vector<std::byte>& out, const ip_address& source, const ip_address& destination,
                std::uint8_t type, std::uint8_t code, std::span<const std::byte> body, std::uint8_t hop_limit = 64);

/// A complete IP packet around an already built transport payload (DF set for IPv4).
void build_ip(std::vector<std::byte>& out, const ip_address& source, const ip_address& destination,
              std::uint8_t protocol, std::span<const std::byte> payload, std::uint8_t hop_limit = 64);
/// Split a transport payload into IP fragments that each fit in `mtu`: IPv4 fragmentation, or IPv6 Fragment
/// headers (source fragmentation). `out` receives one packet per fragment.
void build_fragments(std::vector<std::vector<std::byte>>& out, const ip_address& source,
                     const ip_address& destination, std::uint8_t protocol, std::span<const std::byte> payload,
                     std::uint32_t identification, std::uint16_t mtu, std::uint8_t hop_limit = 64);

/// Size of the IP header the builders write for `version`.
[[nodiscard]] constexpr std::size_t ip_header_size(ip_version version) noexcept
{
    return version == ip_version::v4 ? 20 : 40;
}

/// RFC 1071 one's-complement sum helpers. `partial` accepts any length; an odd length is padded with zero,
/// so only the last span of a sum may be odd.
[[nodiscard]] std::uint32_t checksum_partial(std::span<const std::byte> data, std::uint32_t sum = 0) noexcept;
[[nodiscard]] std::uint16_t checksum_fold(std::uint32_t sum) noexcept;
[[nodiscard]] std::uint32_t pseudo_header_sum(const ip_address& source, const ip_address& destination,
                                              std::uint8_t protocol, std::uint32_t length) noexcept;
} // namespace tau::tun
