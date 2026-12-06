#pragma once

// Internal: TCP segmentation offload for Linux TUN devices opened with IFF_VNET_HDR. Every packet carries a
// virtio_net_hdr. With TUNSETOFFLOAD the kernel hands over TCP segments of up to 64 KB with a partial checksum
// (TSO), and accepts such segments built from several of ours (GSO), so bulk TCP needs far fewer reads and
// writes. The packet work here is portable so that it can be tested anywhere; device_linux.cpp does the I/O.
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace tau::tun::detail
{
/// struct virtio_net_hdr from <linux/virtio_net.h>. TUN devices use the host's byte order for it unless told
/// otherwise (TUNSETVNETBE/LE), so it is read and written in native order.
struct vnet_header
{
    static constexpr std::size_t size = 10;
    static constexpr std::uint8_t needs_csum = 1;
    static constexpr std::uint8_t data_valid = 2;
    static constexpr std::uint8_t gso_none = 0;
    static constexpr std::uint8_t gso_tcpv4 = 1;
    static constexpr std::uint8_t gso_udp = 3;
    static constexpr std::uint8_t gso_tcpv6 = 4;
    static constexpr std::uint8_t gso_udp_l4 = 5;
    static constexpr std::uint8_t gso_ecn = 0x80;

    std::uint8_t flags = 0;
    std::uint8_t gso_type = gso_none;
    std::uint16_t hdr_len = 0;
    std::uint16_t gso_size = 0;
    std::uint16_t csum_start = 0;
    std::uint16_t csum_offset = 0;

    [[nodiscard]] static vnet_header decode(std::span<const std::byte> bytes) noexcept;
    void encode(std::span<std::byte> bytes) const noexcept;
};

/// A packet read with `header` that needs no splitting: complete its partial checksum in place. False if the
/// header's checksum offsets do not fit the packet.
bool complete_checksum(const vnet_header& header, std::span<std::byte> packet) noexcept;

/// Split a TCP or UDP (UDP_L4) GSO packet into segments of at most gso_size payload bytes, each a complete IP
/// packet with correct lengths, identification, sequence numbers, flags and checksums, appended to `out`.
/// False for a packet that is not a well-formed GSO packet of either kind (drop it).
bool gso_split(const vnet_header& header, std::span<const std::byte> packet, std::vector<std::vector<std::byte>>& out);

/// The most datagrams the kernel accepts in one UDP GSO packet (UDP_MAX_SEGMENTS on older kernels).
inline constexpr std::size_t max_udp_segments = 64;

/// How many packets from the front of `packets` merge into one GSO packet. At least 1. When more than 1, `out`
/// receives the virtio_net_hdr followed by the merged packet, ready to write.
/// - TCP: consecutive segments of one connection with identical headers apart from lengths, identification and
///   sequence number, the same payload size except a shorter last one, and no flags beyond ACK and a PSH on
///   the last.
/// - UDP (only with `udp`, which needs kernel USO support): consecutive datagrams of one flow with identical IP
///   headers apart from lengths and identification, the same size except a shorter last one.
std::size_t gso_coalesce(std::span<const std::span<const std::byte>> packets, std::vector<std::byte>& out,
                         std::size_t max_size = 65535, bool udp = true);
} // namespace tau::tun::detail
