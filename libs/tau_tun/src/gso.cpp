#include "gso.hpp"

#include <tau/tun/packet.hpp>

#include <algorithm>
#include <cstring>
#include <optional>

namespace tau::tun::detail
{
namespace
{
std::uint16_t load16(std::span<const std::byte> bytes, std::size_t at) noexcept
{
    return static_cast<std::uint16_t>((std::to_integer<unsigned>(bytes[at]) << 8) |
                                      std::to_integer<unsigned>(bytes[at + 1]));
}

std::uint32_t load32(std::span<const std::byte> bytes, std::size_t at) noexcept
{
    return (static_cast<std::uint32_t>(load16(bytes, at)) << 16) | load16(bytes, at + 2);
}

void store16(std::span<std::byte> bytes, std::size_t at, std::uint16_t value) noexcept
{
    bytes[at] = static_cast<std::byte>(value >> 8);
    bytes[at + 1] = static_cast<std::byte>(value);
}

void store32(std::span<std::byte> bytes, std::size_t at, std::uint32_t value) noexcept
{
    store16(bytes, at, static_cast<std::uint16_t>(value >> 16));
    store16(bytes, at + 2, static_cast<std::uint16_t>(value));
}

constexpr std::uint8_t tcp_fin = 0x01;
constexpr std::uint8_t tcp_psh = 0x08;
constexpr std::uint8_t tcp_ack = 0x10;
constexpr std::uint8_t tcp_cwr = 0x80;

// Where the IP and TCP headers of a TCP packet end, from the header fields alone (checksums are not checked:
// GSO packets carry partial ones).
struct tcp_layout
{
    bool v4 = true;
    std::size_t ip_header = 0;  // IPv4 header, or IPv6 header plus extension headers
    std::size_t tcp_header = 0; // with options
    std::size_t total = 0;      // from the IP length field
    ip_address source;
    ip_address destination;
    [[nodiscard]] std::size_t headers() const noexcept { return ip_header + tcp_header; }
};

void fix_ip_header(std::span<std::byte> packet, const tcp_layout& layout, std::size_t total, std::uint16_t id)
{
    if (layout.v4)
    {
        store16(packet, 2, static_cast<std::uint16_t>(total));
        store16(packet, 4, id);
        store16(packet, 10, 0);
        store16(packet, 10, checksum_fold(checksum_partial(packet.first(layout.ip_header))));
    }
    else
    {
        store16(packet, 4, static_cast<std::uint16_t>(total - 40));
    }
}

// For UDP, `tcp_header` holds the 8-byte UDP header.
std::optional<tcp_layout> layout_of(std::span<const std::byte> packet, std::uint8_t protocol = ip_protocol::tcp) noexcept
{
    auto ip = parse_ip(packet);
    const std::size_t minimum = protocol == ip_protocol::tcp ? 20 : 8;
    if (!ip || ip->fragment || ip->protocol != protocol || ip->payload.size() < minimum)
    {
        return std::nullopt;
    }
    tcp_layout out;
    out.v4 = ip->version == ip_version::v4;
    out.ip_header = static_cast<std::size_t>(ip->payload.data() - packet.data());
    out.tcp_header = protocol == ip_protocol::tcp ? (std::to_integer<std::size_t>(ip->payload[12]) >> 4) * 4 : 8;
    out.total = out.ip_header + ip->payload.size();
    out.source = ip->source;
    out.destination = ip->destination;
    if (out.tcp_header < minimum || out.tcp_header > ip->payload.size())
    {
        return std::nullopt;
    }
    return out;
}

bool split_udp(const vnet_header& header, std::span<const std::byte> packet, std::vector<std::vector<std::byte>>& out)
{
    const auto layout = layout_of(packet, ip_protocol::udp);
    if (!layout || layout->total > packet.size() || header.gso_size == 0)
    {
        return false;
    }
    const std::size_t headers = layout->headers();
    const auto payload = packet.subspan(headers, layout->total - headers);
    const std::size_t size = header.gso_size;
    const std::uint16_t id = layout->v4 ? load16(packet, 4) : 0;
    const std::size_t count = payload.empty() ? 1 : (payload.size() + size - 1) / size;
    for (std::size_t i = 0; i < count; ++i)
    {
        const std::size_t offset = i * size;
        const std::size_t length = std::min(size, payload.size() - offset);
        auto& datagram = out.emplace_back(headers + length);
        std::memcpy(datagram.data(), packet.data(), headers);
        std::memcpy(datagram.data() + headers, payload.data() + offset, length);
        fix_ip_header(datagram, *layout, datagram.size(), static_cast<std::uint16_t>(id + i));
        const std::size_t udp = layout->ip_header;
        store16(datagram, udp + 4, static_cast<std::uint16_t>(8 + length));
        store16(datagram, udp + 6, 0);
        const auto udp_bytes = std::span<const std::byte>(datagram).subspan(udp);
        const std::uint32_t sum = pseudo_header_sum(layout->source, layout->destination, ip_protocol::udp,
                                                    static_cast<std::uint32_t>(udp_bytes.size()));
        std::uint16_t checksum = checksum_fold(checksum_partial(udp_bytes, sum));
        store16(datagram, udp + 6, checksum == 0 ? 0xffff : checksum);
    }
    return true;
}

std::size_t coalesce_udp(std::span<const std::span<const std::byte>> packets, const tcp_layout& first,
                         std::vector<std::byte>& out, std::size_t max_size)
{
    const std::size_t headers = first.headers();
    const std::size_t udp = first.ip_header;
    const auto& base = packets[0];
    const std::size_t size = base.size() - headers;
    if (size == 0)
    {
        return 1;
    }
    const auto same_headers = [&](std::span<const std::byte> other) {
        for (std::size_t i = 0; i < headers; ++i)
        {
            if (first.v4 && (i == 2 || i == 3 || i == 4 || i == 5 || i == 10 || i == 11))
            {
                continue;
            }
            if (!first.v4 && (i == 4 || i == 5))
            {
                continue;
            }
            if (i >= udp + 4) // UDP length and checksum
            {
                continue;
            }
            if (base[i] != other[i])
            {
                return false;
            }
        }
        return true;
    };
    std::size_t count = 1;
    std::size_t total = base.size();
    for (; count < packets.size() && count < max_udp_segments; ++count)
    {
        const auto& candidate = packets[count];
        if (candidate.size() <= headers || candidate.size() - headers > size ||
            total + candidate.size() - headers > max_size || !same_headers(candidate))
        {
            break;
        }
        const auto layout = layout_of(candidate, ip_protocol::udp);
        if (!layout || layout->headers() != headers || layout->total != candidate.size())
        {
            break;
        }
        total += candidate.size() - headers;
        if (candidate.size() - headers < size)
        {
            ++count; // a short datagram ends the train
            break;
        }
    }
    if (count == 1)
    {
        return 1;
    }
    out.resize(vnet_header::size + total);
    vnet_header header;
    header.flags = vnet_header::needs_csum;
    header.gso_type = vnet_header::gso_udp_l4;
    header.hdr_len = static_cast<std::uint16_t>(headers);
    header.gso_size = static_cast<std::uint16_t>(size);
    header.csum_start = static_cast<std::uint16_t>(udp);
    header.csum_offset = 6;
    header.encode(std::span(out).first(vnet_header::size));
    const auto packet = std::span(out).subspan(vnet_header::size);
    std::memcpy(packet.data(), base.data(), base.size());
    std::size_t at = base.size();
    for (std::size_t i = 1; i < count; ++i)
    {
        std::memcpy(packet.data() + at, packets[i].data() + headers, packets[i].size() - headers);
        at += packets[i].size() - headers;
    }
    fix_ip_header(packet, first, total, first.v4 ? load16(base, 4) : 0);
    // The kernel's UDP segmentation adjusts length and checksum per datagram from the totals (as wireguard-go
    // and the kernel's own UDP GRO leave them).
    store16(packet, udp + 4, static_cast<std::uint16_t>(total - udp));
    const std::uint32_t pseudo = pseudo_header_sum(first.source, first.destination, ip_protocol::udp,
                                                   static_cast<std::uint32_t>(total - udp));
    store16(packet, udp + 6, static_cast<std::uint16_t>(~checksum_fold(pseudo)));
    return count;
}

} // namespace

vnet_header vnet_header::decode(std::span<const std::byte> bytes) noexcept
{
    vnet_header out;
    out.flags = std::to_integer<std::uint8_t>(bytes[0]);
    out.gso_type = std::to_integer<std::uint8_t>(bytes[1]);
    std::memcpy(&out.hdr_len, bytes.data() + 2, 2);
    std::memcpy(&out.gso_size, bytes.data() + 4, 2);
    std::memcpy(&out.csum_start, bytes.data() + 6, 2);
    std::memcpy(&out.csum_offset, bytes.data() + 8, 2);
    return out;
}

void vnet_header::encode(std::span<std::byte> bytes) const noexcept
{
    bytes[0] = static_cast<std::byte>(flags);
    bytes[1] = static_cast<std::byte>(gso_type);
    std::memcpy(bytes.data() + 2, &hdr_len, 2);
    std::memcpy(bytes.data() + 4, &gso_size, 2);
    std::memcpy(bytes.data() + 6, &csum_start, 2);
    std::memcpy(bytes.data() + 8, &csum_offset, 2);
}

bool complete_checksum(const vnet_header& header, std::span<std::byte> packet) noexcept
{
    if (!(header.flags & vnet_header::needs_csum))
    {
        return true;
    }
    const std::size_t start = header.csum_start;
    const std::size_t field = start + header.csum_offset;
    if (field + 2 > packet.size() || start > packet.size())
    {
        return false;
    }
    // The field holds the pseudo-header sum; summing the whole transport segment over it and folding gives
    // the checksum, as skb_checksum_help() does.
    std::uint16_t value = checksum_fold(checksum_partial(packet.subspan(start)));
    if (value == 0 && header.csum_offset == 6)
    {
        value = 0xffff; // UDP sends a computed zero as all ones
    }
    store16(packet, field, value);
    return true;
}

bool gso_split(const vnet_header& header, std::span<const std::byte> packet, std::vector<std::vector<std::byte>>& out)
{
    const auto type = static_cast<std::uint8_t>(header.gso_type & ~vnet_header::gso_ecn);
    if (type == vnet_header::gso_udp_l4)
    {
        return split_udp(header, packet, out);
    }
    if (type != vnet_header::gso_tcpv4 && type != vnet_header::gso_tcpv6)
    {
        return false;
    }
    const auto layout = layout_of(packet);
    if (!layout || layout->v4 != (type == vnet_header::gso_tcpv4) || layout->total > packet.size())
    {
        return false;
    }
    const std::size_t headers = layout->headers();
    const auto payload = packet.subspan(headers, layout->total - headers);
    const std::size_t mss = header.gso_size > 0 ? header.gso_size : payload.size();
    const std::uint32_t seq = load32(packet, layout->ip_header + 4);
    const std::uint16_t id = layout->v4 ? load16(packet, 4) : 0;
    const auto flags = std::to_integer<std::uint8_t>(packet[layout->ip_header + 13]);
    const std::size_t count = payload.empty() ? 1 : (payload.size() + mss - 1) / mss;
    for (std::size_t i = 0; i < count; ++i)
    {
        const std::size_t offset = i * mss;
        const std::size_t length = std::min(mss, payload.size() - offset);
        auto& segment = out.emplace_back(headers + length);
        std::memcpy(segment.data(), packet.data(), headers);
        std::memcpy(segment.data() + headers, payload.data() + offset, length);
        fix_ip_header(segment, *layout, segment.size(), static_cast<std::uint16_t>(id + i));
        const std::size_t tcp = layout->ip_header;
        store32(segment, tcp + 4, seq + static_cast<std::uint32_t>(offset));
        std::uint8_t segment_flags = flags;
        if (i + 1 < count)
        {
            segment_flags &= static_cast<std::uint8_t>(~(tcp_fin | tcp_psh));
        }
        if (i > 0)
        {
            segment_flags &= static_cast<std::uint8_t>(~tcp_cwr);
        }
        segment[tcp + 13] = static_cast<std::byte>(segment_flags);
        store16(segment, tcp + 16, 0);
        const auto tcp_bytes = std::span<const std::byte>(segment).subspan(tcp);
        std::uint32_t sum = pseudo_header_sum(layout->source, layout->destination, ip_protocol::tcp,
                                              static_cast<std::uint32_t>(tcp_bytes.size()));
        store16(segment, tcp + 16, checksum_fold(checksum_partial(tcp_bytes, sum)));
    }
    return true;
}

std::size_t gso_coalesce(std::span<const std::span<const std::byte>> packets, std::vector<std::byte>& out,
                         std::size_t max_size, bool udp)
{
    if (packets.size() < 2)
    {
        return packets.size();
    }
    if (udp)
    {
        if (const auto datagram = layout_of(packets[0], ip_protocol::udp))
        {
            return datagram->total == packets[0].size() ? coalesce_udp(packets, *datagram, out, max_size) : 1;
        }
    }
    const auto first = layout_of(packets[0]);
    if (!first || first->total != packets[0].size())
    {
        return 1;
    }
    const std::size_t headers = first->headers();
    const std::size_t tcp = first->ip_header;
    const auto& base = packets[0];
    const auto base_flags = std::to_integer<std::uint8_t>(base[tcp + 13]);
    const std::size_t mss = base.size() - headers;
    if (mss == 0 || (base_flags & ~tcp_ack) != 0)
    {
        return 1; // only plain data segments; a PSH, if any, must be on the last one
    }
    // Header bytes that must match: everything except the IP lengths, identification and checksum, and the
    // TCP sequence number and checksum.
    const auto same_headers = [&](std::span<const std::byte> other) {
        for (std::size_t i = 0; i < headers; ++i)
        {
            if (first->v4 && (i == 2 || i == 3 || i == 4 || i == 5 || i == 10 || i == 11))
            {
                continue;
            }
            if (!first->v4 && (i == 4 || i == 5))
            {
                continue;
            }
            if (i >= tcp + 4 && i < tcp + 8) // sequence number
            {
                continue;
            }
            if (i == tcp + 13 || i == tcp + 16 || i == tcp + 17) // flags (checked separately), checksum
            {
                continue;
            }
            if (base[i] != other[i])
            {
                return false;
            }
        }
        return true;
    };

    std::size_t count = 1;
    std::size_t total = base.size();
    std::uint32_t next_seq = load32(base, tcp + 4) + static_cast<std::uint32_t>(mss);
    bool push = false;
    for (; count < packets.size(); ++count)
    {
        const auto& candidate = packets[count];
        if (candidate.size() <= headers || candidate.size() - headers > mss ||
            total + candidate.size() - headers > max_size || !same_headers(candidate))
        {
            break;
        }
        const auto layout = layout_of(candidate);
        if (!layout || layout->headers() != headers || layout->total != candidate.size() ||
            load32(candidate, tcp + 4) != next_seq)
        {
            break;
        }
        const auto flags = std::to_integer<std::uint8_t>(candidate[tcp + 13]);
        if ((flags & ~(tcp_ack | tcp_psh)) != 0 || (flags & tcp_ack) != (base_flags & tcp_ack))
        {
            break;
        }
        const std::size_t length = candidate.size() - headers;
        total += length;
        next_seq += static_cast<std::uint32_t>(length);
        if (flags & tcp_psh)
        {
            push = true;
            ++count;
            break;
        }
        if (length < mss)
        {
            ++count; // a short segment ends the train
            break;
        }
    }
    if (count == 1)
    {
        return 1;
    }

    out.resize(vnet_header::size + total);
    vnet_header header;
    header.flags = vnet_header::needs_csum;
    header.gso_type = first->v4 ? vnet_header::gso_tcpv4 : vnet_header::gso_tcpv6;
    header.hdr_len = static_cast<std::uint16_t>(headers);
    header.gso_size = static_cast<std::uint16_t>(mss);
    header.csum_start = static_cast<std::uint16_t>(tcp);
    header.csum_offset = 16;
    header.encode(std::span(out).first(vnet_header::size));
    const auto packet = std::span(out).subspan(vnet_header::size);
    std::memcpy(packet.data(), base.data(), base.size());
    std::size_t at = base.size();
    for (std::size_t i = 1; i < count; ++i)
    {
        const auto& next = packets[i];
        std::memcpy(packet.data() + at, next.data() + headers, next.size() - headers);
        at += next.size() - headers;
    }
    fix_ip_header(packet, *first, total, first->v4 ? load16(base, 4) : 0);
    if (push)
    {
        packet[tcp + 13] = static_cast<std::byte>(base_flags | tcp_psh);
    }
    // The checksum field carries the pseudo-header sum over the whole segment; the kernel completes it per
    // segment (CHECKSUM_PARTIAL).
    const std::uint32_t pseudo = pseudo_header_sum(first->source, first->destination, ip_protocol::tcp,
                                                   static_cast<std::uint32_t>(total - tcp));
    store16(packet, tcp + 16, static_cast<std::uint16_t>(~checksum_fold(pseudo)));
    return count;
}
} // namespace tau::tun::detail
