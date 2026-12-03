#include <tau/tun/packet.hpp>

#include <cassert>

namespace tau::tun
{
namespace
{
std::uint8_t u8(std::span<const std::byte> in, std::size_t offset) noexcept
{
    return std::to_integer<std::uint8_t>(in[offset]);
}

std::uint16_t be16(std::span<const std::byte> in, std::size_t offset) noexcept
{
    return static_cast<std::uint16_t>(u8(in, offset) << 8 | u8(in, offset + 1));
}

std::uint32_t be32(std::span<const std::byte> in, std::size_t offset) noexcept
{
    return static_cast<std::uint32_t>(be16(in, offset)) << 16 | be16(in, offset + 2);
}

void put8(std::vector<std::byte>& out, std::uint8_t value)
{
    out.push_back(static_cast<std::byte>(value));
}

void put16(std::vector<std::byte>& out, std::uint16_t value)
{
    out.push_back(static_cast<std::byte>(value >> 8));
    out.push_back(static_cast<std::byte>(value));
}

void put32(std::vector<std::byte>& out, std::uint32_t value)
{
    put16(out, static_cast<std::uint16_t>(value >> 16));
    put16(out, static_cast<std::uint16_t>(value));
}

void store16(std::vector<std::byte>& out, std::size_t offset, std::uint16_t value)
{
    out[offset] = static_cast<std::byte>(value >> 8);
    out[offset + 1] = static_cast<std::byte>(value);
}

void put_address(std::vector<std::byte>& out, const ip_address& address)
{
    for (auto byte : address.view())
    {
        out.push_back(static_cast<std::byte>(byte));
    }
}

// Writes the IP header; returns the offset of the transport header.
std::size_t write_ip_header(std::vector<std::byte>& out, const ip_address& source, const ip_address& destination,
                            std::uint8_t protocol, std::size_t transport_size, std::uint8_t hop_limit)
{
    assert(source.version == destination.version);
    out.clear();
    if (source.version == ip_version::v4)
    {
        put8(out, 0x45);
        put8(out, 0);
        put16(out, static_cast<std::uint16_t>(20 + transport_size));
        put16(out, 0);      // identification
        put16(out, 0x4000); // DF
        put8(out, hop_limit);
        put8(out, protocol);
        put16(out, 0); // checksum, filled below
        put_address(out, source);
        put_address(out, destination);
        store16(out, 10, checksum_fold(checksum_partial(std::span(out).first(20))));
        return 20;
    }
    put32(out, 0x60000000u);
    put16(out, static_cast<std::uint16_t>(transport_size));
    put8(out, protocol);
    put8(out, hop_limit);
    put_address(out, source);
    put_address(out, destination);
    return 40;
}

bool transport_checksum_ok(const ip_packet& packet, std::uint8_t protocol)
{
    std::uint32_t sum =
        pseudo_header_sum(packet.source, packet.destination, protocol, static_cast<std::uint32_t>(packet.payload.size()));
    sum = checksum_partial(packet.payload, sum);
    return checksum_fold(sum) == 0;
}
} // namespace

std::uint32_t checksum_partial(std::span<const std::byte> data, std::uint32_t sum) noexcept
{
    std::uint64_t accumulator = sum;
    const std::size_t even = data.size() & ~std::size_t{1};
    for (std::size_t i = 0; i < even; i += 2)
    {
        accumulator += static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(data[i]) << 8 |
                                                  std::to_integer<std::uint8_t>(data[i + 1]));
    }
    if (data.size() & 1)
    {
        accumulator += static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(data[even]) << 8);
    }
    while (accumulator >> 32)
    {
        accumulator = (accumulator & 0xffffffffu) + (accumulator >> 32);
    }
    return static_cast<std::uint32_t>(accumulator);
}

std::uint16_t checksum_fold(std::uint32_t sum) noexcept
{
    while (sum >> 16)
    {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    return static_cast<std::uint16_t>(~sum);
}

std::uint32_t pseudo_header_sum(const ip_address& source, const ip_address& destination, std::uint8_t protocol,
                                std::uint32_t length) noexcept
{
    std::uint64_t sum = 0;
    const auto add_address = [&](const ip_address& address) {
        const auto bytes = address.view();
        for (std::size_t i = 0; i < bytes.size(); i += 2)
        {
            sum += static_cast<std::uint32_t>(bytes[i] << 8 | bytes[i + 1]);
        }
    };
    add_address(source);
    add_address(destination);
    sum += protocol;
    sum += length >> 16;
    sum += length & 0xffff;
    while (sum >> 32)
    {
        sum = (sum & 0xffffffffu) + (sum >> 32);
    }
    return static_cast<std::uint32_t>(sum);
}

std::expected<ip_packet, packet_error> parse_ip(std::span<const std::byte> packet)
{
    if (packet.empty())
    {
        return std::unexpected(packet_error::truncated);
    }
    ip_packet result;
    const auto version = u8(packet, 0) >> 4;
    if (version == 4)
    {
        if (packet.size() < 20)
        {
            return std::unexpected(packet_error::truncated);
        }
        const std::size_t header_size = (u8(packet, 0) & 0x0f) * 4u;
        const std::size_t total = be16(packet, 2);
        if (header_size < 20 || total < header_size)
        {
            return std::unexpected(packet_error::bad_header);
        }
        if (packet.size() < total)
        {
            return std::unexpected(packet_error::truncated);
        }
        if (checksum_fold(checksum_partial(packet.first(header_size))) != 0)
        {
            return std::unexpected(packet_error::bad_checksum);
        }
        const std::uint16_t fragment = be16(packet, 6);
        result.version = ip_version::v4;
        result.fragment = (fragment & 0x2000) != 0 || (fragment & 0x1fff) != 0;
        result.hop_limit = u8(packet, 8);
        result.protocol = u8(packet, 9);
        result.source = ip_address::v4(packet.subspan(12).first<4>());
        result.destination = ip_address::v4(packet.subspan(16).first<4>());
        result.payload = packet.subspan(header_size, total - header_size);
        return result;
    }
    if (version == 6)
    {
        if (packet.size() < 40)
        {
            return std::unexpected(packet_error::truncated);
        }
        const std::size_t payload_size = be16(packet, 4);
        if (packet.size() < 40 + payload_size)
        {
            return std::unexpected(packet_error::truncated);
        }
        result.version = ip_version::v6;
        result.hop_limit = u8(packet, 7);
        result.source = ip_address::v6(packet.subspan(8).first<16>());
        result.destination = ip_address::v6(packet.subspan(24).first<16>());
        auto rest = packet.subspan(40, payload_size);
        std::uint8_t next = u8(packet, 6);
        // Walk extension headers: hop-by-hop (0), routing (43), fragment (44), destination options (60), AH (51).
        for (;;)
        {
            if (next == 0 || next == 43 || next == 60)
            {
                if (rest.size() < 8)
                {
                    return std::unexpected(packet_error::truncated);
                }
                const std::size_t length = (u8(rest, 1) + 1u) * 8u;
                if (rest.size() < length)
                {
                    return std::unexpected(packet_error::truncated);
                }
                next = u8(rest, 0);
                rest = rest.subspan(length);
            }
            else if (next == 44)
            {
                if (rest.size() < 8)
                {
                    return std::unexpected(packet_error::truncated);
                }
                result.fragment = true;
                next = u8(rest, 0);
                rest = rest.subspan(8);
            }
            else if (next == 51)
            {
                if (rest.size() < 8)
                {
                    return std::unexpected(packet_error::truncated);
                }
                const std::size_t length = (u8(rest, 1) + 2u) * 4u;
                if (rest.size() < length)
                {
                    return std::unexpected(packet_error::truncated);
                }
                next = u8(rest, 0);
                rest = rest.subspan(length);
            }
            else
            {
                break;
            }
        }
        result.protocol = next;
        result.payload = rest;
        return result;
    }
    return std::unexpected(packet_error::bad_version);
}

std::expected<tcp_segment, packet_error> parse_tcp(const ip_packet& packet)
{
    const auto in = packet.payload;
    if (in.size() < 20)
    {
        return std::unexpected(packet_error::truncated);
    }
    const std::size_t header_size = (u8(in, 12) >> 4) * 4u;
    if (header_size < 20 || header_size > in.size())
    {
        return std::unexpected(packet_error::bad_header);
    }
    if (!transport_checksum_ok(packet, ip_protocol::tcp))
    {
        return std::unexpected(packet_error::bad_checksum);
    }
    tcp_segment result;
    result.source_port = be16(in, 0);
    result.destination_port = be16(in, 2);
    result.seq = be32(in, 4);
    result.ack = be32(in, 8);
    result.flags = u8(in, 13);
    result.window = be16(in, 14);
    result.payload = in.subspan(header_size);

    auto options = in.subspan(20, header_size - 20);
    while (!options.empty())
    {
        const auto kind = u8(options, 0);
        if (kind == 0)
        {
            break; // end of option list
        }
        if (kind == 1)
        {
            options = options.subspan(1); // no-op
            continue;
        }
        if (options.size() < 2)
        {
            return std::unexpected(packet_error::bad_header);
        }
        const std::size_t length = u8(options, 1);
        if (length < 2 || length > options.size())
        {
            return std::unexpected(packet_error::bad_header);
        }
        const auto body = options.subspan(2, length - 2);
        switch (kind)
        {
        case 2:
            if (body.size() == 2)
            {
                result.options.mss = be16(body, 0);
            }
            break;
        case 3:
            if (body.size() == 1)
            {
                result.options.window_scale = u8(body, 0);
            }
            break;
        case 4:
            result.options.sack_permitted = true;
            break;
        case 5:
            for (std::size_t i = 0; i + 8 <= body.size() && result.options.sack_count < 4; i += 8)
            {
                result.options.sack[result.options.sack_count++] = {be32(body, i), be32(body, i + 4)};
            }
            break;
        case 8:
            if (body.size() == 8)
            {
                result.options.timestamps = std::pair{be32(body, 0), be32(body, 4)};
            }
            break;
        default:
            break;
        }
        options = options.subspan(length);
    }
    return result;
}

std::expected<udp_datagram, packet_error> parse_udp(const ip_packet& packet)
{
    const auto in = packet.payload;
    if (in.size() < 8)
    {
        return std::unexpected(packet_error::truncated);
    }
    const std::size_t length = be16(in, 4);
    if (length < 8 || length > in.size())
    {
        return std::unexpected(packet_error::bad_header);
    }
    const std::uint16_t checksum = be16(in, 6);
    if (checksum != 0 || packet.version == ip_version::v6)
    {
        ip_packet bounded = packet;
        bounded.payload = in.first(length);
        if (!transport_checksum_ok(bounded, ip_protocol::udp))
        {
            return std::unexpected(packet_error::bad_checksum);
        }
    }
    return udp_datagram{be16(in, 0), be16(in, 2), in.subspan(8, length - 8)};
}

std::expected<icmp_message, packet_error> parse_icmp(const ip_packet& packet)
{
    const auto in = packet.payload;
    if (in.size() < 4)
    {
        return std::unexpected(packet_error::truncated);
    }
    const bool ok = packet.version == ip_version::v4 ? checksum_fold(checksum_partial(in)) == 0
                                                     : transport_checksum_ok(packet, ip_protocol::icmpv6);
    if (!ok)
    {
        return std::unexpected(packet_error::bad_checksum);
    }
    return icmp_message{u8(in, 0), u8(in, 1), in.subspan(4)};
}

void build_tcp(std::vector<std::byte>& out, const endpoint& source, const endpoint& destination,
               const tcp_header& header, std::span<const std::byte> payload, std::uint8_t hop_limit)
{
    std::size_t options_size = 0;
    if (header.mss)
    {
        options_size += 4;
    }
    if (header.window_scale)
    {
        options_size += 4; // NOP + WS(3)
    }
    if (header.sack_permitted)
    {
        options_size += 4; // NOP NOP + SACK-permitted(2)
    }
    const std::size_t tcp_size = 20 + options_size + payload.size();
    out.reserve(ip_header_size(source.address.version) + tcp_size);
    const std::size_t offset = write_ip_header(out, source.address, destination.address, ip_protocol::tcp, tcp_size,
                                               hop_limit);
    put16(out, source.port);
    put16(out, destination.port);
    put32(out, header.seq);
    put32(out, header.ack);
    put8(out, static_cast<std::uint8_t>((20 + options_size) / 4 << 4));
    put8(out, header.flags);
    put16(out, header.window);
    put16(out, 0); // checksum
    put16(out, 0); // urgent pointer
    if (header.mss)
    {
        put8(out, 2);
        put8(out, 4);
        put16(out, *header.mss);
    }
    if (header.window_scale)
    {
        put8(out, 1);
        put8(out, 3);
        put8(out, 3);
        put8(out, *header.window_scale);
    }
    if (header.sack_permitted)
    {
        put8(out, 1);
        put8(out, 1);
        put8(out, 4);
        put8(out, 2);
    }
    out.insert(out.end(), payload.begin(), payload.end());
    std::uint32_t sum = pseudo_header_sum(source.address, destination.address, ip_protocol::tcp,
                                          static_cast<std::uint32_t>(tcp_size));
    sum = checksum_partial(std::span(out).subspan(offset), sum);
    store16(out, offset + 16, checksum_fold(sum));
}

void build_udp(std::vector<std::byte>& out, const endpoint& source, const endpoint& destination,
               std::span<const std::byte> payload, std::uint8_t hop_limit)
{
    const std::size_t udp_size = 8 + payload.size();
    out.reserve(ip_header_size(source.address.version) + udp_size);
    const std::size_t offset = write_ip_header(out, source.address, destination.address, ip_protocol::udp, udp_size,
                                               hop_limit);
    put16(out, source.port);
    put16(out, destination.port);
    put16(out, static_cast<std::uint16_t>(udp_size));
    put16(out, 0);
    out.insert(out.end(), payload.begin(), payload.end());
    std::uint32_t sum = pseudo_header_sum(source.address, destination.address, ip_protocol::udp,
                                          static_cast<std::uint32_t>(udp_size));
    sum = checksum_partial(std::span(out).subspan(offset), sum);
    std::uint16_t checksum = checksum_fold(sum);
    store16(out, offset + 6, checksum == 0 ? 0xffff : checksum); // zero means "no checksum"
}

void build_icmp(std::vector<std::byte>& out, const ip_address& source, const ip_address& destination,
                std::uint8_t type, std::uint8_t code, std::span<const std::byte> body, std::uint8_t hop_limit)
{
    const bool v6 = source.version == ip_version::v6;
    const std::size_t icmp_size = 4 + body.size();
    const std::size_t offset = write_ip_header(out, source, destination, v6 ? ip_protocol::icmpv6 : ip_protocol::icmp,
                                               icmp_size, hop_limit);
    put8(out, type);
    put8(out, code);
    put16(out, 0);
    out.insert(out.end(), body.begin(), body.end());
    std::uint32_t sum =
        v6 ? pseudo_header_sum(source, destination, ip_protocol::icmpv6, static_cast<std::uint32_t>(icmp_size)) : 0;
    sum = checksum_partial(std::span(out).subspan(offset), sum);
    store16(out, offset + 2, checksum_fold(sum));
}
} // namespace tau::tun
