#include <tau/tun/packet.hpp>

#include <bit>
#include <cassert>
#include <cstring>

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
    // The one's-complement sum is byte-order independent (RFC 1071 2(B)): add native-order 32-bit words into a
    // 64-bit accumulator, fold, and swap the bytes once at the end on little-endian hosts.
    std::uint64_t accumulator = 0;
    const std::byte* p = data.data();
    std::size_t remaining = data.size();
    while (remaining >= 32)
    {
        std::uint32_t words[8];
        std::memcpy(words, p, sizeof(words));
        accumulator += static_cast<std::uint64_t>(words[0]) + words[1] + words[2] + words[3] + words[4] + words[5] +
                       words[6] + words[7];
        p += 32;
        remaining -= 32;
    }
    while (remaining >= 4)
    {
        std::uint32_t word;
        std::memcpy(&word, p, 4);
        accumulator += word;
        p += 4;
        remaining -= 4;
    }
    std::uint32_t tail = 0; // the last 0-3 bytes, zero-padded, in native order
    std::memcpy(&tail, p, remaining);
    accumulator += tail;
    // Fold 64 -> 16 bits in native order.
    accumulator = (accumulator & 0xffffffffu) + (accumulator >> 32);
    accumulator = (accumulator & 0xffffffffu) + (accumulator >> 32);
    std::uint32_t folded = static_cast<std::uint32_t>(accumulator);
    folded = (folded & 0xffff) + (folded >> 16);
    folded = (folded & 0xffff) + (folded >> 16);
    if constexpr (std::endian::native == std::endian::little)
    {
        folded = ((folded & 0xff) << 8) | (folded >> 8);
    }
    std::uint64_t total = static_cast<std::uint64_t>(sum) + folded;
    total = (total & 0xffffffffu) + (total >> 32);
    return static_cast<std::uint32_t>(total);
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
        result.fragment_id = be16(packet, 4);
        result.fragment_offset = (fragment & 0x1fffu) * 8u;
        result.more_fragments = (fragment & 0x2000) != 0;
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
                const std::uint16_t field = be16(rest, 2);
                const std::uint32_t identification = be32(rest, 4);
                next = u8(rest, 0);
                const std::uint32_t offset = field & 0xfff8u;
                const bool more = (field & 1u) != 0;
                rest = rest.subspan(8);
                if (offset == 0 && !more)
                {
                    continue; // atomic fragment (RFC 6946): an ordinary packet
                }
                // The rest is fragment data; further headers live only in the reassembled datagram.
                result.fragment = true;
                result.fragment_id = identification;
                result.fragment_offset = offset;
                result.more_fragments = more;
                break;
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

std::size_t tcp_options_size(const tcp_header& header) noexcept
{
    std::size_t size = 0;
    if (header.mss)
    {
        size += 4;
    }
    if (header.sack_permitted && header.timestamps)
    {
        size += 12; // SACK-permitted and timestamps share the alignment padding
    }
    else
    {
        size += header.sack_permitted ? 4 : 0;
        size += header.timestamps ? 12 : 0;
    }
    if (header.window_scale)
    {
        size += 4;
    }
    if (header.sack_count > 0)
    {
        size += 4 + 8u * header.sack_count;
    }
    return std::min<std::size_t>(size, 40);
}

void build_tcp(std::vector<std::byte>& out, const endpoint& source, const endpoint& destination,
               const tcp_header& header, std::span<const std::byte> payload, std::uint8_t hop_limit)
{
    tcp_header options = header;
    // Keep within the 40-byte option space: drop SACK blocks that do not fit.
    while (options.sack_count > 0 && tcp_options_size(options) > 40)
    {
        --options.sack_count;
    }
    const std::size_t options_size = tcp_options_size(options);
    const std::size_t tcp_size = 20 + options_size + payload.size();
    out.reserve(ip_header_size(source.address.version) + tcp_size);
    const std::size_t offset = write_ip_header(out, source.address, destination.address, ip_protocol::tcp, tcp_size,
                                               hop_limit);
    put16(out, source.port);
    put16(out, destination.port);
    put32(out, options.seq);
    put32(out, options.ack);
    put8(out, static_cast<std::uint8_t>((20 + options_size) / 4 << 4));
    put8(out, options.flags);
    put16(out, options.window);
    put16(out, 0); // checksum
    put16(out, 0); // urgent pointer
    if (options.mss)
    {
        put8(out, 2);
        put8(out, 4);
        put16(out, *options.mss);
    }
    const auto put_timestamps = [&] {
        put8(out, 8);
        put8(out, 10);
        put32(out, options.timestamps->first);
        put32(out, options.timestamps->second);
    };
    if (options.sack_permitted && options.timestamps)
    {
        put8(out, 4);
        put8(out, 2);
        put_timestamps();
    }
    else
    {
        if (options.sack_permitted)
        {
            put8(out, 1);
            put8(out, 1);
            put8(out, 4);
            put8(out, 2);
        }
        if (options.timestamps)
        {
            put8(out, 1);
            put8(out, 1);
            put_timestamps();
        }
    }
    if (options.window_scale)
    {
        put8(out, 1);
        put8(out, 3);
        put8(out, 3);
        put8(out, *options.window_scale);
    }
    if (options.sack_count > 0)
    {
        put8(out, 1);
        put8(out, 1);
        put8(out, 5);
        put8(out, static_cast<std::uint8_t>(2 + 8 * options.sack_count));
        for (std::size_t i = 0; i < options.sack_count; ++i)
        {
            put32(out, options.sack[i].first);
            put32(out, options.sack[i].second);
        }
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
void build_ip(std::vector<std::byte>& out, const ip_address& source, const ip_address& destination,
              std::uint8_t protocol, std::span<const std::byte> payload, std::uint8_t hop_limit)
{
    out.reserve(ip_header_size(source.version) + payload.size());
    write_ip_header(out, source, destination, protocol, payload.size(), hop_limit);
    out.insert(out.end(), payload.begin(), payload.end());
}

void build_fragments(std::vector<std::vector<std::byte>>& out, const ip_address& source,
                     const ip_address& destination, std::uint8_t protocol, std::span<const std::byte> payload,
                     std::uint32_t identification, std::uint16_t mtu, std::uint8_t hop_limit)
{
    const bool v4 = source.version == ip_version::v4;
    const std::size_t overhead = v4 ? 20 : 48; // IPv6 adds the 8-byte Fragment header
    const std::size_t chunk = mtu > overhead + 8 ? ((mtu - overhead) & ~std::size_t{7}) : 8;
    for (std::size_t offset = 0; offset < payload.size() || (offset == 0 && payload.empty()); offset += chunk)
    {
        const std::size_t length = std::min(chunk, payload.size() - offset);
        const bool more = offset + length < payload.size();
        std::vector<std::byte> packet;
        if (v4)
        {
            write_ip_header(packet, source, destination, protocol, length, hop_limit);
            store16(packet, 4, static_cast<std::uint16_t>(identification));
            store16(packet, 6, static_cast<std::uint16_t>((more ? 0x2000 : 0) | (offset / 8)));
            store16(packet, 10, 0);
            store16(packet, 10, checksum_fold(checksum_partial(std::span(packet).first(20))));
        }
        else
        {
            write_ip_header(packet, source, destination, 44, 8 + length, hop_limit);
            put8(packet, protocol);
            put8(packet, 0);
            put16(packet, static_cast<std::uint16_t>(offset | (more ? 1 : 0)));
            put32(packet, identification);
        }
        packet.insert(packet.end(), payload.begin() + static_cast<std::ptrdiff_t>(offset),
                      payload.begin() + static_cast<std::ptrdiff_t>(offset + length));
        out.push_back(std::move(packet));
        if (payload.empty())
        {
            break;
        }
    }
}

} // namespace tau::tun
