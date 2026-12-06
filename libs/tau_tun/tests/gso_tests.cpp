#include <doctest/doctest.h>

#include "gso.hpp"

#include <tau/tun/packet.hpp>

#include <algorithm>
#include <array>
#include <random>

using namespace tau::tun;
using detail::vnet_header;

namespace
{
const endpoint from4{*ip_address::parse("10.0.0.2"), 40000};
const endpoint to4{*ip_address::parse("93.184.216.34"), 443};
const endpoint from6{*ip_address::parse("fd00::2"), 40000};
const endpoint to6{*ip_address::parse("2001:db8::1"), 443};

std::vector<std::byte> random_bytes(std::size_t size, std::uint32_t seed)
{
    std::vector<std::byte> out(size);
    std::mt19937 generator(seed);
    for (auto& b : out)
    {
        b = static_cast<std::byte>(generator());
    }
    return out;
}

tcp_header data_header(std::uint32_t seq, std::uint8_t flags = tcp_flag::ack)
{
    tcp_header header;
    header.seq = seq;
    header.ack = 777;
    header.flags = flags;
    header.window = 512;
    header.timestamps = std::pair{1000u, 2000u};
    return header;
}

std::size_t transport_offset(const std::vector<std::byte>& packet)
{
    auto ip = parse_ip(packet);
    REQUIRE(ip);
    return static_cast<std::size_t>(ip->payload.data() - packet.data());
}

// What the kernel hands over with TSO: a partial checksum (the pseudo-header sum, not inverted) in the field.
void make_partial(std::vector<std::byte>& packet, const endpoint& from, const endpoint& to)
{
    const std::size_t tcp = transport_offset(packet);
    const auto sum = pseudo_header_sum(from.address, to.address, ip_protocol::tcp,
                                       static_cast<std::uint32_t>(packet.size() - tcp));
    const auto value = static_cast<std::uint16_t>(~checksum_fold(sum));
    packet[tcp + 16] = static_cast<std::byte>(value >> 8);
    packet[tcp + 17] = static_cast<std::byte>(value);
}
} // namespace

TEST_CASE("vnet_header round trip")
{
    vnet_header header;
    header.flags = vnet_header::needs_csum;
    header.gso_type = vnet_header::gso_tcpv6;
    header.hdr_len = 72;
    header.gso_size = 1428;
    header.csum_start = 40;
    header.csum_offset = 16;
    std::array<std::byte, vnet_header::size> bytes{};
    header.encode(bytes);
    const auto back = vnet_header::decode(bytes);
    CHECK(back.flags == header.flags);
    CHECK(back.gso_type == header.gso_type);
    CHECK(back.hdr_len == 72);
    CHECK(back.gso_size == 1428);
    CHECK(back.csum_start == 40);
    CHECK(back.csum_offset == 16);
}

TEST_CASE("GSO split: a TSO packet becomes valid MSS-sized segments")
{
    for (const auto& [from, to] : {std::pair{from4, to4}, std::pair{from6, to6}})
    {
        const auto payload = random_bytes(10'000, 1);
        std::vector<std::byte> big;
        build_tcp(big, from, to, data_header(5000, tcp_flag::ack | tcp_flag::psh | tcp_flag::fin | tcp_flag::cwr),
                  payload);
        make_partial(big, from, to);
        vnet_header header;
        header.flags = vnet_header::needs_csum;
        header.gso_type = from.address.version == ip_version::v4 ? vnet_header::gso_tcpv4 : vnet_header::gso_tcpv6;
        header.gso_size = 1448;
        header.csum_start = static_cast<std::uint16_t>(transport_offset(big));
        header.csum_offset = 16;
        std::vector<std::vector<std::byte>> segments;
        REQUIRE(detail::gso_split(header, big, segments));
        REQUIRE(segments.size() == 7);
        std::vector<std::byte> joined;
        for (std::size_t i = 0; i < segments.size(); ++i)
        {
            auto ip = parse_ip(segments[i]);
            REQUIRE(ip);
            auto seg = parse_tcp(*ip); // verifies the checksum
            REQUIRE(seg);
            CHECK(seg->seq == 5000 + 1448 * i);
            CHECK(seg->ack == 777);
            CHECK(seg->options.timestamps == std::pair{1000u, 2000u});
            const bool last = i + 1 == segments.size();
            CHECK(seg->has(tcp_flag::fin) == last);
            CHECK(seg->has(tcp_flag::psh) == last);
            CHECK(seg->has(tcp_flag::cwr) == (i == 0));
            CHECK(seg->payload.size() == (last ? 10'000 - 6 * 1448 : 1448));
            joined.insert(joined.end(), seg->payload.begin(), seg->payload.end());
            if (ip->version == ip_version::v4)
            {
                const auto id = std::to_integer<unsigned>(segments[i][4]) << 8 | std::to_integer<unsigned>(segments[i][5]);
                CHECK(id == i); // build_tcp sends identification 0
            }
        }
        CHECK((joined == payload));
    }

    // Not TCP GSO: refused.
    std::vector<std::byte> udp;
    build_udp(udp, from4, to4, random_bytes(100, 2));
    vnet_header header;
    header.gso_type = vnet_header::gso_tcpv4;
    std::vector<std::vector<std::byte>> segments;
    CHECK_FALSE(detail::gso_split(header, udp, segments));
    header.gso_type = vnet_header::gso_udp_l4;
    CHECK_FALSE(detail::gso_split(header, udp, segments));
}

TEST_CASE("partial checksums are completed in place")
{
    std::vector<std::byte> udp;
    build_udp(udp, from6, to6, random_bytes(333, 3));
    const auto sum = pseudo_header_sum(from6.address, to6.address, ip_protocol::udp, 8 + 333);
    const auto partial = static_cast<std::uint16_t>(~checksum_fold(sum));
    udp[46] = static_cast<std::byte>(partial >> 8);
    udp[47] = static_cast<std::byte>(partial);
    vnet_header header;
    header.flags = vnet_header::needs_csum;
    header.csum_start = 40;
    header.csum_offset = 6;
    REQUIRE(detail::complete_checksum(header, udp));
    auto ip = parse_ip(udp);
    REQUIRE(ip);
    CHECK(parse_udp(*ip));

    header.csum_offset = 2000;
    CHECK_FALSE(detail::complete_checksum(header, udp));
}

TEST_CASE("GSO coalesce: a train of segments merges and splits back unchanged")
{
    for (const auto& [from, to] : {std::pair{from4, to4}, std::pair{from6, to6}})
    {
        std::vector<std::vector<std::byte>> originals;
        std::uint32_t seq = 100;
        for (int i = 0; i < 9; ++i)
        {
            const bool last = i == 8;
            auto data = random_bytes(last ? 700 : 1400, 10 + i);
            auto& packet = originals.emplace_back();
            build_tcp(packet, from, to, data_header(seq, last ? tcp_flag::ack | tcp_flag::psh : tcp_flag::ack), data);
            seq += static_cast<std::uint32_t>(data.size());
        }
        std::vector<std::span<const std::byte>> views(originals.begin(), originals.end());
        std::vector<std::byte> merged;
        REQUIRE(detail::gso_coalesce(views, merged) == 9);
        const auto header = vnet_header::decode(merged);
        CHECK(header.gso_size == 1400);
        CHECK(header.flags == vnet_header::needs_csum);
        const auto packet = std::span<const std::byte>(merged).subspan(vnet_header::size);

        // As a plain packet with its checksum completed, it is one valid TCP segment.
        std::vector<std::byte> whole(packet.begin(), packet.end());
        REQUIRE(detail::complete_checksum(header, whole));
        auto ip = parse_ip(whole);
        REQUIRE(ip);
        auto seg = parse_tcp(*ip);
        REQUIRE(seg);
        CHECK(seg->payload.size() == 8 * 1400 + 700);
        CHECK(seg->has(tcp_flag::psh));

        // Segmented again (as the kernel does), each piece matches the original.
        std::vector<std::vector<std::byte>> segments;
        REQUIRE(detail::gso_split(header, packet, segments));
        REQUIRE(segments.size() == originals.size());
        for (std::size_t i = 0; i < segments.size(); ++i)
        {
            auto a = parse_ip(segments[i]);
            auto b = parse_ip(originals[i]);
            REQUIRE(a);
            REQUIRE(b);
            auto sa = parse_tcp(*a);
            auto sb = parse_tcp(*b);
            REQUIRE(sa);
            REQUIRE(sb);
            CHECK(sa->seq == sb->seq);
            CHECK(sa->flags == sb->flags);
            CHECK(sa->window == sb->window);
            CHECK(std::ranges::equal(sa->payload, sb->payload));
        }
    }
}

TEST_CASE("GSO coalesce stops where segments differ")
{
    std::vector<std::vector<std::byte>> packets;
    const auto add = [&](const endpoint& from, std::uint32_t seq, std::size_t size, std::uint8_t flags = tcp_flag::ack,
                         std::uint32_t ack = 777) {
        auto header = data_header(seq, flags);
        header.ack = ack;
        build_tcp(packets.emplace_back(), from, to4, header, random_bytes(size, seq));
    };
    const auto count = [&] {
        std::vector<std::span<const std::byte>> views(packets.begin(), packets.end());
        std::vector<std::byte> out;
        return detail::gso_coalesce(views, out);
    };
    add(from4, 0, 1000);
    CHECK(count() == 1); // alone
    add(from4, 1000, 1000);
    add(from4, 2000, 1000);
    CHECK(count() == 3);
    add(from4, 3500, 1000); // a gap
    CHECK(count() == 3);
    packets.pop_back();
    add({from4.address, 40001}, 3000, 1000); // another connection
    CHECK(count() == 3);
    packets.pop_back();
    add(from4, 3000, 1000, tcp_flag::ack, 778); // another ACK number
    CHECK(count() == 3);
    packets.pop_back();
    add(from4, 3000, 1001); // larger than the first
    CHECK(count() == 3);
    packets.pop_back();
    add(from4, 3000, 1000, tcp_flag::ack | tcp_flag::fin);
    CHECK(count() == 3);
    packets.pop_back();
    add(from4, 3000, 500); // short: ends the train
    add(from4, 3500, 1000);
    CHECK(count() == 4);

    // A train that starts with PSH or carries no payload does not merge; the size limit holds.
    packets.clear();
    add(from4, 0, 1000, tcp_flag::ack | tcp_flag::psh);
    add(from4, 1000, 1000);
    CHECK(count() == 1);
    packets.clear();
    for (std::uint32_t i = 0; i < 80; ++i)
    {
        add(from4, i * 1000, 1000);
    }
    std::vector<std::span<const std::byte>> views(packets.begin(), packets.end());
    std::vector<std::byte> out;
    const auto merged = detail::gso_coalesce(views, out);
    CHECK(merged < 80);
    CHECK(out.size() - vnet_header::size <= 65535);
}

TEST_CASE("UDP GSO: datagrams merge, and split back unchanged")
{
    for (const auto& [from, to] : {std::pair{from4, to4}, std::pair{from6, to6}})
    {
        std::vector<std::vector<std::byte>> originals;
        for (int i = 0; i < 12; ++i)
        {
            build_udp(originals.emplace_back(), from, to, random_bytes(i == 11 ? 300 : 1200, 40 + i));
        }
        std::vector<std::span<const std::byte>> views(originals.begin(), originals.end());
        std::vector<std::byte> merged;
        REQUIRE(detail::gso_coalesce(views, merged) == 12);
        const auto header = vnet_header::decode(merged);
        CHECK(header.gso_type == vnet_header::gso_udp_l4);
        CHECK(header.gso_size == 1200);
        CHECK(header.csum_offset == 6);
        const auto packet = std::span<const std::byte>(merged).subspan(vnet_header::size);

        // With the checksum completed it is one valid UDP datagram carrying everything.
        std::vector<std::byte> whole(packet.begin(), packet.end());
        REQUIRE(detail::complete_checksum(header, whole));
        auto ip = parse_ip(whole);
        REQUIRE(ip);
        auto udp = parse_udp(*ip);
        REQUIRE(udp);
        CHECK(udp->payload.size() == 11 * 1200 + 300);

        std::vector<std::vector<std::byte>> datagrams;
        REQUIRE(detail::gso_split(header, packet, datagrams));
        REQUIRE(datagrams.size() == originals.size());
        for (std::size_t i = 0; i < datagrams.size(); ++i)
        {
            auto a = parse_ip(datagrams[i]);
            auto b = parse_ip(originals[i]);
            REQUIRE(a);
            REQUIRE(b);
            auto da = parse_udp(*a); // verifies the checksum
            auto db = parse_udp(*b);
            REQUIRE(da);
            REQUIRE(db);
            CHECK(da->source_port == db->source_port);
            CHECK(std::ranges::equal(da->payload, db->payload));
        }

        // Without kernel support for UDP segmentation nothing merges.
        CHECK(detail::gso_coalesce(views, merged, 65535, false) == 1);
    }
}

TEST_CASE("UDP GSO coalesce stops at another flow, a larger datagram or the segment limit")
{
    std::vector<std::vector<std::byte>> packets;
    const auto add = [&](const endpoint& from, std::size_t size) {
        build_udp(packets.emplace_back(), from, to4, random_bytes(size, static_cast<std::uint32_t>(packets.size())));
    };
    const auto count = [&] {
        std::vector<std::span<const std::byte>> views(packets.begin(), packets.end());
        std::vector<std::byte> out;
        return detail::gso_coalesce(views, out);
    };
    add(from4, 500);
    add(from4, 500);
    add({from4.address, 40001}, 500);
    CHECK(count() == 2);
    packets.pop_back();
    add(from4, 501);
    CHECK(count() == 2);
    packets.clear();
    for (int i = 0; i < 100; ++i)
    {
        add(from4, 100);
    }
    CHECK(count() == detail::max_udp_segments);
    // A TCP segment after UDP datagrams is a different train.
    packets.resize(2);
    tcp_header header;
    header.flags = tcp_flag::ack;
    build_tcp(packets.emplace_back(), from4, to4, header, random_bytes(100, 1));
    CHECK(count() == 2);
}
