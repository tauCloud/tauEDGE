#include <doctest/doctest.h>

#include <tau/tun/packet.hpp>

#include <cstring>
#include <string_view>
#include <vector>

using namespace tau::tun;
using namespace std::string_view_literals;

namespace
{
std::vector<std::byte> hex(std::string_view text)
{
    std::vector<std::byte> out;
    auto nibble = [](char c) { return c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10; };
    for (std::size_t i = 0; i + 1 < text.size();)
    {
        if (text[i] == ' ')
        {
            ++i;
            continue;
        }
        out.push_back(static_cast<std::byte>(nibble(text[i]) << 4 | nibble(text[i + 1])));
        i += 2;
    }
    return out;
}

std::span<const std::byte> bytes_of(std::string_view text)
{
    return std::as_bytes(std::span(text.data(), text.size()));
}

const endpoint client{*ip_address::parse("10.0.0.2"), 40000};
const endpoint server{*ip_address::parse("93.184.216.34"), 443};
const endpoint client6{*ip_address::parse("fd00::2"), 40000};
const endpoint server6{*ip_address::parse("2001:db8::1"), 443};
} // namespace

TEST_CASE("addresses")
{
    CHECK(ip_address::parse("192.168.0.1")->to_string() == "192.168.0.1");
    CHECK(ip_address::parse("2001:db8:0:0:0:0:0:1")->to_string() == "2001:db8::1");
    CHECK(ip_address::parse("::ffff:10.0.0.1")->to_string() == "::ffff:10.0.0.1");
    CHECK_FALSE(ip_address::parse("1.2.3"));
    CHECK_FALSE(ip_address::parse("1:2:3:4:5:6:7:8:9"));
    CHECK(endpoint{*ip_address::parse("::1"), 53}.to_string() == "[::1]:53");
    CHECK(endpoint_hash{}(client) != endpoint_hash{}(server));
}

TEST_CASE("IPv4 header checksum known answer")
{
    // The classic example header: 192.168.0.1 -> 192.168.0.199, UDP, checksum 0xb861.
    auto header = hex("4500 0073 0000 4000 4011 0000 c0a8 0001 c0a8 00c7");
    CHECK(checksum_fold(checksum_partial(header)) == 0xb861);
}

TEST_CASE("TCP build and parse round trip with options, IPv4 and IPv6")
{
    for (const auto& [from, to] : {std::pair{client, server}, std::pair{client6, server6}})
    {
        std::vector<std::byte> packet;
        tcp_header header;
        header.seq = 0x01020304;
        header.ack = 0xa0b0c0d0;
        header.flags = tcp_flag::syn | tcp_flag::ack;
        header.window = 65535;
        header.mss = 1460;
        header.window_scale = 7;
        header.sack_permitted = true;
        build_tcp(packet, from, to, header, bytes_of("hello"));
        auto ip = parse_ip(packet);
        REQUIRE(ip);
        CHECK(ip->source == from.address);
        CHECK(ip->destination == to.address);
        CHECK(ip->protocol == ip_protocol::tcp);
        CHECK_FALSE(ip->fragment);
        auto tcp = parse_tcp(*ip);
        REQUIRE(tcp);
        CHECK(tcp->source_port == from.port);
        CHECK(tcp->destination_port == to.port);
        CHECK(tcp->seq == 0x01020304);
        CHECK(tcp->ack == 0xa0b0c0d0);
        CHECK(tcp->has(tcp_flag::syn));
        CHECK(tcp->has(tcp_flag::ack));
        CHECK(tcp->options.mss == 1460);
        CHECK(tcp->options.window_scale == 7);
        CHECK(tcp->options.sack_permitted);
        CHECK(tcp->sequence_length() == 6);
        CHECK(std::string_view(reinterpret_cast<const char*>(tcp->payload.data()), tcp->payload.size()) == "hello");

        packet.back() ^= std::byte{1};
        auto corrupt = parse_ip(packet);
        REQUIRE(corrupt);
        CHECK(parse_tcp(*corrupt).error() == packet_error::bad_checksum);
    }
}

TEST_CASE("UDP and ICMP round trips")
{
    std::vector<std::byte> packet;
    build_udp(packet, client6, server6, bytes_of("dns?"));
    auto ip = parse_ip(packet);
    REQUIRE(ip);
    auto udp = parse_udp(*ip);
    REQUIRE(udp);
    CHECK(udp->source_port == 40000);
    CHECK(udp->payload.size() == 4);

    build_icmp(packet, client.address, server.address, 8, 0, bytes_of("\x12\x34\x00\x01ping"sv));
    ip = parse_ip(packet);
    REQUIRE(ip);
    auto icmp = parse_icmp(*ip);
    REQUIRE(icmp);
    CHECK(icmp->type == 8);
    CHECK(icmp->body.size() == 8);

    build_icmp(packet, client6.address, server6.address, 128, 0, bytes_of("\x12\x34\x00\x01"sv));
    ip = parse_ip(packet);
    REQUIRE(ip);
    CHECK(ip->protocol == ip_protocol::icmpv6);
    CHECK(parse_icmp(*ip));
}

TEST_CASE("IPv4 zero UDP checksum is accepted, link padding is ignored")
{
    std::vector<std::byte> packet;
    build_udp(packet, client, server, bytes_of("x"));
    packet[20 + 6] = std::byte{0};
    packet[20 + 7] = std::byte{0};
    packet.push_back(std::byte{0xee}); // trailing padding beyond the IPv4 total length
    auto ip = parse_ip(packet);
    REQUIRE(ip);
    CHECK(ip->payload.size() == 9);
    CHECK(parse_udp(*ip));
}

TEST_CASE("malformed packets")
{
    CHECK(parse_ip({}).error() == packet_error::truncated);
    CHECK(parse_ip(hex("7000")).error() == packet_error::bad_version);
    std::vector<std::byte> packet;
    build_udp(packet, client, server, bytes_of("abc"));
    CHECK(parse_ip(std::span(packet).first(25)).error() == packet_error::truncated);
    auto bad_header = packet;
    bad_header[10] ^= std::byte{0xff};
    CHECK(parse_ip(bad_header).error() == packet_error::bad_checksum);
    auto fragment = packet;
    fragment[6] = std::byte{0x20}; // MF set; fix the header checksum
    fragment[10] = fragment[11] = std::byte{0};
    const auto sum = checksum_fold(checksum_partial(std::span(fragment).first(20)));
    fragment[10] = static_cast<std::byte>(sum >> 8);
    fragment[11] = static_cast<std::byte>(sum);
    auto parsed = parse_ip(fragment);
    REQUIRE(parsed);
    CHECK(parsed->fragment);
    CHECK(parsed->more_fragments);
    CHECK(parsed->fragment_offset == 0);
}

TEST_CASE("fragment builders and fragment metadata")
{
    std::vector<std::byte> transport(3000, std::byte{0x5a});
    for (const auto& [from, to] : {std::pair{client, server}, std::pair{client6, server6}})
    {
        std::vector<std::vector<std::byte>> fragments;
        build_fragments(fragments, from.address, to.address, ip_protocol::udp, transport, 0xabcd, 1280);
        REQUIRE(fragments.size() == 3);
        std::size_t covered = 0;
        for (std::size_t i = 0; i < fragments.size(); ++i)
        {
            auto ip = parse_ip(fragments[i]);
            REQUIRE(ip);
            CHECK(ip->fragment);
            CHECK(ip->protocol == ip_protocol::udp);
            CHECK(ip->fragment_id == 0xabcd);
            CHECK(ip->fragment_offset == covered);
            CHECK(ip->more_fragments == (i + 1 < fragments.size()));
            covered += ip->payload.size();
        }
        CHECK(covered == transport.size());
    }
    // An atomic IPv6 fragment (offset 0, no more fragments) is an ordinary packet.
    std::vector<std::vector<std::byte>> single;
    build_fragments(single, client6.address, server6.address, ip_protocol::udp, std::span(transport).first(16), 1,
                    1500);
    REQUIRE(single.size() == 1);
    auto ip = parse_ip(single[0]);
    REQUIRE(ip);
    CHECK_FALSE(ip->fragment);
    CHECK(ip->protocol == ip_protocol::udp);
}

TEST_CASE("IPv6 extension headers are skipped")
{
    std::vector<std::byte> packet;
    build_udp(packet, client6, server6, bytes_of("payload"));
    // Insert an 8-byte hop-by-hop header (next = UDP) after the fixed header.
    std::vector<std::byte> with_ext(packet.begin(), packet.begin() + 40);
    with_ext[6] = std::byte{0};
    const auto payload_length = static_cast<std::uint16_t>(packet.size() - 40 + 8);
    with_ext[4] = static_cast<std::byte>(payload_length >> 8);
    with_ext[5] = static_cast<std::byte>(payload_length);
    for (auto b : hex("1100 0104 0000 0000"))
    {
        with_ext.push_back(b);
    }
    with_ext.insert(with_ext.end(), packet.begin() + 40, packet.end());
    auto ip = parse_ip(with_ext);
    REQUIRE(ip);
    CHECK(ip->protocol == ip_protocol::udp);
    auto udp = parse_udp(*ip);
    REQUIRE(udp);
    CHECK(udp->payload.size() == 7);
}

TEST_CASE("fast checksum matches a byte-wise reference on random data")
{
    const auto reference = [](std::span<const std::byte> data, std::uint32_t sum) {
        std::uint64_t total = sum;
        for (std::size_t i = 0; i + 1 < data.size(); i += 2)
        {
            total += static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(data[i]) << 8 |
                                                std::to_integer<std::uint8_t>(data[i + 1]));
        }
        if (data.size() % 2)
        {
            total += static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(data.back()) << 8);
        }
        while (total >> 16)
        {
            total = (total & 0xffff) + (total >> 16);
        }
        return static_cast<std::uint16_t>(~total);
    };
    std::uint32_t state = 12345;
    std::vector<std::byte> data(70'000);
    for (auto& b : data)
    {
        state = state * 1103515245 + 12345;
        b = static_cast<std::byte>(state >> 16);
    }
    for (std::size_t length : {0, 1, 2, 3, 4, 5, 7, 31, 32, 33, 63, 64, 65, 1499, 1500, 65'535, 70'000})
    {
        for (std::uint32_t seed : {0u, 0x1234u, 0xffffu, 0x1fffeu, 0xfffffffu})
        {
            CAPTURE(length);
            CAPTURE(seed);
            const auto span = std::span<const std::byte>(data).first(length);
            CHECK(checksum_fold(checksum_partial(span, seed)) == reference(span, seed));
        }
    }
    // Chained partial sums over even-length pieces equal one sum over the whole.
    const auto whole = checksum_fold(checksum_partial(std::span(data).first(4000)));
    const auto chained =
        checksum_fold(checksum_partial(std::span(data).subspan(1000, 3000), checksum_partial(std::span(data).first(1000))));
    CHECK(whole == chained);
}
