#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest/doctest.h>

#include <tau/proxy/address.hpp>
#include <tau/proxy/uuid.hpp>

#include <vector>

using namespace tau::proxy;

namespace
{
std::vector<std::byte> bytes(std::initializer_list<int> values)
{
    std::vector<std::byte> out;
    for (int v : values)
    {
        out.push_back(static_cast<std::byte>(v));
    }
    return out;
}
} // namespace

TEST_CASE("parse and format destinations")
{
    auto v4 = parse_destination("1.2.3.4:443");
    REQUIRE(v4);
    CHECK(std::holds_alternative<ipv4_address>(v4->host));
    CHECK(v4->port == 443);
    CHECK(v4->to_string() == "1.2.3.4:443");

    auto v6 = parse_destination("[2001:db8:0:0:1:0:0:1]:8443");
    REQUIRE(v6);
    CHECK(v6->to_string() == "[2001:db8::1:0:0:1]:8443");

    auto mapped = parse_destination("[::ffff:192.0.2.1]:53");
    REQUIRE(mapped);
    CHECK(format_host(mapped->host) == "::ffff:192.0.2.1");

    auto domain = parse_destination("example.com:80");
    REQUIRE(domain);
    CHECK(domain->is_domain());
    CHECK(domain->to_string() == "example.com:80");

    auto bare = parse_destination("::1");
    REQUIRE(bare);
    CHECK(std::holds_alternative<ipv6_address>(bare->host));
    CHECK(bare->port == 0);

    CHECK_FALSE(parse_destination(""));
    CHECK_FALSE(parse_destination("example.com:"));
    CHECK_FALSE(parse_destination("example.com:70000"));
    CHECK_FALSE(parse_destination("[::1"));
    CHECK_FALSE(parse_destination("[nope]:1"));
    // Leading zeros are not an IPv4 literal; the text stays a domain.
    auto octal = parse_destination("010.0.0.1:1");
    REQUIRE(octal);
    CHECK(octal->is_domain());
}

TEST_CASE("SOCKS-style address codec round trips")
{
    for (const auto* text : {"1.2.3.4:443", "[2001:db8::1]:53", "example.com:8080"})
    {
        const auto value = *parse_destination(text);
        std::vector<std::byte> wire;
        encode_destination(wire, value, socks_address_codes);
        const auto decoded = decode_destination(wire, socks_address_codes);
        REQUIRE(decoded);
        CHECK(decoded->destination == value);
        CHECK(decoded->consumed == wire.size());
    }
}

TEST_CASE("VLESS order puts the port first and uses 1/2/3 codes")
{
    const auto value = *parse_destination("example.com:443");
    std::vector<std::byte> wire;
    encode_destination(wire, value, vless_address_codes, port_position::before_address);
    CHECK(wire == bytes({0x01, 0xbb, 0x02, 11, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'c', 'o', 'm'}));
    const auto decoded = decode_destination(wire, vless_address_codes, port_position::before_address);
    REQUIRE(decoded);
    CHECK(decoded->destination == value);
}

TEST_CASE("decoder reports incomplete and malformed input")
{
    const auto wire = bytes({0x01, 10, 0, 0, 1, 0x00, 0x50, 0xff});
    for (std::size_t size = 0; size < 7; ++size)
    {
        const auto partial = decode_destination(std::span(wire).first(size), socks_address_codes);
        REQUIRE_FALSE(partial);
        CHECK(partial.error() == decode_error::need_more);
    }
    const auto full = decode_destination(wire, socks_address_codes);
    REQUIRE(full);
    CHECK(full->consumed == 7);
    CHECK(full->destination.to_string() == "10.0.0.1:80");

    CHECK(decode_destination(bytes({0x09, 1}), socks_address_codes).error() == decode_error::unknown_type);
    CHECK(decode_destination(bytes({0x03, 0, 0, 80}), socks_address_codes).error() == decode_error::invalid_domain);
    CHECK(decode_destination(bytes({0x03, 2, 'a', 0, 0, 80}), socks_address_codes).error() ==
          decode_error::invalid_domain);
}

TEST_CASE("uuid parse and format")
{
    const auto id = uuid::parse("B831381D-6324-4D53-AD4F-8CDA48B30811");
    REQUIRE(id);
    CHECK(id->to_string() == "b831381d-6324-4d53-ad4f-8cda48b30811");
    CHECK(uuid::parse("b831381d63244d53ad4f8cda48b30811") == id);
    CHECK_FALSE(uuid::parse("b831381d-6324-4d53-ad4f-8cda48b3081"));
    CHECK_FALSE(uuid::parse("b831381d_6324-4d53-ad4f-8cda48b30811"));
    CHECK_FALSE(uuid::parse("g831381d-6324-4d53-ad4f-8cda48b30811"));
}
