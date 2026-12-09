// Wire-format tests for AnyTLS: byte vectors derived from anytls-go docs/protocol.md and the reference
// implementations (anytls-go proxy/session, proxy/padding; sagernet/sing-anytls; sagernet/sing common/uot).

#include <algorithm>
#include <cstdint>
#include <initializer_list>
#include <random>
#include <stdexcept>
#include <string>
#include <vector>

#include <doctest/doctest.h>
#include <tau/proxy/anytls/padding.hpp>
#include <tau/proxy/anytls/protocol.hpp>
#include <tau/proxy/anytls/uot.hpp>

using namespace tau::proxy;
using namespace tau::proxy::anytls;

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

std::vector<std::byte> text(std::string_view value)
{
    const auto view = std::as_bytes(std::span(value));
    return {view.begin(), view.end()};
}

std::vector<std::byte> concat(std::initializer_list<std::vector<std::byte>> parts)
{
    std::vector<std::byte> out;
    for (const auto& part : parts)
    {
        out.insert(out.end(), part.begin(), part.end());
    }
    return out;
}

std::vector<std::byte> hex(std::string_view digits)
{
    std::vector<std::byte> out;
    for (std::size_t i = 0; i + 1 < digits.size(); i += 2)
    {
        out.push_back(static_cast<std::byte>(std::stoi(std::string(digits.substr(i, 2)), nullptr, 16)));
    }
    return out;
}
} // namespace

TEST_CASE("anytls: frame header codec")
{
    std::vector<std::byte> header(frame_header_size);
    encode_frame_header(header, command::psh, 0x01020304, 0x0506);
    CHECK(header == bytes({0x02, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06}));

    const auto decoded = decode_frame_header(bytes({0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xff}));
    REQUIRE(decoded);
    CHECK(decoded->command == 10);
    CHECK(decoded->stream_id == 0);
    CHECK(decoded->length == 3);
    CHECK_FALSE(decode_frame_header(bytes({0x02, 0x00, 0x00, 0x00, 0x01, 0x00})));

    // cmdServerSettings "v=2" as a v2 server answers cmdSettings.
    std::vector<std::byte> frame;
    append_frame(frame, command::server_settings, 0, text("v=2"));
    CHECK(frame == bytes({0x0a, 0, 0, 0, 0, 0x00, 0x03, 'v', '=', '2'}));
    // cmdFIN for stream 7 carries no data.
    frame.clear();
    append_frame(frame, command::fin, 7, {});
    CHECK(frame == bytes({0x03, 0, 0, 0, 7, 0, 0}));
    // Command numbers from the specification.
    CHECK(static_cast<int>(command::waste) == 0);
    CHECK(static_cast<int>(command::update_padding_scheme) == 6);
    CHECK(static_cast<int>(command::synack) == 7);
    CHECK(static_cast<int>(command::heart_request) == 8);
    CHECK(static_cast<int>(command::heart_response) == 9);

    std::vector<std::byte> too_big(max_frame_data + 1);
    CHECK_THROWS_AS(append_frame(frame, command::psh, 1, too_big), std::length_error);
}

TEST_CASE("anytls: authentication request")
{
    const auto hash = hash_password("password");
    CHECK(
        std::vector<std::byte>(hash.begin(), hash.end())
        == hex("5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8")
    );

    // The default scheme's packet 0 is "30-30": sha256(password), 00 1e, 30 zero bytes; 64 bytes in all.
    std::vector<std::byte> request;
    encode_auth_request(request, hash, padding_scheme::standard().handshake_padding());
    REQUIRE(request.size() == 64);
    CHECK(
        std::vector<std::byte>(request.begin(), request.begin() + 32)
        == std::vector<std::byte>(hash.begin(), hash.end())
    );
    CHECK(request[32] == std::byte{0x00});
    CHECK(request[33] == std::byte{0x1e});
    CHECK(std::all_of(request.begin() + 34, request.end(), [](std::byte b) { return b == std::byte{0}; }));

    const auto decoded = decode_auth_request(request);
    REQUIRE(decoded);
    CHECK(decoded->password_hash == hash);
    CHECK(decoded->padding_length == 30);
    CHECK(decoded->consumed == 64);
    for (std::size_t size = 0; size < request.size(); ++size)
    {
        CHECK_FALSE(decode_auth_request(std::span(request).first(size)));
    }
}

TEST_CASE("anytls: settings")
{
    const settings client_settings{
        {"v", "2"},
        {"client", "anytls/0.0.1"},
        {"padding-md5", "75cff2ad89aadf5e257059ee571ebe11"},
    };
    CHECK(encode_settings(client_settings) == "client=anytls/0.0.1\npadding-md5=75cff2ad89aadf5e257059ee571ebe11\nv=2");
    CHECK(parse_settings(text(encode_settings(client_settings))) == client_settings);

    const auto parsed = parse_settings(text("v=2\nbroken\nkey=a=b\n=empty\nv=3"));
    CHECK(parsed.size() == 3);
    CHECK(parsed.at("v") == "3");
    CHECK(parsed.at("key") == "a=b");
    CHECK(parsed.at("") == "empty");
    CHECK(parse_settings({}).empty());

    CHECK(parse_go_int("2") == 2);
    CHECK(parse_go_int("+5") == 5);
    CHECK(parse_go_int("-3") == -3);
    CHECK(parse_go_int("007") == 7);
    CHECK(parse_go_int("9223372036854775807") == INT64_MAX);
    CHECK(parse_go_int("-9223372036854775808") == INT64_MIN);
    CHECK_FALSE(parse_go_int("9223372036854775808"));
    CHECK_FALSE(parse_go_int("99999999999999999999999"));
    CHECK_FALSE(parse_go_int(""));
    CHECK_FALSE(parse_go_int("-"));
    CHECK_FALSE(parse_go_int(" 1"));
    CHECK_FALSE(parse_go_int("1a"));
}

TEST_CASE("anytls: default padding scheme")
{
    const auto& scheme = padding_scheme::standard();
    CHECK(scheme.raw() == default_padding_scheme);
    CHECK(scheme.raw().size() == 137);
    CHECK(scheme.md5() == "75cff2ad89aadf5e257059ee571ebe11");
    CHECK(scheme.stop() == 8);
    using record = padding_scheme::record;
    CHECK(scheme.records(0) == std::vector<record>{{false, 30, 30}});
    CHECK(scheme.records(1) == std::vector<record>{{false, 100, 400}});
    CHECK(
        scheme.records(2)
        == std::vector<record>{
            {false, 400, 500},
            {true, 0, 0},
            {false, 500, 1000},
            {true, 0, 0},
            {false, 500, 1000},
            {true, 0, 0},
            {false, 500, 1000},
            {true, 0, 0},
            {false, 500, 1000}
        }
    );
    CHECK(scheme.records(3) == std::vector<record>{{false, 9, 9}, {false, 500, 1000}});
    CHECK(scheme.records(7) == std::vector<record>{{false, 500, 1000}});
    CHECK(scheme.records(8).empty());
    CHECK(scheme.handshake_padding() == 30);

    for (int round = 0; round < 50; ++round)
    {
        const auto sizes = scheme.record_sizes(2);
        REQUIRE(sizes.size() == 9);
        CHECK(sizes[0] >= 400);
        CHECK(sizes[0] < 500);
        for (std::size_t i = 1; i < sizes.size(); i += 2)
        {
            CHECK(sizes[i] == padding_scheme::check_mark);
            CHECK(sizes[i + 1] >= 500);
            CHECK(sizes[i + 1] < 1000);
        }
        CHECK(scheme.record_sizes(3)[0] == 9);
    }
}

TEST_CASE("anytls: padding scheme parser edge cases")
{
    // A negative stop wraps to a huge uint32 (sing-anytls casts without checking): padding never stops.
    const auto scheme = padding_scheme::parse("stop=-1\n01=5-5\n1=10-5,x,0-3,4-2000000,c,7\n2=abc\n4294967296=1-2");
    REQUIRE(scheme);
    CHECK(scheme->stop() == 0xffffffffu);
    using record = padding_scheme::record;
    // "10-5" is swapped, "x" and "7" have no dash, "0-3" has a non-positive minimum, "4-2000000" exceeds 1 MiB.
    CHECK(scheme->records(1) == std::vector<record>{{false, 5, 10}, {true, 0, 0}});
    // Keys that are not canonical uint32 decimals ("01", "4294967296") are ignored; "2" lists nothing usable.
    CHECK(scheme->records(2).empty());
    CHECK(scheme->records(0).empty());
    CHECK(scheme->handshake_padding() == 0);
    CHECK(scheme->raw() == "stop=-1\n01=5-5\n1=10-5,x,0-3,4-2000000,c,7\n2=abc\n4294967296=1-2");

    const auto big = padding_scheme::parse("stop=2\n0=70000-70000");
    REQUIRE(big);
    CHECK(big->handshake_padding() == 0xffff);
    const auto check_first = padding_scheme::parse("stop=2\n0=c,5-5");
    REQUIRE(check_first);
    CHECK(check_first->handshake_padding() == 0);

    CHECK_FALSE(padding_scheme::parse(""));
    CHECK_FALSE(padding_scheme::parse("no lines with equals"));
    CHECK_FALSE(padding_scheme::parse("0=1-2"));
    CHECK_FALSE(padding_scheme::parse("stop=eight\n0=1-2"));
    CHECK(padding_scheme::parse("stop=+3")->stop() == 3);
    // The MD5 covers the raw text exactly; a trailing newline changes it.
    CHECK(padding_scheme::parse(std::string(default_padding_scheme) + "\n")->md5() != padding_scheme::standard().md5());
}

TEST_CASE("anytls: stream destination and the UoT magic address")
{
    // The first PSH of a UDP-over-TCP stream carries the SOCKS form of sp.v2.udp-over-tcp.arpa:0.
    std::vector<std::byte> wire;
    encode_destination(wire, destination{std::string(uot_magic_address), 0}, socks_address_codes);
    CHECK(wire == concat({bytes({0x03, 23}), text("sp.v2.udp-over-tcp.arpa"), bytes({0x00, 0x00})}));
}

TEST_CASE("anytls: UDP-over-TCP v2 request")
{
    std::vector<std::byte> wire;
    uot::encode_request(wire, {false, *parse_destination("example.com:53")});
    CHECK(wire == concat({bytes({0x00, 0x03, 11}), text("example.com"), bytes({0x00, 0x35})}));
    auto decoded = uot::decode_request(wire);
    REQUIRE(decoded);
    CHECK_FALSE(decoded->request.is_connect);
    CHECK(decoded->request.destination.to_string() == "example.com:53");
    CHECK(decoded->consumed == wire.size());
    for (std::size_t size = 0; size < wire.size(); ++size)
    {
        CHECK(uot::decode_request(std::span(wire).first(size)).error() == decode_error::need_more);
    }

    wire.clear();
    uot::encode_request(wire, {true, *parse_destination("1.2.3.4:80")});
    CHECK(wire == bytes({0x01, 0x01, 1, 2, 3, 4, 0x00, 0x50}));
    decoded = uot::decode_request(wire);
    REQUIRE(decoded);
    CHECK(decoded->request.is_connect);

    CHECK(uot::decode_request(bytes({0x02, 0x01, 1, 2, 3, 4, 0, 80})).error() == decode_error::unknown_type);
    CHECK(uot::decode_request(bytes({0x00, 0x09})).error() == decode_error::unknown_type);
}

TEST_CASE("anytls: UDP-over-TCP v2 packets")
{
    std::vector<std::byte> wire;
    uot::encode_packet_header(wire, false, *parse_destination("8.8.8.8:53"), 3);
    CHECK(wire == bytes({0x00, 8, 8, 8, 8, 0x00, 0x35, 0x00, 0x03}));
    auto header = uot::decode_packet_header(wire, false);
    REQUIRE(header);
    CHECK(header->peer.to_string() == "8.8.8.8:53");
    CHECK(header->length == 3);
    CHECK(header->consumed == wire.size());

    wire.clear();
    uot::encode_packet_header(wire, false, *parse_destination("[2001:db8::1]:443"), 0x0102);
    CHECK(wire == concat({bytes({0x01}), hex("20010db8000000000000000000000001"), bytes({0x01, 0xbb, 0x01, 0x02})}));
    CHECK(uot::decode_packet_header(wire, false)->peer.to_string() == "[2001:db8::1]:443");

    wire.clear();
    uot::encode_packet_header(wire, false, *parse_destination("dns.google:853"), 5);
    CHECK(wire == concat({bytes({0x02, 10}), text("dns.google"), bytes({0x03, 0x55, 0x00, 0x05})}));

    wire.clear();
    uot::encode_packet_header(wire, true, *parse_destination("8.8.8.8:53"), 0xffff);
    CHECK(wire == bytes({0xff, 0xff}));
    header = uot::decode_packet_header(wire, true);
    REQUIRE(header);
    CHECK(header->length == 0xffff);
    CHECK(header->consumed == 2);

    CHECK(
        uot::decode_packet_header(bytes({0x03, 1, 2, 3, 4, 0, 1, 0, 1}), false).error() == decode_error::unknown_type
    );
    CHECK(uot::decode_packet_header(bytes({0x00, 1, 2, 3, 4, 0, 1, 0}), false).error() == decode_error::need_more);
    CHECK(uot::decode_packet_header(bytes({0x00}), true).error() == decode_error::need_more);
}

TEST_CASE("anytls: parsers survive random and truncated input")
{
    std::mt19937 random(424242);
    for (int round = 0; round < 2000; ++round)
    {
        std::vector<std::byte> input(random() % 300);
        for (auto& b : input)
        {
            b = static_cast<std::byte>(random());
        }
        (void)decode_frame_header(input);
        (void)decode_auth_request(input);
        (void)parse_settings(input);
        (void)uot::decode_request(input);
        (void)uot::decode_packet_header(input, false);
        (void)uot::decode_packet_header(input, true);
        // Scheme-like text: digits, separators and letters.
        std::string scheme;
        constexpr std::string_view alphabet = "0123456789-,=\nc-stop";
        for (std::size_t i = 0; i < input.size(); ++i)
        {
            scheme += alphabet[std::to_integer<std::size_t>(input[i]) % alphabet.size()];
        }
        if (const auto parsed = padding_scheme::parse("stop=9\n" + scheme))
        {
            for (std::uint32_t packet = 0; packet < 10; ++packet)
            {
                for (const int size : parsed->record_sizes(packet))
                {
                    CHECK(
                        (size == padding_scheme::check_mark || (size > 0 && size <= padding_scheme::max_record_size))
                    );
                }
            }
        }
    }
}
