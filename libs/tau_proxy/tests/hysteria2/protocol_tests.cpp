// Wire-format vectors. The UDP message, TCP request and TCP response bytes are those of the reference's
// core/internal/protocol/proxy_test.go; the Salamander vectors were computed with Python's hashlib.blake2b.
#include <cstddef>
#include <random>
#include <string>
#include <string_view>
#include <vector>

#include <doctest/doctest.h>
#include <tau/proxy/hysteria2/brutal.hpp>
#include <tau/proxy/hysteria2/protocol.hpp>
#include <tau/proxy/hysteria2/realm.hpp>
#include <tau/proxy/hysteria2/salamander.hpp>

namespace hy2 = tau::proxy::hysteria2;
using namespace std::string_view_literals;

namespace
{
std::vector<std::byte> bytes(std::string_view text)
{
    const auto* begin = reinterpret_cast<const std::byte*>(text.data());
    return {begin, begin + text.size()};
}

std::vector<std::byte> hex(std::string_view text)
{
    std::vector<std::byte> out;
    for (std::size_t i = 0; i + 1 < text.size(); i += 2)
    {
        out.push_back(static_cast<std::byte>(std::stoi(std::string(text.substr(i, 2)), nullptr, 16)));
    }
    return out;
}

std::string text(std::span<const std::byte> in)
{
    return {reinterpret_cast<const char*>(in.data()), in.size()};
}
} // namespace

TEST_CASE("hysteria2 varints")
{
    std::vector<std::byte> out;
    hy2::detail::put_varint(out, 0x401);
    CHECK(out == hex("4401"));
    out.clear();
    hy2::detail::put_varint(out, 37);
    hy2::detail::put_varint(out, 15293);
    hy2::detail::put_varint(out, 494878333);
    hy2::detail::put_varint(out, 151288809941952652);
    // RFC 9000 appendix A.1 examples.
    CHECK(out == hex("257bbd9d7f3e7dc2197c5eff14e88c"));
    std::span<const std::byte> in = out;
    for (const std::uint64_t expected : {37ULL, 15293ULL, 494878333ULL, 151288809941952652ULL})
    {
        const auto value = hy2::detail::get_varint(in);
        REQUIRE(value);
        CHECK(value->value == expected);
        in = in.subspan(value->size);
    }
    CHECK(hy2::detail::get_varint(in).error() == hy2::parse_error::need_more);
    CHECK(hy2::detail::get_varint(hex("c0000000")).error() == hy2::parse_error::need_more);
    // A non-minimal encoding is accepted, as quic-go does.
    CHECK(hy2::detail::get_varint(hex("4025"))->value == 37);
    CHECK_THROWS(hy2::detail::put_varint(out, std::uint64_t{1} << 62));
}

TEST_CASE("hysteria2 legacy keep-alive datagram")
{
    // What reads it on a quic-go server that offered or received HTTP Datagrams: http3/conn.go receiveDatagrams()
    // parses a quarter stream ID varint and closes the connection with H3_DATAGRAM_ERROR when that fails (the old
    // keep-alive, an empty DATAGRAM, did after 10 s against hysteria 2.14.0). This one is quarter stream ID 0: the
    // authentication request's stream, which is done, so the datagram is dropped.
    const std::span<const std::byte> keep_alive = hy2::keep_alive_datagram;
    REQUIRE_FALSE(keep_alive.empty());
    const auto quarter_stream_id = hy2::detail::get_varint(keep_alive);
    REQUIRE(quarter_stream_id);
    CHECK(quarter_stream_id->value == 0);
    // And what reads it as Hysteria 2: the reference's ParseUDPMessage and ours drop a datagram under 8 bytes.
    CHECK(hy2::parse_udp_message(keep_alive).error() == hy2::parse_error::invalid);
}

TEST_CASE("hysteria2 UDP message vectors")
{
    SUBCASE("test 1")
    {
        const auto expected =
            hex("00000001000100010e6578616d706c652e636f6d3a3830474554202f6e6f7468696e6720485454502f312e"
                "310d0a");
        std::vector<std::byte> out;
        hy2::encode_udp_message(out, {1, 1, 0, 1}, "example.com:80", bytes("GET /nothing HTTP/1.1\r\n"));
        CHECK(out == expected);
        const auto message = hy2::parse_udp_message(expected);
        REQUIRE(message);
        CHECK(message->header.session_id == 1);
        CHECK(message->header.packet_id == 1);
        CHECK(message->header.fragment_id == 0);
        CHECK(message->header.fragment_count == 1);
        CHECK(message->address == "example.com:80");
        CHECK(text(message->data) == "GET /nothing HTTP/1.1\r\n");
    }
    SUBCASE("test 2: long address, two-byte length")
    {
        std::string address;
        for (int i = 0; i < 10; ++i)
        {
            address += "some_random_goofy_ahh_address_which_is_very_long_";
        }
        address.pop_back();
        address += ":9000";
        REQUIRE(address.size() == 494);
        std::vector<std::byte> out;
        hy2::encode_udp_message(
            out,
            {1329655244, 62233, 8, 19},
            address,
            bytes("God is great, beer is good, and people are crazy.")
        );
        CHECK(std::vector<std::byte>(out.begin(), out.begin() + 10) == hex("4f40edccf319081341ee"));
        CHECK(out.size() == 10 + 494 + 49);
        const auto message = hy2::parse_udp_message(out);
        REQUIRE(message);
        CHECK(message->header.session_id == 1329655244);
        CHECK(message->header.packet_id == 62233);
        CHECK(message->header.fragment_id == 8);
        CHECK(message->header.fragment_count == 19);
        CHECK(message->address == address);
        CHECK(text(message->data) == "God is great, beer is good, and people are crazy.");
    }
    SUBCASE("malformed")
    {
        for (const auto* sample :
             {"", "00000000", "000000000000000000000000", "66ccffff1122334455", "66ccffff1122334490aabbccddeeff"})
        {
            CHECK_FALSE(hy2::parse_udp_message(hex(sample)));
        }
        // No data after the address.
        CHECK_FALSE(hy2::parse_udp_message(hex("0000000100000001026162")));
        CHECK(hy2::parse_udp_message(hex("000000010000000102616200")));
        // Address longer than 2048 bytes.
        std::vector<std::byte> out;
        hy2::encode_udp_message(out, {}, std::string(2049, 'a'), bytes("x"));
        CHECK_FALSE(hy2::parse_udp_message(out));
    }
}

TEST_CASE("hysteria2 TCP request and response vectors")
{
    SUBCASE("parse requests")
    {
        auto request = hy2::parse_tcp_request(bytes("\x44\x01\x0egoogle.com:443\x00"sv));
        REQUIRE(request);
        CHECK(request->address == "google.com:443");
        CHECK(request->consumed == 18);
        request = hy2::parse_tcp_request(bytes("\x44\x01\x0bholy.cc:443\x02gg"));
        REQUIRE(request);
        CHECK(request->address == "holy.cc:443");
        CHECK(request->consumed == 17);
        CHECK(hy2::parse_tcp_request(bytes("\x44\x01\x0bhoho")).error() == hy2::parse_error::need_more);
        CHECK(hy2::parse_tcp_request(bytes("\x44\x01\x0bholy.cc:443\x05x")).error() == hy2::parse_error::need_more);
        CHECK(hy2::parse_tcp_request(bytes("\x44")).error() == hy2::parse_error::need_more);
        CHECK(hy2::parse_tcp_request(bytes("\x44\x02\x01x\x00")).error() == hy2::parse_error::invalid);
        CHECK(hy2::parse_tcp_request(bytes("\x44\x01\x00\x00"sv)).error() == hy2::parse_error::invalid);
        CHECK(hy2::parse_tcp_request(hex("440148010000")).error() == hy2::parse_error::invalid); // 2049 bytes
        CHECK(hy2::parse_tcp_request(hex("440101785001")).error() == hy2::parse_error::invalid); // 4097 padding
    }
    SUBCASE("write requests")
    {
        std::vector<std::byte> out;
        hy2::encode_tcp_request(out, "google.com:443", 100);
        CHECK(text(out).starts_with("\x44\x01\x0egoogle.com:443\x40\x64"));
        CHECK(out.size() == 2 + 1 + 14 + 2 + 100);
        const auto request = hy2::parse_tcp_request(out);
        REQUIRE(request);
        CHECK(request->address == "google.com:443");
        CHECK(request->consumed == out.size());
        out.clear();
        hy2::encode_tcp_request(out, "client-api.arkoselabs.com:8080", 0);
        CHECK(
            text(out)
            == "\x44\x01\x1e"
               "client-api.arkoselabs.com:8080\x00"sv
        );
    }
    SUBCASE("parse responses")
    {
        auto response = hy2::parse_tcp_response(bytes("\x00\x0bhello world\x00"sv));
        REQUIRE(response);
        CHECK(response->ok);
        CHECK(response->message == "hello world");
        CHECK(response->consumed == 14);
        response = hy2::parse_tcp_response(bytes("\x01\x06stop!!\x05xxxxx"));
        REQUIRE(response);
        CHECK_FALSE(response->ok);
        CHECK(response->message == "stop!!");
        response = hy2::parse_tcp_response(bytes("\x01\x00\x05xxxxx"sv));
        REQUIRE(response);
        CHECK(response->message.empty());
        CHECK(hy2::parse_tcp_response(bytes("\x00\x0bhoho"sv)).error() == hy2::parse_error::need_more);
        CHECK(hy2::parse_tcp_response(bytes("\x01\x05jesus\x05x")).error() == hy2::parse_error::need_more);
        CHECK(hy2::parse_tcp_response({}).error() == hy2::parse_error::need_more);
        CHECK(hy2::parse_tcp_response(hex("00480100")).error() == hy2::parse_error::invalid);
    }
    SUBCASE("write responses")
    {
        std::vector<std::byte> out;
        hy2::encode_tcp_response(out, true, "hello world", 0);
        CHECK(text(out) == "\x00\x0bhello world\x00"sv);
        out.clear();
        hy2::encode_tcp_response(out, false, "stop!!", 3);
        CHECK(text(out).starts_with("\x01\x06stop!!\x03"));
        CHECK(out.size() == 1 + 1 + 6 + 1 + 3);
    }
}

TEST_CASE("hysteria2 fragmentation")
{
    std::vector<std::byte> data(1000);
    for (std::size_t i = 0; i < data.size(); ++i)
    {
        data[i] = static_cast<std::byte>(i);
    }
    const std::string address = "example.com:53"; // header: 8 + 1 + 14 = 23 bytes
    CHECK(hy2::udp_header_size(address.size()) == 23);
    // Fits: one piece.
    CHECK(hy2::fragment_udp_data(data, address.size(), 1023).size() == 1);
    // 1022 bytes: 999 per piece, two pieces.
    auto pieces = hy2::fragment_udp_data(data, address.size(), 1022);
    REQUIRE(pieces.size() == 2);
    CHECK(pieces[0].size() == 999);
    CHECK(pieces[1].size() == 1);
    // 300-byte datagrams: 277 per piece, four pieces.
    pieces = hy2::fragment_udp_data(data, address.size(), 300);
    REQUIRE(pieces.size() == 4);
    CHECK(pieces[3].size() == 1000 - 3 * 277);
    CHECK(hy2::fragment_udp_data(data, address.size(), 23).empty());

    // Reassembly, out of order, with a duplicate.
    std::vector<std::vector<std::byte>> wire;
    for (std::size_t i = 0; i < pieces.size(); ++i)
    {
        wire.emplace_back();
        hy2::encode_udp_message(wire.back(), {7, 4242, static_cast<std::uint8_t>(i), 4}, address, pieces[i]);
        CHECK(wire.back().size() <= 300);
    }
    hy2::defragmenter defrag;
    CHECK_FALSE(defrag.feed(*hy2::parse_udp_message(wire[2])));
    CHECK_FALSE(defrag.feed(*hy2::parse_udp_message(wire[0])));
    CHECK_FALSE(defrag.feed(*hy2::parse_udp_message(wire[0])));
    CHECK_FALSE(defrag.feed(*hy2::parse_udp_message(wire[3])));
    const auto whole = defrag.feed(*hy2::parse_udp_message(wire[1]));
    REQUIRE(whole);
    CHECK(whole->data == data);
    CHECK(whole->address == address);
    // A duplicate after completion is ignored.
    CHECK_FALSE(defrag.feed(*hy2::parse_udp_message(wire[1])));

    SUBCASE("a new packet ID drops the incomplete one")
    {
        hy2::defragmenter other;
        CHECK_FALSE(other.feed(*hy2::parse_udp_message(wire[0])));
        CHECK_FALSE(other.feed(*hy2::parse_udp_message(wire[1])));
        std::vector<std::byte> intruder;
        hy2::encode_udp_message(intruder, {7, 4243, 0, 2}, address, bytes("x"));
        CHECK_FALSE(other.feed(*hy2::parse_udp_message(intruder)));
        CHECK_FALSE(other.feed(*hy2::parse_udp_message(wire[2])));
        CHECK_FALSE(other.feed(*hy2::parse_udp_message(wire[3])));
    }
    SUBCASE("fragment ID beyond the count is dropped; unfragmented passes through")
    {
        hy2::defragmenter other;
        std::vector<std::byte> bad;
        hy2::encode_udp_message(bad, {7, 1, 3, 3}, address, bytes("x"));
        CHECK_FALSE(other.feed(*hy2::parse_udp_message(bad)));
        std::vector<std::byte> single;
        hy2::encode_udp_message(single, {7, 0, 0, 0}, address, bytes("abc"));
        const auto passed = other.feed(*hy2::parse_udp_message(single));
        REQUIRE(passed);
        CHECK(text(passed->data) == "abc");
    }
}

TEST_CASE("hysteria2 addresses and headers")
{
    using tau::proxy::destination;
    using tau::proxy::ipv4_address;
    CHECK(hy2::format_address({ipv4_address{{1, 2, 3, 4}}, 53}) == "1.2.3.4:53");
    CHECK(hy2::format_address({std::string("example.com"), 443}) == "example.com:443");
    const auto v6 = hy2::parse_address("[2001:db8::1]:8443");
    REQUIRE(v6);
    CHECK(hy2::format_address(*v6) == "[2001:db8::1]:8443");
    CHECK(hy2::parse_address("example.com:80")->port == 80);
    CHECK_FALSE(hy2::parse_address("example.com"));
    CHECK_FALSE(hy2::parse_address("example.com:"));
    CHECK_FALSE(hy2::parse_address("2001:db8::1:80"));
    CHECK_FALSE(hy2::parse_address("example.com:65536"));

    CHECK(hy2::parse_cc_rx("auto") == std::nullopt);
    CHECK(hy2::parse_cc_rx("12500000") == 12500000);
    CHECK(hy2::parse_cc_rx("") == 0);
    CHECK(hy2::parse_cc_rx("12x") == 0);
    CHECK(hy2::parse_bool("true"));
    CHECK(hy2::parse_bool("1"));
    CHECK_FALSE(hy2::parse_bool("yes"));
    CHECK_FALSE(hy2::parse_bool(""));
}

TEST_CASE("hysteria2 Salamander vectors")
{
    const hy2::salamander obfs("average_password");
    const auto salt = hex("0102030405060708");
    CHECK(
        obfs.key(std::span<const std::byte, 8>(salt.data(), 8)) ==
        [&]
        {
            std::array<std::byte, 32> key{};
            const auto expected = hex("1820e0d21662ed19efa1c2c7636001f708d8aed191a00258992e6bf797176565");
            std::copy(expected.begin(), expected.end(), key.begin());
            return key;
        }()
    );
    std::vector<std::byte> payload(70);
    for (std::size_t i = 0; i < payload.size(); ++i)
    {
        payload[i] = static_cast<std::byte>(i);
    }
    const auto expected =
        hex("01020304050607081821e2d11267eb1ee7a8c8cc6f6d0ff818c9bcc285b5144f813771ec8b0a7b7a3801c2f13"
            "247cb3ec788e8ec4f4d2fd838e99ce2a595346fa11751ccab2a5b5a5861a2915227");
    std::vector<std::byte> out;
    obfs.obfuscate(payload, std::span<const std::byte, 8>(salt.data(), 8), out);
    CHECK(out == expected);
    auto decoded = expected;
    REQUIRE(obfs.deobfuscate(decoded));
    CHECK(decoded == payload);

    const hy2::salamander other("hysteria");
    const auto salt2 = hex("ffeeddccbbaa9988");
    other.obfuscate(bytes("hello, salamander"), std::span<const std::byte, 8>(salt2.data(), 8), out);
    CHECK(out == hex("ffeeddccbbaa9988509198d982f48af98375c1b793e347a558"));

    SUBCASE("round trip with random salts through the QUIC transform")
    {
        const hy2::obfuscator transform("average_password");
        for (std::size_t size : {1, 31, 32, 33, 1200, 1452})
        {
            std::vector<std::byte> datagram(size, std::byte{0x5a});
            auto copy = datagram;
            REQUIRE(transform.encode(copy));
            CHECK(copy.size() == size + 8);
            REQUIRE(transform.decode(copy));
            CHECK(copy == datagram);
        }
        std::vector<std::byte> tiny(8);
        CHECK_FALSE(transform.decode(tiny));
        const hy2::obfuscator identity;
        auto same = payload;
        CHECK(identity.encode(same));
        CHECK(same == payload);
    }
    CHECK_THROWS_AS(hy2::salamander("abc"), std::invalid_argument);
}

TEST_CASE("hysteria2 Brutal controller")
{
    using namespace std::chrono_literals;
    hy2::brutal cc(12'500'000); // 100 Mbit/s
    CHECK(cc.pacing_rate() == 12'500'000);
    CHECK(cc.congestion_window() == hy2::brutal::initial_window);
    pace::quic::cc::sample event;
    event.now = pace::quic::cc::clock::time_point(100s);
    event.rtt = 100ms;
    cc.on_ack(event);
    CHECK(cc.congestion_window() == 2'500'000); // rate * rtt * 2
    // 40 acks and 10 losses: ack rate 0.8, the floor.
    for (int i = 0; i < 39; ++i)
    {
        cc.on_ack(event);
    }
    for (int i = 0; i < 10; ++i)
    {
        cc.on_loss(event);
    }
    CHECK(cc.ack_rate() == doctest::Approx(0.8));
    CHECK(cc.pacing_rate() == 15'625'000);
    // Heavier loss stays clamped at 0.8.
    for (int i = 0; i < 50; ++i)
    {
        cc.on_loss(event);
    }
    CHECK(cc.ack_rate() == doctest::Approx(0.8));
    // Six seconds later the old samples have aged out.
    event.now += 6s;
    cc.on_ack(event);
    CHECK(cc.ack_rate() == 1);
    cc.reset_path();
    CHECK(cc.congestion_window() == hy2::brutal::initial_window);
    CHECK(cc.rate() == 12'500'000);

    hy2::brutal fixed(1'000'000, false);
    for (int i = 0; i < 100; ++i)
    {
        fixed.on_loss(event);
    }
    CHECK(fixed.pacing_rate() == 1'000'000);

    hy2::congestion_controller selected;
    CHECK(selected.state_name({}) == "startup");
    selected.use<hy2::brutal>(5'000'000u, true);
    CHECK(selected.pacing_rate() == 5'000'000);
    selected.reset_path();
    CHECK(selected.pacing_rate() == 5'000'000);
}

TEST_CASE("hysteria2 parsers survive random and truncated input")
{
    std::mt19937 random(12345);
    hy2::defragmenter defrag;
    const hy2::obfuscator obfs("average_password");
    std::vector<std::byte> valid;
    hy2::encode_tcp_request(valid, "example.com:443", 40);
    for (int round = 0; round < 20000; ++round)
    {
        std::vector<std::byte> input(random() % 64);
        for (auto& b : input)
        {
            b = static_cast<std::byte>(random());
        }
        if (round % 4 == 0 && !input.empty())
        {
            // Plausible prefixes reach the deeper branches.
            input[0] = std::byte{0x44};
            if (input.size() > 1)
            {
                input[1] = std::byte{0x01};
            }
        }
        (void)hy2::parse_tcp_request(input);
        (void)hy2::parse_tcp_response(input);
        if (const auto message = hy2::parse_udp_message(input))
        {
            (void)hy2::parse_address(message->address);
            (void)defrag.feed(*message);
        }
        auto copy = input;
        (void)obfs.decode(copy);
        (void)hy2::detail::get_varint(input);
    }
    // Every truncation of a valid request needs more input.
    for (std::size_t size = 0; size < valid.size(); ++size)
    {
        const auto parsed = hy2::parse_tcp_request(std::span(valid).first(size));
        REQUIRE_FALSE(parsed);
        CHECK(parsed.error() == hy2::parse_error::need_more);
    }
}

TEST_CASE("Realms v1 punch packets match the official Hysteria 2.14.0 encoder")
{
    namespace realm = hy2::realm;
    realm::metadata meta;
    meta.nonce.fill(std::byte{0x12});
    meta.obfs.fill(std::byte{0x34});
    // extras/realm/punch.go EncodePunchPacket with a zero-filled test random source.
    auto hello = hex("0000000000000000c520f902d88fa991fdc4af2b89e3f702470ab3481c8bde7815");
    const auto ack = hex("0000000000000000c520f902d88fa991fec4af2b89e3f702470ab3481c8bde7815");
    CHECK(realm::decode(hello, meta) == realm::message::hello);
    CHECK(realm::decode(ack, meta) == realm::message::ack);
    hello[16] ^= std::byte{1};
    CHECK_FALSE(realm::decode(hello, meta));
    CHECK_FALSE(realm::decode(std::span(ack).first(32), meta));
    CHECK_FALSE(realm::decode(std::vector<std::byte>(1058), meta));
    const auto packet = realm::encode(realm::message::ack, meta);
    CHECK(realm::decode(packet, meta) == realm::message::ack);
    meta.nonce.front() ^= std::byte{1};
    CHECK_FALSE(realm::decode(packet, meta));
}
