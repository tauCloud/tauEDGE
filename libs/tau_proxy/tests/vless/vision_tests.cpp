#include "reality/reality_support.hpp"
#include "support.hpp"

#include <doctest/doctest.h>
#include <tau/proxy/vless/client.hpp>
#include <tau/proxy/vless/tls.hpp>
#include <tau/proxy/vless/vision.hpp>

using namespace tau::proxy;
using namespace tau::proxy::testing;
namespace vision = tau::proxy::vless::vision;

namespace
{
std::array<std::byte, 16> test_id()
{
    std::array<std::byte, 16> id{};
    const auto bytes = from_hex("66ad4540b58c4ad29926ea63445a9b57");
    std::copy(bytes.begin(), bytes.end(), id.begin());
    return id;
}

/// A TLS 1.3 ServerHello record: legacy version 0303, random, a 32-byte session id, the given suite, and the
/// supported_versions (0304) and key_share extensions.
std::vector<std::byte> server_hello_record(std::uint16_t suite, bool tls13)
{
    std::vector<std::byte> body = from_hex("0303");
    body.resize(body.size() + 32, std::byte{0x11}); // random
    body.push_back(std::byte{32});
    body.resize(body.size() + 32, std::byte{0x22}); // session id
    body.push_back(static_cast<std::byte>(suite >> 8));
    body.push_back(static_cast<std::byte>(suite & 0xff));
    body.push_back(std::byte{0});
    std::vector<std::byte> extensions;
    if (tls13)
    {
        const auto versions = from_hex("002b00020304");
        extensions.insert(extensions.end(), versions.begin(), versions.end());
    }
    auto share = from_hex("003300240020");
    share.resize(share.size() + 32, std::byte{0x33});
    extensions.insert(extensions.end(), share.begin(), share.end());
    body.push_back(static_cast<std::byte>(extensions.size() >> 8));
    body.push_back(static_cast<std::byte>(extensions.size() & 0xff));
    body.insert(body.end(), extensions.begin(), extensions.end());
    std::vector<std::byte> record = from_hex("160303");
    const auto length = body.size() + 4;
    record.push_back(static_cast<std::byte>(length >> 8));
    record.push_back(static_cast<std::byte>(length & 0xff));
    record.push_back(std::byte{2});
    record.push_back(std::byte{0});
    record.push_back(static_cast<std::byte>(body.size() >> 8));
    record.push_back(static_cast<std::byte>(body.size() & 0xff));
    record.insert(record.end(), body.begin(), body.end());
    return record;
}
} // namespace

TEST_CASE("vision: padded block byte vectors")
{
    const auto id = test_id();
    std::vector<std::byte> out;
    vision::encode_block(out, &id, vision::command::padding_continue, bytes("abc"), 2);
    CHECK(out == from_hex("66ad4540b58c4ad29926ea63445a9b57 00 0003 0002 616263 0000"));
    out.clear();
    vision::encode_block(out, nullptr, vision::command::padding_direct, {}, 0);
    CHECK(out == from_hex("02 0000 0000"));
}

TEST_CASE("vision: unpadding across arbitrary splits")
{
    const auto id = test_id();
    std::vector<std::byte> wire;
    vision::encode_block(wire, &id, vision::command::padding_continue, bytes("ab"), 3);
    vision::encode_block(wire, nullptr, vision::command::padding_continue, {}, 7);
    vision::encode_block(wire, nullptr, vision::command::padding_end, bytes("cd"), 1);
    const auto tail = bytes("ef"); // plain bytes after the end block
    wire.insert(wire.end(), tail.begin(), tail.end());

    for (std::size_t split = 21; split < wire.size(); ++split)
    {
        vision::unpadder u(id);
        std::vector<std::byte> out;
        u.feed(std::span(wire).first(split), out);
        u.feed(std::span(wire).subspan(split), out);
        CHECK(text(out) == "abcdef");
        CHECK(u.current_command() == 1);
        CHECK_FALSE(u.inside_block());
    }
    // Byte by byte after the first 21 bytes (the id must arrive with a whole header).
    vision::unpadder u(id);
    std::vector<std::byte> out;
    u.feed(std::span(wire).first(21), out);
    for (std::size_t i = 21; i < wire.size(); ++i)
    {
        u.feed(std::span(wire).subspan(i, 1), out);
    }
    CHECK(text(out) == "abcdef");

    // Without the user id the bytes are not Vision padding and pass through.
    vision::unpadder plain(id);
    out.clear();
    plain.feed(bytes("0123456789012345678901234"), out);
    CHECK(text(out) == "0123456789012345678901234");
    CHECK(plain.current_command() == 0);

    // A direct block: the state shows command 2 once it is complete.
    std::vector<std::byte> direct;
    vision::encode_block(direct, &id, vision::command::padding_direct, bytes("x"), 4);
    vision::unpadder d(id);
    out.clear();
    d.feed(std::span(direct).first(direct.size() - 1), out);
    CHECK(d.inside_block());
    d.feed(std::span(direct).last(1), out);
    CHECK(text(out) == "x");
    CHECK(d.current_command() == 2);
    CHECK_FALSE(d.inside_block());
}

TEST_CASE("vision: padding lengths follow Xray's seed")
{
    for (int i = 0; i < 200; ++i)
    {
        const auto long_padding = vision::padding_length(100, true);
        CHECK(long_padding >= 800);
        CHECK(long_padding < 1300);
        CHECK(vision::padding_length(100, false) < 256);
        CHECK(vision::padding_length(1000, true) < 256);
        CHECK(vision::padding_length(8100, false) <= 8192 - 21 - 8100);
    }
}

TEST_CASE("vision: complete application-data records and the TLS filter")
{
    CHECK(vision::is_complete_record({}));
    CHECK(vision::is_complete_record(from_hex("1703030002 aabb 1703030001 cc")));
    CHECK_FALSE(vision::is_complete_record(from_hex("1703030002 aa")));
    CHECK_FALSE(vision::is_complete_record(from_hex("1603030002 aabb")));
    CHECK_FALSE(vision::is_complete_record(from_hex("1703030000")));
    CHECK_FALSE(vision::is_complete_record(from_hex("170303")));

    vision::traffic_state client_hello;
    client_hello.filter(from_hex("160301 00c8 01 0000c4 0303"));
    CHECK(client_hello.is_tls);
    CHECK_FALSE(client_hello.tls12_or_above);
    CHECK(client_hello.packets_to_filter == 7);

    vision::traffic_state tls13;
    tls13.filter(server_hello_record(0x1301, true));
    CHECK(tls13.is_tls);
    CHECK(tls13.tls12_or_above);
    CHECK(tls13.cipher == 0x1301);
    CHECK(tls13.enable_xtls);
    CHECK(tls13.packets_to_filter == 0);

    vision::traffic_state ccm8;
    ccm8.filter(server_hello_record(0x1305, true));
    CHECK_FALSE(ccm8.enable_xtls);
    CHECK(ccm8.packets_to_filter == 0);

    vision::traffic_state tls12;
    tls12.filter(server_hello_record(0xc02f, false));
    CHECK(tls12.tls12_or_above);
    CHECK_FALSE(tls12.enable_xtls);
    CHECK(tls12.packets_to_filter == 0);

    // A ServerHello split over two buffers is still recognised.
    const auto split = server_hello_record(0x1302, true);
    vision::traffic_state halves;
    halves.filter(std::span(split).first(80));
    CHECK(halves.packets_to_filter > 0);
    halves.filter(std::span(split).subspan(80));
    CHECK(halves.enable_xtls);
}

TEST_CASE("vision: half-close immediately after a direct block sends no outer TLS alert")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto listener = pace::tcp::listen(io, {"127.0.0.1", 0});
            co_await pace::with_task_group(
                {.deadline = pace::deadline::after(std::chrono::seconds(10))},
                [&](pace::task_group& group) -> pace::task<void>
                {
                    auto peer = group.spawn(
                        [&]() -> pace::task<void>
                        {
                            pace::tls::config config;
                            config.identity = site_credentials();
                            auto tls = co_await vless::start_tls13(
                                co_await listener.accept(),
                                std::move(config),
                                pace::tls::role::server
                            );
                            std::array<std::byte, 8192> record{};
                            const auto first = co_await tls->read_some(record);
                            REQUIRE(vless::decode_request(std::span(record).first(first)));
                            const auto second = co_await tls->read_some(record);
                            REQUIRE(second >= 5);
                            CHECK(record.front() == static_cast<std::byte>(vision::command::padding_direct));
                            CHECK(co_await tls->read_raw(record) == 0);
                        }
                    );
                    pace::tls::config config;
                    config.insecure_skip_verify = true;
                    auto tls = co_await vless::start_tls13(
                        co_await pace::tcp::connect(listener.local_endpoint()),
                        std::move(config),
                        pace::tls::role::client,
                        "localhost"
                    );
                    vless::client client({.id = *uuid::parse_id("alice"), .flow = std::string(vless::flow_vision)});
                    auto tunnel = co_await client.connect(std::move(tls), *parse_destination("example.test:443"));
                    co_await tunnel->write_all(server_hello_record(0x1301, true));
                    co_await tunnel->write_all(from_hex("1703030002 aabb"));
                    co_await tunnel->shutdown_write();
                    co_await std::move(peer);
                }
            );
        }
    );
}
