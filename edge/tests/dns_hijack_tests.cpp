#include <pace/net.hpp>
#include <pace/runtime.hpp>
#include "dns_sockets.hpp"
#include "fakes.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <memory>
#include <stdexcept>
#include <string_view>

#include <doctest/doctest.h>
#include <edge/core/dns_hijack.hpp>
#include <edge/core/outbound/direct.hpp>
#include <edge/core/relay.hpp>

using namespace std::chrono_literals;
using tau::edge::session_meta;
using tau::edge::target;
using tau::edge::testing::bytes;

namespace
{
std::uint16_t u16(std::span<const std::byte> data, std::size_t offset)
{
    return static_cast<std::uint16_t>(
        (std::to_integer<unsigned>(data[offset]) << 8) | std::to_integer<unsigned>(data[offset + 1])
    );
}

void put_u16(bytes& data, std::uint16_t value)
{
    data.push_back(static_cast<std::byte>(value >> 8));
    data.push_back(static_cast<std::byte>(value & 0xff));
}

/// A recursive A query for `name`.
bytes make_query(std::uint16_t id, std::string_view name)
{
    bytes query;
    put_u16(query, id);
    put_u16(query, 0x0100); // RD
    put_u16(query, 1);
    put_u16(query, 0);
    put_u16(query, 0);
    put_u16(query, 0);
    while (!name.empty())
    {
        const auto dot = name.find('.');
        const auto label = name.substr(0, dot);
        query.push_back(static_cast<std::byte>(label.size()));
        for (const char c : label)
        {
            query.push_back(static_cast<std::byte>(c));
        }
        name = dot == std::string_view::npos ? std::string_view{} : name.substr(dot + 1);
    }
    query.push_back(std::byte{0});
    put_u16(query, 1); // A
    put_u16(query, 1); // IN
    return query;
}

/// The query echoed as a response with one A record (192.0.2.53), or as an empty truncated response.
bytes make_answer(std::span<const std::byte> query, bool truncated)
{
    bytes reply(query.begin(), query.end());
    reply[2] = std::byte{static_cast<unsigned char>(truncated ? 0x83 : 0x81)};
    reply[3] = std::byte{0x80};
    if (truncated)
    {
        return reply;
    }
    reply[7] = std::byte{1}; // ANCOUNT
    put_u16(reply, 0xc00c);
    put_u16(reply, 1);
    put_u16(reply, 1);
    put_u16(reply, 0);
    put_u16(reply, 60);
    put_u16(reply, 4);
    for (const unsigned octet : {192u, 0u, 2u, 53u})
    {
        reply.push_back(static_cast<std::byte>(octet));
    }
    return reply;
}

bytes frame(std::span<const std::byte> message)
{
    bytes framed;
    put_u16(framed, static_cast<std::uint16_t>(message.size()));
    framed.insert(framed.end(), message.begin(), message.end());
    return framed;
}

struct counters
{
    int udp = 0;
    int tcp = 0;
};

pace::task<void> dns_udp_server(pace::udp::socket socket, std::shared_ptr<counters> seen, bool truncate)
{
    try
    {
        std::array<std::byte, 2048> buffer{};
        while (true)
        {
            const auto datagram = co_await socket.receive_from(buffer);
            ++seen->udp;
            const auto reply = make_answer(std::span(buffer).first(datagram.size), truncate);
            co_await socket.send_to(reply, datagram.sender);
        }
    }
    catch (const std::exception&)
    {
    }
}

pace::task<void> dns_tcp_connection(pace::tcp::stream peer, std::shared_ptr<counters> seen)
{
    try
    {
        while (true)
        {
            std::array<std::byte, 2> length{};
            co_await pace::read_exact(peer, std::span<std::byte>(length));
            const auto query = co_await pace::read_exact(peer, u16(length, 0));
            ++seen->tcp;
            co_await peer.write_all(frame(make_answer(query, false)));
        }
    }
    catch (const std::exception&)
    {
    }
}

pace::task<void> dns_tcp_server(pace::tcp::listener listener, std::shared_ptr<counters> seen)
{
    try
    {
        while (true)
        {
            listener.context().spawn(dns_tcp_connection(co_await listener.accept(), seen));
        }
    }
    catch (const std::exception&)
    {
    }
}

/// Receives queries and never answers.
pace::task<void> silent_server(pace::udp::socket socket)
{
    try
    {
        std::array<std::byte, 2048> buffer{};
        while (true)
        {
            (void)co_await socket.receive_from(buffer);
        }
    }
    catch (const std::exception&)
    {
    }
}

/// A fake upstream on 127.0.0.1: UDP and TCP on one port.
std::uint16_t start_upstream(
    pace::io_context& io,
    std::shared_ptr<counters> seen,
    bool truncate_udp,
    std::uint16_t preferred = 0
)
{
    auto [udp, tcp] = tau::edge::testing::bind_dns_sockets(io, preferred);
    const auto port = udp.local_endpoint().port;
    io.spawn(dns_udp_server(std::move(udp), seen, truncate_udp));
    io.spawn(dns_tcp_server(std::move(tcp), seen));
    return port;
}

session_meta dns_session(tau::edge::network transport)
{
    return {.id = 53, .transport = transport, .destination = {"8.8.8.8", 53}};
}

void check_answer(std::span<const std::byte> reply, std::uint16_t id)
{
    REQUIRE(reply.size() >= 12);
    CHECK(u16(reply, 0) == id);
    CHECK((std::to_integer<unsigned>(reply[2]) & 0x80) != 0); // QR
    CHECK((std::to_integer<unsigned>(reply[2]) & 0x02) == 0); // not truncated
    CHECK(u16(reply, 6) == 1);                                // one answer
}
} // namespace

TEST_CASE("dns fixture: retry only binding conflicts and keep both transports on the same port")
{
    using namespace tau::edge::testing;
    CHECK(dns_port_unavailable(std::make_error_code(std::errc::address_in_use)));
    CHECK_FALSE(dns_port_unavailable(std::make_error_code(std::errc::invalid_argument)));
#ifdef _WIN32
    CHECK(dns_port_unavailable({WSAEACCES, std::system_category()}));
    CHECK(dns_port_unavailable({WSAEADDRINUSE, std::system_category()}));
    CHECK_FALSE(dns_port_unavailable({WSAENETDOWN, std::system_category()}));
#endif
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            pace::udp::socket occupied(io, {"127.0.0.1", 0});
            const auto port = occupied.local_endpoint().port;
            auto [udp, tcp] = bind_dns_sockets(io, port);
            CHECK(udp.local_endpoint().port != port);
            CHECK(udp.local_endpoint().port == tcp.local_endpoint().port);
            co_return;
        }
    );
}

TEST_CASE("dns hijack: UDP queries are answered through the upstream, as if from the server asked")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto seen = std::make_shared<counters>();
            const auto port = start_upstream(io, seen, false);

            tau::edge::direct_outbound direct;
            tau::edge::dns_forwarder forwarder(direct, {.upstreams = {{"127.0.0.1", port}}});
            tau::edge::testing::recording_handler inner;
            tau::edge::dns_hijack hijack(inner, forwarder);

            auto client = std::make_unique<tau::edge::testing::fake_datagram_session>(io);
            auto& fake = *client;
            co_await pace::with_task_group(
                [&](pace::task_group& group) -> pace::task<void>
                {
                    auto done =
                        group.spawn(hijack.handle_datagram(dns_session(tau::edge::network::udp), std::move(client)));
                    fake.inject({"8.8.8.8", 53}, make_query(0x1111, "example.com"));
                    fake.inject({"8.8.8.8", 53}, make_query(0x2222, "example.org"));
                    std::array<bool, 2> answered{};
                    for (int i = 0; i < 2; ++i)
                    {
                        const auto reply = co_await fake.next_sent();
                        REQUIRE(reply);
                        CHECK(reply->peer == target{"8.8.8.8", 53});
                        const auto id = u16(reply->payload, 0);
                        check_answer(reply->payload, id);
                        answered[id == 0x1111 ? 0 : 1] = true;
                    }
                    CHECK(answered[0]);
                    CHECK(answered[1]);
                    fake.close();
                    co_await std::move(done);
                }
            );
            CHECK(seen->udp == 2);
            CHECK(seen->tcp == 0);
            CHECK(inner.datagrams.empty());
        }
    );
}

TEST_CASE("dns hijack: TCP queries with length framing go to the upstream over TCP")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto seen = std::make_shared<counters>();
            const auto port = start_upstream(io, seen, false);

            tau::edge::direct_outbound direct;
            tau::edge::dns_forwarder forwarder(direct, {.upstreams = {{"127.0.0.1", port}}});
            tau::edge::testing::recording_handler inner;
            tau::edge::dns_hijack hijack(inner, forwarder);
            auto [app, inbound] = tau::edge::testing::make_stream_pair(io);
            co_await pace::with_task_group(
                [&](pace::task_group& group) -> pace::task<void>
                {
                    auto done =
                        group.spawn(hijack.handle_stream(dns_session(tau::edge::network::tcp), std::move(inbound)));
                    // Two pipelined queries, the first split across writes.
                    const auto first = frame(make_query(0x0a0a, "example.com"));
                    co_await app->write_all(std::span(first).first(1));
                    co_await app->write_all(std::span(first).subspan(1));
                    co_await app->write_all(frame(make_query(0x0b0b, "example.net")));
                    for (const std::uint16_t id : {0x0a0a, 0x0b0b})
                    {
                        std::array<std::byte, 2> length{};
                        co_await pace::read_exact(*app, std::span<std::byte>(length));
                        const auto reply = co_await pace::read_exact(*app, u16(length, 0));
                        check_answer(reply, id);
                    }
                    co_await app->shutdown_write();
                    co_await std::move(done);
                }
            );
            CHECK(seen->tcp == 2);
            CHECK(seen->udp == 0);
            CHECK(inner.streams.empty());
        }
    );
}

TEST_CASE("dns hijack: a truncated UDP reply is retried over TCP")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto seen = std::make_shared<counters>();
            auto occupied = pace::tcp::listen(io, {"127.0.0.1", 0});
            const auto reserved = occupied.local_endpoint().port;
            const auto port = start_upstream(io, seen, true, reserved);
            REQUIRE(port != reserved);

            tau::edge::direct_outbound direct;
            tau::edge::dns_forwarder forwarder(direct, {.upstreams = {{"127.0.0.1", port}}});
            const auto reply =
                co_await forwarder.answer(dns_session(tau::edge::network::udp), make_query(0x3333, "big.example"));
            REQUIRE(reply);
            check_answer(*reply, 0x3333);
            CHECK(seen->udp == 1);
            CHECK(seen->tcp == 1);
        }
    );
}

TEST_CASE("dns hijack: an upstream that never answers yields SERVFAIL after the timeout")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            pace::udp::socket silent(io, {"127.0.0.1", 0});
            const auto port = silent.local_endpoint().port;
            io.spawn(silent_server(std::move(silent)));

            tau::edge::direct_outbound direct;
            tau::edge::dns_forwarder forwarder(
                direct,
                {.upstreams = {{"127.0.0.1", port}}, .timeout = 300ms, .attempt_timeout = 100ms}
            );
            tau::edge::testing::recording_handler inner;
            tau::edge::dns_hijack hijack(inner, forwarder);
            auto client = std::make_unique<tau::edge::testing::fake_datagram_session>(io);
            auto& fake = *client;
            const auto start = std::chrono::steady_clock::now();
            co_await pace::with_task_group(
                [&](pace::task_group& group) -> pace::task<void>
                {
                    auto done =
                        group.spawn(hijack.handle_datagram(dns_session(tau::edge::network::udp), std::move(client)));
                    fake.inject({"8.8.8.8", 53}, make_query(0x4444, "slow.example"));
                    const auto reply = co_await fake.next_sent();
                    const auto elapsed = std::chrono::steady_clock::now() - start;
                    REQUIRE(reply);
                    CHECK(elapsed >= 150ms); // two attempts of 100 ms
                    CHECK(elapsed < 2s);
                    REQUIRE(reply->payload.size() >= 12);
                    CHECK(u16(reply->payload, 0) == 0x4444);
                    CHECK((std::to_integer<unsigned>(reply->payload[3]) & 0x0f) == 2); // SERVFAIL
                    CHECK(u16(reply->payload, 4) == 1);                                // question kept
                    fake.close();
                    co_await std::move(done);
                }
            );
        }
    );
}

TEST_CASE("dns hijack: an idle hijacked UDP session ends")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            tau::edge::direct_outbound direct;
            tau::edge::dns_forwarder forwarder(direct, {.upstreams = {{"127.0.0.1", 9}}});
            tau::edge::testing::recording_handler inner;
            tau::edge::dns_hijack hijack(inner, forwarder, {.idle_timeout = 100ms});
            const auto start = std::chrono::steady_clock::now();
            co_await hijack.handle_datagram(
                dns_session(tau::edge::network::udp),
                std::make_unique<tau::edge::testing::fake_datagram_session>(io)
            );
            const auto elapsed = std::chrono::steady_clock::now() - start;
            CHECK(elapsed >= 90ms);
            CHECK(elapsed < 2s);
        }
    );
}

TEST_CASE("dns hijack: sessions to other ports pass to the inner handler")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            tau::edge::direct_outbound direct;
            tau::edge::dns_forwarder forwarder(direct, {.upstreams = {{"127.0.0.1", 53}}});
            tau::edge::testing::recording_handler inner;
            tau::edge::dns_hijack hijack(inner, forwarder);

            auto [app, inbound] = tau::edge::testing::make_stream_pair(io);
            co_await hijack.handle_stream(
                {.id = 1, .transport = tau::edge::network::tcp, .destination = {"example.com", 443}},
                std::move(inbound)
            );
            co_await hijack.handle_datagram(
                {.id = 2, .transport = tau::edge::network::udp, .destination = {"192.0.2.1", 5353}},
                std::make_unique<tau::edge::testing::fake_datagram_session>(io)
            );
            REQUIRE(inner.streams.size() == 1);
            CHECK(inner.streams[0].destination == target{"example.com", 443});
            REQUIRE(inner.datagrams.size() == 1);
            CHECK(inner.datagrams[0].destination == target{"192.0.2.1", 5353});
        }
    );
}

TEST_CASE("dns hijack: parse_dns_upstream")
{
    CHECK(tau::edge::parse_dns_upstream("1.1.1.1") == target{"1.1.1.1", 53});
    CHECK(tau::edge::parse_dns_upstream("1.1.1.1:5353") == target{"1.1.1.1", 5353});
    CHECK(tau::edge::parse_dns_upstream("2606:4700::1111") == target{"2606:4700::1111", 53});
    CHECK(tau::edge::parse_dns_upstream("[2606:4700::1111]") == target{"2606:4700::1111", 53});
    CHECK(tau::edge::parse_dns_upstream("[::1]:5353") == target{"::1", 5353});
    CHECK_THROWS_AS((void)tau::edge::parse_dns_upstream("dns.google"), std::invalid_argument);
    CHECK_THROWS_AS((void)tau::edge::parse_dns_upstream("dns.google:53"), std::invalid_argument);
    CHECK_THROWS_AS((void)tau::edge::parse_dns_upstream("1.1.1.1:0"), std::invalid_argument);
    CHECK_THROWS_AS((void)tau::edge::parse_dns_upstream("1.1.1.1:"), std::invalid_argument);
    CHECK_THROWS_AS((void)tau::edge::parse_dns_upstream("1.1.1.1:99999"), std::invalid_argument);
    CHECK_THROWS_AS((void)tau::edge::parse_dns_upstream("[::1"), std::invalid_argument);
    CHECK_THROWS_AS((void)tau::edge::parse_dns_upstream(""), std::invalid_argument);
}

TEST_CASE("dns hijack: make_dns_servfail keeps the ID and question")
{
    const auto query = make_query(0xbeef, "example.com");
    const auto reply = tau::edge::make_dns_servfail(query);
    REQUIRE(reply);
    CHECK(reply->size() == query.size());
    CHECK(u16(*reply, 0) == 0xbeef);
    CHECK(std::to_integer<unsigned>((*reply)[2]) == 0x81); // QR, RD
    CHECK(std::to_integer<unsigned>((*reply)[3]) == 0x82); // RA, SERVFAIL
    CHECK(u16(*reply, 4) == 1);
    CHECK(!tau::edge::make_dns_servfail(std::span(query).first(5)));
    CHECK(!tau::edge::make_dns_servfail(make_answer(query, false))); // never answer a response
}
