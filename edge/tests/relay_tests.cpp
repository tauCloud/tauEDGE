#include <pace/net.hpp>
#include <pace/runtime.hpp>
#include "fakes.hpp"

#include <array>
#include <chrono>
#include <memory>
#include <string>
#include <vector>

#include <doctest/doctest.h>
#include <edge/core/outbound/direct.hpp>
#include <edge/core/relay.hpp>

using namespace std::chrono_literals;
using tau::edge::session_meta;
using tau::edge::testing::to_bytes;
using tau::edge::testing::to_text;

TEST_CASE("relay handler: TCP session through the direct outbound, with half-close")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto listener = pace::tcp::listen(io, {"127.0.0.1", 0});
            const auto port = listener.local_endpoint().port;
            io.spawn(tau::edge::testing::tcp_echo_server(std::move(listener)));

            tau::edge::direct_outbound direct;
            tau::edge::relay_handler handler(direct);
            auto [app, inbound] = tau::edge::testing::make_stream_pair(io);
            const session_meta session{
                .id = 7,
                .transport = tau::edge::network::tcp,
                .destination = {"127.0.0.1", port},
            };
            co_await pace::with_task_group(
                [&](pace::task_group& group) -> pace::task<void>
                {
                    auto done = group.spawn(handler.handle_stream(session, std::move(inbound)));
                    co_await app->write_all(pace::as_bytes("hello through the relay"));
                    const auto echoed = co_await pace::read_exact(*app, 23);
                    CHECK(to_text(echoed) == "hello through the relay");
                    // Our FIN reaches the echo server, whose FIN comes back as EOF.
                    co_await app->shutdown_write();
                    std::array<std::byte, 16> buffer{};
                    CHECK(co_await app->read_some(buffer) == 0);
                    co_await std::move(done);
                }
            );
        }
    );
}

#ifndef TAUEDGE_GATEWAY_ONLY
TEST_CASE("relay handler: protocol downloads drain a large reply after the request FIN")
{
    std::string protocol;
    SUBCASE("AnyTLS")
    {
        protocol = "anytls";
    }
    SUBCASE("VLESS")
    {
        protocol = "vless";
    }
    SUBCASE("Hysteria 2")
    {
        protocol = "hysteria2";
    }
    pace::run(
        [&protocol](pace::io_context& io) -> pace::task<void>
        {
            auto listener = pace::tcp::listen(io, {"127.0.0.1", 0});
            tau::edge::direct_outbound direct;
            tau::edge::relay_handler handler(direct);
            auto [app, inbound] = tau::edge::testing::make_stream_pair(io);
            const session_meta session{
                .inbound_type = protocol,
                .destination = {"127.0.0.1", listener.local_endpoint().port},
            };
            co_await pace::with_task_group(
                [&](pace::task_group& group) -> pace::task<void>
                {
                    auto done = group.spawn(handler.handle_stream(session, std::move(inbound)));
                    auto origin = co_await listener.accept();
                    co_await app->write_all(pace::as_bytes("get"));
                    co_await app->shutdown_write();
                    CHECK(to_text(co_await pace::read_exact(origin, 3)) == "get");
                    std::array<std::byte, 1> end{};
                    CHECK(co_await origin.read_some(end) == 0);
                    std::vector<std::byte> reply(1024 * 1024 + 19);
                    for (std::size_t i = 0; i < reply.size(); ++i)
                    {
                        reply[i] = static_cast<std::byte>(i % 251);
                    }
                    auto send = group.spawn(origin.write_all(reply));
                    std::vector<std::byte> received(reply.size());
                    co_await pace::read_exact(*app, received);
                    CHECK(received == reply);
                    co_await std::move(send);
                    co_await origin.shutdown_write();
                    CHECK(co_await app->read_some(end) == 0);
                    co_await std::move(done);
                }
            );
        }
    );
}

TEST_CASE("relay handler: AnyTLS idle and half-close timers release both pumps")
{
    for (bool half_close : {false, true})
    {
        pace::run(
            [half_close](pace::io_context& io) -> pace::task<void>
            {
                auto listener = pace::tcp::listen(io, {"127.0.0.1", 0});
                tau::edge::direct_outbound direct;
                tau::edge::relay_handler_options options;
                if (half_close)
                {
                    options.tcp.linger = 50ms;
                }
                else
                {
                    options.tcp.idle_timeout = 50ms;
                }
                tau::edge::relay_handler handler(direct, options);
                auto [app, inbound] = tau::edge::testing::make_stream_pair(io);
                const session_meta session{
                    .inbound_type = "anytls",
                    .destination = {"127.0.0.1", listener.local_endpoint().port},
                };
                if (half_close)
                {
                    co_await app->shutdown_write();
                }
                co_await pace::with_deadline(
                    pace::deadline::after(5s),
                    [&]() -> pace::task<void> { co_await handler.handle_stream(session, std::move(inbound)); }
                );
                auto origin = co_await listener.accept();
                std::array<std::byte, 1> end{};
                CHECK(co_await origin.read_some(end) == 0);
                CHECK(co_await app->read_some(end) == 0);
            }
        );
    }
}
#endif

TEST_CASE("relay handler: a failed connect closes the client and does not throw")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto listener = pace::tcp::listen(io, {"127.0.0.1", 0});
            const auto port = listener.local_endpoint().port;
            listener.close();

            tau::edge::direct_outbound direct;
            tau::edge::relay_handler handler(direct);
            auto [app, inbound] = tau::edge::testing::make_stream_pair(io);
            co_await handler.handle_stream(
                {.id = 8, .transport = tau::edge::network::tcp, .destination = {"127.0.0.1", port}},
                std::move(inbound)
            );
            std::array<std::byte, 16> buffer{};
            CHECK(co_await app->read_some(buffer) == 0);
        }
    );
}

TEST_CASE("relay handler: UDP session round trip, then the client ends it")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            pace::udp::socket server(io, {"127.0.0.1", 0});
            const auto port = server.local_endpoint().port;
            io.spawn(tau::edge::testing::udp_echo_server(std::move(server)));

            tau::edge::direct_outbound direct;
            tau::edge::relay_handler handler(direct);
            auto client = std::make_unique<tau::edge::testing::fake_datagram_session>(io);
            auto& fake = *client;
            const session_meta session{
                .id = 9,
                .transport = tau::edge::network::udp,
                .destination = {"127.0.0.1", port},
            };
            co_await pace::with_task_group(
                [&](pace::task_group& group) -> pace::task<void>
                {
                    auto done = group.spawn(handler.handle_datagram(session, std::move(client)));
                    fake.inject({"127.0.0.1", port}, to_bytes("one"));
                    fake.inject({"127.0.0.1", port}, to_bytes("two"));
                    for (const std::string expected : {"one", "two"})
                    {
                        const auto reply = co_await fake.next_sent();
                        REQUIRE(reply);
                        CHECK(to_text(reply->payload) == expected);
                        CHECK(reply->peer == tau::edge::target{"127.0.0.1", port});
                    }
                    fake.close();
                    co_await std::move(done);
                }
            );
        }
    );
}

TEST_CASE("relay handler: an idle UDP session times out and closes the client")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            tau::edge::direct_outbound direct;
            tau::edge::relay_handler handler(direct, {.udp_idle_timeout = 100ms});
            auto client = std::make_unique<tau::edge::testing::fake_datagram_session>(io);
            const auto start = std::chrono::steady_clock::now();
            co_await handler.handle_datagram(
                {.id = 10, .transport = tau::edge::network::udp, .destination = {"127.0.0.1", 9}},
                std::move(client)
            );
            const auto elapsed = std::chrono::steady_clock::now() - start;
            CHECK(elapsed >= 90ms);
            CHECK(elapsed < 2s);
        }
    );
}

TEST_CASE("pump_datagrams: each direction forwards only the received prefix, including empty datagrams")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            using tau::edge::testing::fake_datagram_session;
            fake_datagram_session client(io), remote(io);
            co_await pace::with_task_group(
                [&](pace::task_group& group) -> pace::task<void>
                {
                    auto done = group.spawn(tau::edge::pump_datagrams(client, remote, 2s));
                    for (const auto size : {65535U, 1U, 0U, 1400U, 42U})
                    {
                        const std::vector<std::byte> upstream(size, std::byte{0xa5});
                        const std::vector<std::byte> downstream(size, std::byte{0x5a});
                        client.inject({"127.0.0.1", 1234}, upstream);
                        remote.inject({"127.0.0.1", 4321}, downstream);
                        const auto request = co_await remote.next_sent();
                        const auto reply = co_await client.next_sent();
                        REQUIRE(request);
                        REQUIRE(reply);
                        CHECK(request->payload == upstream);
                        CHECK(reply->payload == downstream);
                    }
                    client.close();
                    co_await std::move(done);
                    CHECK(remote.closed());
                }
            );
        }
    );
}

TEST_CASE("pump_datagrams: activity keeps a session alive past the idle timeout")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            pace::udp::socket server(io, {"127.0.0.1", 0});
            const auto port = server.local_endpoint().port;
            io.spawn(tau::edge::testing::udp_echo_server(std::move(server)));

            tau::edge::direct_outbound direct;
            tau::edge::testing::fake_datagram_session client(io);
            auto remote = co_await direct.open_datagram({.transport = tau::edge::network::udp});
            co_await pace::with_task_group(
                [&](pace::task_group& group) -> pace::task<void>
                {
                    auto done = group.spawn(tau::edge::pump_datagrams(client, *remote, 150ms));
                    for (int round = 0; round < 4; ++round)
                    {
                        co_await pace::sleep_for(80ms);
                        client.inject({"127.0.0.1", port}, to_bytes("keepalive"));
                        const auto reply = co_await client.next_sent();
                        REQUIRE(reply);
                    }
                    CHECK(!client.closed());  // 320 ms in, alive thanks to traffic
                    co_await std::move(done); // then idle: ends on its own
                    CHECK(client.closed());
                }
            );
        }
    );
}
