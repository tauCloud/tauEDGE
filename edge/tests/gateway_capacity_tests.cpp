// Keep the listener reading real UDP packets while one handler deliberately withholds receive().
#include <pace/net.hpp>
#include <pace/runtime.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <doctest/doctest.h>
#include <edge/services/gateway/udp.hpp>

namespace
{
using namespace std::chrono_literals;
namespace gateway = tau::edge::services::gateway;

class gated_echo final : public tau::edge::session_handler
{
public:
    gated_echo(pace::io_context& io, std::uint16_t paused_port)
        : permits(io, 1)
        , paused_port_(paused_port)
    {
    }

    pace::task<void> handle_stream(tau::edge::session_meta, std::unique_ptr<tau::edge::stream>) override
    {
        FAIL("unexpected stream");
        co_return;
    }

    pace::task<void> handle_datagram(
        tau::edge::session_meta meta,
        std::unique_ptr<tau::edge::datagram_session> client
    ) override
    {
        ++sessions;
        if (!paused_port_ && sessions > 1)
        {
            // Only the first handler reads the single-consumer gate. The others
            // simulate outstanding handshakes until the listener cancels them.
            co_await pace::sleep_for(60s);
            co_return;
        }
        std::array<std::byte, 4096> buffer{};
        for (;;)
        {
            if (!paused_port_ || meta.source.port == paused_port_)
            {
                if (!(co_await permits.receive()).value_or(false))
                {
                    co_return;
                }
            }
            const auto packet = co_await client->receive(buffer);
            const auto payload = std::span(buffer).first(packet.size);
            if (pace::as_string_view(payload) == "finish")
            {
                co_return;
            }
            co_await client->send(packet.peer, payload);
        }
    }

    pace::channel<bool> permits;
    std::size_t sessions = 0;

private:
    std::uint16_t paused_port_;
};

pace::task<void> expect_echo(pace::udp::socket& client, std::string_view expected)
{
    const auto reply = co_await client.receive();
    CHECK(pace::as_string_view(reply.data) == expected);
}

void check_capacity(std::size_t count, std::size_t size, bool cold = false)
{
    pace::run(
        [=](pace::io_context& io) -> pace::task<void>
        {
            pace::udp::socket paused(io, {"127.0.0.1", 0});
            pace::udp::socket active(io, {"127.0.0.1", 0});
            pace::udp::socket newcomer(io, {"127.0.0.1", 0});
            gated_echo handler(io, paused.local_endpoint().port);
            auto pool =
                std::make_shared<gateway::upstream_pool>("fixed", std::vector<tau::edge::target>{{"127.0.0.1", 53}});
            auto listener = gateway::make_udp(io, "udp", {"127.0.0.1", 0}, pool, handler, 2);
            const auto* metrics = dynamic_cast<const gateway::udp_metrics*>(listener.get());
            REQUIRE(metrics);
            const pace::udp::endpoint address{"127.0.0.1", listener->bound_address().port};
            // Wait for each packet to reach the listener. Kernel socket buffer sizes must not decide this test.
            const auto send = [&](pace::udp::socket& client, std::string_view payload) -> pace::task<void>
            {
                const auto before = metrics->status().received_packets;
                co_await client.send_to(pace::as_bytes(payload), address);
                while (metrics->status().received_packets == before)
                {
                    co_await pace::yield();
                }
            };
            const auto payload = [=](std::size_t index) { return std::string(size, static_cast<char>('A' + index)); };
            co_await pace::with_task_group(
                {.deadline = pace::deadline::after(10s)},
                [&](pace::task_group& group) -> pace::task<void>
                {
                    auto running = group.spawn(listener->run());
                    if (!cold)
                    {
                        co_await send(paused, "ready");
                        REQUIRE(handler.permits.try_send(true) == pace::send_status::sent);
                        co_await expect_echo(paused, "ready");
                    }
                    for (std::size_t i = 0; i < count; ++i)
                    {
                        co_await send(paused, payload(i));
                    }
                    CHECK(metrics->status().active_clients == 1);
                    CHECK(metrics->status().dropped_packets == 0);
                    co_await send(paused, "!");
                    CHECK(metrics->status().queue_drops == 1);

                    // The full queue does not consume the other client's capacity. At the listener limit
                    // an unknown sender is rejected, while an established mapping keeps working.
                    co_await send(active, "first");
                    co_await expect_echo(active, "first");
                    co_await send(newcomer, "rejected");
                    CHECK(metrics->status().active_clients == 2);
                    CHECK(metrics->status().client_limit_drops == 1);
                    co_await send(active, "still live");
                    co_await expect_echo(active, "still live");
                    CHECK(handler.sessions == 2);

                    // Release exactly one read at a time. All original packets survived in order, and a
                    // new packet can be accepted once the queue drains.
                    for (std::size_t i = 0; i < count; ++i)
                    {
                        REQUIRE(handler.permits.try_send(true) == pace::send_status::sent);
                        co_await expect_echo(paused, payload(i));
                    }
                    co_await send(paused, "resumed");
                    REQUIRE(handler.permits.try_send(true) == pace::send_status::sent);
                    co_await expect_echo(paused, "resumed");
                    CHECK(handler.sessions == 2);

                    co_await send(active, "finish");
                    while (metrics->status().active_clients == 2)
                    {
                        co_await pace::yield();
                    }
                    CHECK(metrics->status().active_clients == 1);
                    co_await send(newcomer, "admitted");
                    co_await expect_echo(newcomer, "admitted");
                    CHECK(handler.sessions == 3);
                    CHECK(metrics->status().active_clients == 2);
                    CHECK(metrics->status().received_packets == count + (cold ? 7 : 8));
                    CHECK(metrics->status().dropped_packets == 2);
                    CHECK(pool->status().front().selections == 3);

                    listener->stop();
                    co_await std::move(running);
                    CHECK(metrics->status().active_clients == 0);
                }
            );
        }
    );
}
} // namespace

TEST_CASE("gateway: UDP queue holds 32 packets and recovers without evicting clients at capacity")
{
    check_capacity(32, 1);
}

TEST_CASE("gateway: UDP queue holds 64 KiB and recovers without evicting clients at capacity")
{
    check_capacity(16, 4096);
}

TEST_CASE("gateway: a cold UDP session can buffer one handshake burst within both limits")
{
    check_capacity(64, 1200, true);
    check_capacity(24, 4096, true);
}

TEST_CASE("gateway: UDP handshake slots are bounded and returned after a failed open")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            gated_echo handler(io, 0);
            auto pool =
                std::make_shared<gateway::upstream_pool>("fixed", std::vector<tau::edge::target>{{"127.0.0.1", 53}});
            auto listener = gateway::make_udp(io, "udp", {"127.0.0.1", 0}, pool, handler);
            const auto* metrics = dynamic_cast<const gateway::udp_metrics*>(listener.get());
            REQUIRE(metrics);
            const pace::udp::endpoint address{"127.0.0.1", listener->bound_address().port};
            std::vector<pace::udp::socket> clients;
            clients.reserve(33);
            const auto send = [&]() -> pace::task<void>
            {
                const auto before = metrics->status().received_packets;
                co_await clients.back().send_to(pace::as_bytes("x"), address);
                while (metrics->status().received_packets == before)
                {
                    co_await pace::yield();
                }
            };
            co_await pace::with_task_group(
                {.deadline = pace::deadline::after(15s)},
                [&](pace::task_group& group) -> pace::task<void>
                {
                    auto running = group.spawn(listener->run());
                    for (int i = 0; i < 33; ++i)
                    {
                        clients.emplace_back(io, pace::udp::endpoint{"127.0.0.1", 0});
                        for (int n = 0; n < 33; ++n)
                        {
                            co_await send();
                        }
                    }
                    CHECK(metrics->status().active_clients == 33);
                    CHECK(metrics->status().queue_drops == 1);
                    // Release one waiting handler without consuming any datagrams.
                    REQUIRE(handler.permits.try_send(false) == pace::send_status::sent);
                    while (metrics->status().active_clients == 33)
                    {
                        co_await pace::yield();
                    }
                    co_await send();
                    CHECK(metrics->status().active_clients == 32);
                    CHECK(metrics->status().queue_drops == 1);
                    listener->stop();
                    co_await std::move(running);
                }
            );
        }
    );
}
