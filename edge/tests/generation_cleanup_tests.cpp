#include <pace/http1/protocol.hpp>
#include <pace/net.hpp>
#include <pace/runtime.hpp>
#include "route_fakes.hpp"

#include <algorithm>
#include <chrono>
#include <format>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#include <doctest/doctest.h>
#include <edge/config/config.hpp>
#include <edge/core/detail/context_pool.hpp>
#include <edge/core/log.hpp>
#include <edge/core/outbound/anytls.hpp>
#include <edge/core/outbound/hysteria2.hpp>
#include <edge/node/node.hpp>
#include <edge/node/pipeline.hpp>

using namespace std::chrono_literals;

namespace
{
using tau::edge::node::pipeline;

std::unique_ptr<pipeline> generation(std::string_view extra)
{
    auto parsed = tau::edge::config::parse(std::string(R"(
[node]
id = "cleanup"
roles = ["client"]

[[inbound]]
tag = "local"
type = "mixed"
listen = "127.0.0.1:0"

[[outbound]]
tag = "direct"
type = "direct"
)") + std::string(extra));
    REQUIRE_MESSAGE(parsed, (parsed ? "" : parsed.error().front().message));
    return std::make_unique<pipeline>(std::make_shared<const tau::edge::config::edge_config>(std::move(*parsed)));
}

pace::task<void> await_retirement(pipeline& old)
{
    while (!old.try_retire())
    {
        co_await pace::sleep_for(1ms);
    }
}

pace::task<void> make_clients(pipeline& old)
{
    auto& tls = dynamic_cast<tau::edge::anytls_outbound&>(old.outbounds().at("tls"));
    auto& quic = dynamic_cast<tau::edge::hysteria2_outbound&>(old.outbounds().at("quic"));
    (void)tls.client();
    (void)co_await quic.client();
}
} // namespace

TEST_CASE("generation: a cancelled DNS waiter leaves its detour pinned until the upstream query ends")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            pace::udp::socket server(io, {"127.0.0.1", 0});
            auto old = generation(
                std::format(
                    R"(
[[dns.servers]]
tag = "plain"
address = "udp://127.0.0.1:{}"
)",
                    server.local_endpoint().port
                )
            );
            REQUIRE(old->requires_shutdown());
            REQUIRE(old->dns());
            co_await pace::with_task_group(
                {.deadline = pace::deadline::after(5s)},
                [&](pace::task_group& group) -> pace::task<void>
                {
                    pace::cancellation_source stop;
                    auto waiter = group.spawn(
                        [&]() -> pace::task<void>
                        {
                            try
                            {
                                (void)co_await pace::with_cancellation(
                                    stop.token(),
                                    old->dns()->resolve("example.test", tau::edge::query_strategy::ipv4_only)
                                );
                                FAIL("lookup should have been cancelled");
                            }
                            catch (const std::system_error& error)
                            {
                                CHECK(error.code() == std::errc::operation_canceled);
                            }
                        }
                    );
                    const auto query = co_await server.receive();
                    stop.request_cancellation();
                    co_await std::move(waiter);
                    CHECK_FALSE(old->try_retire());
                    auto answer = tau::edge::testing::fake_dns_answer(query.data, {}, true);
                    REQUIRE(answer);
                    co_await server.send_to(*answer, query.sender);
                    co_await await_retirement(*old);
                }
            );
        }
    );
}

TEST_CASE("generation: an active urltest probe is cancelled and joined before retiring its members")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto server = pace::tcp::listen(io, {"127.0.0.1", 0});
            auto old = generation(
                std::format(
                    R"(
[[outbound]]
tag = "best"
type = "urltest"
outbounds = ["direct"]
url = "http://127.0.0.1:{}/probe"
interval = "1h"
)",
                    server.local_endpoint().port
                )
            );
            REQUIRE(old->requires_shutdown());
            const tau::edge::session_meta meta{.transport = tau::edge::network::udp, .destination = {"127.0.0.1", 53}};
            auto path = co_await old->outbounds().at("best").open_datagram(meta);
            path->close();
            path.reset();
            auto probe = co_await pace::with_deadline(pace::deadline::after(5s), server.accept());
            // Withhold the HTTP response so that the probe still borrows its outbound.
            CHECK_FALSE(old->try_retire());
            co_await pace::with_deadline(pace::deadline::after(5s), await_retirement(*old));
            old.reset();
        }
    );
}

TEST_CASE("generation: pooled proxy clients retire on both the caller and a separate running worker")
{
    pace::io_context worker;
    auto old = generation(R"(
[[outbound]]
tag = "tls"
type = "anytls"
server = "127.0.0.1:443"
password = "test-only"
tls = { insecure = true }

[[outbound]]
tag = "quic"
type = "hysteria2"
server = "127.0.0.1:443"
password = "test-only"
tls = { insecure = true }
)");

    struct background_worker
    {
        pace::io_context& context;
        std::thread thread;

        ~background_worker()
        {
            context.stop();
            thread.join();
        }
    } running{worker, std::thread([&] { worker.run(); })};

    pace::run(
        [&]() -> pace::task<void>
        {
            REQUIRE(old->requires_shutdown());
            co_await make_clients(*old);
            co_await pace::on(worker, make_clients(*old));
            CHECK_FALSE(old->try_retire());
            co_await pace::with_deadline(pace::deadline::after(5s), await_retirement(*old));
            old.reset();
        }
    );
}

TEST_CASE("generation: a stopped worker keeps its resources until shutdown")
{
    pace::io_context worker;
    auto resource = std::make_shared<int>(1);
    {
        tau::edge::detail::context_pool<std::shared_ptr<int>> pool;
        (void)pool.insert(worker, std::make_unique<std::shared_ptr<int>>(resource));
        REQUIRE(pool.find(worker));
        worker.stop();
        CHECK_FALSE(pool.try_retire());
        CHECK(resource.use_count() == 2);
        CHECK_THROWS_AS((void)pool.find(worker), std::system_error);
        CHECK_THROWS_AS(pool.insert(worker, std::make_unique<std::shared_ptr<int>>(resource)), std::system_error);
    }
    CHECK(resource.use_count() == 1);
}
