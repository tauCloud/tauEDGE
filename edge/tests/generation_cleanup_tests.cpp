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

TEST_CASE("generation: a live node reclaims DNS and urltest resources after 1000 reloads and the last old stream")
{
    namespace log = tau::edge::log;
    namespace config = tau::edge::config;
    using namespace tau::edge::testing;

    struct restore_level
    {
        log::level previous = log::current_level();

        ~restore_level()
        {
            log::set_level(previous);
        }
    } restore;

    log::set_level(log::level::warn);
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            const std::map<std::string, dns_entry> zone{{"origin.test", {.v4 = {"127.0.0.1"}, .ttl = 60}}};
            fake_dns_server first(io, zone);
            fake_dns_server second(io, zone);
            auto origin = pace::tcp::listen(io, {"127.0.0.1", 0});
            auto health = pace::tcp::listen(io, {"127.0.0.1", 0});
            const auto settings = [&](const fake_dns_server& server, std::string_view path)
            {
                auto parsed = config::parse(
                    std::format(
                        R"(
[node]
id = "reload"
services = ["gateway"]

[[inbound]]
tag = "forward"
type = "tcp"
listen = "127.0.0.1:0"
target = "origin.test:{}"

[[outbound]]
tag = "direct"
type = "direct"

[[outbound]]
tag = "best"
type = "urltest"
outbounds = ["direct"]
url = "http://127.0.0.1:{}/{}"
interval = "1h"

[[dns.servers]]
tag = "resolver"
address = "udp://{}"
strategy = "ipv4_only"

[route]
final = "best"
)",
                        origin.local_endpoint().port,
                        health.local_endpoint().port,
                        path,
                        server.address()
                    )
                );
                REQUIRE_MESSAGE(parsed, (parsed ? "" : parsed.error().front().message));
                return std::make_shared<const config::edge_config>(std::move(*parsed));
            };
            const auto a = settings(first, "a");
            const auto b = settings(second, "b");
            io.spawn(tcp_echo_server(std::move(origin)));
            pace::runtime workers(1);
            auto created = tau::edge::node::edge_node::create(a, {.tun = false});
            REQUIRE_MESSAGE(created, (created ? "" : created.error()));
            auto& running = **created;
            int probes = 0;
            co_await pace::with_task_group(
                {.deadline = pace::deadline::after(30s)},
                [&](pace::task_group& group) -> pace::task<void>
                {
                    (void)group.spawn(
                        pace::http1::serve(
                            health,
                            [&]
                            {
                                ++probes;
                                return pace::http::text("healthy");
                            }
                        )
                    );
                    auto served = group.spawn(running.run(workers));
                    while (!running.listening("forward"))
                    {
                        co_await pace::yield();
                    }
                    const auto address = *running.listening("forward");
                    auto original = co_await pace::tcp::connect(address);
                    co_await original.write_all(pace::as_bytes("before"));
                    REQUIRE(to_text(co_await original.read_exact(6)) == "before");
                    std::vector<std::weak_ptr<pipeline>> retired;
                    for (int i = 0; i < 1000; ++i)
                    {
                        retired.emplace_back(running.current());
                        const auto result = co_await running.apply(i % 2 == 0 ? b : a);
                        REQUIRE_MESSAGE(result.applied, result.error);
                        if (i % 25 == 0)
                        {
                            // Exercise both resolvers and start real measuring loops, including some that will
                            // still be running when the next apply retires their generation.
                            auto fresh = co_await pace::tcp::connect(address);
                            co_await fresh.write_all(pace::as_bytes("new"));
                            REQUIRE(to_text(co_await fresh.read_exact(3)) == "new");
                        }
                    }
                    CHECK(running.generation() == 1001);
                    CHECK(first.log().udp > 0);
                    CHECK(second.log().udp > 0);
                    CHECK(probes > 0);
                    CHECK_FALSE(retired.front().expired());
                    CHECK(running.status().retired_generations > 0);
                    co_await original.write_all(pace::as_bytes("after"));
                    CHECK(to_text(co_await original.read_exact(5)) == "after");
                    original.close();
                    while (running.status().retired_generations != 0)
                    {
                        co_await pace::sleep_for(10ms);
                    }
                    CHECK(running.status().retired_generations == 0);
                    CHECK(std::ranges::all_of(retired, [](const auto& prior) { return prior.expired(); }));
                    running.stop();
                    co_await std::move(served);
                    group.cancel();
                }
            );
        }
    );
}
