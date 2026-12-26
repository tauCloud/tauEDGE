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
#include <edge/node/node.hpp>
#include <edge/node/pipeline.hpp>

using namespace std::chrono_literals;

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
                    std::vector<std::weak_ptr<tau::edge::node::pipeline>> retired;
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
