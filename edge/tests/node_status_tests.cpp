#include <pace/net.hpp>
#include <pace/runtime.hpp>
#include "config_test_support.hpp"

#include <chrono>
#include <format>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include <doctest/doctest.h>
#include <edge/config/reload.hpp>
#include <edge/node/node.hpp>

using namespace std::chrono_literals;

namespace
{
namespace node = tau::edge::node;
namespace config = tau::edge::config;

std::string forwarding(std::string_view id, unsigned port)
{
    return std::format(
        R"(
[node]
id = "{}"
services = ["gateway"]
[[inbound]]
tag = "forward"
type = "tcp"
listen = "127.0.0.1:{}"
target = "127.0.0.1:1"
)",
        id,
        port
    );
}
} // namespace

TEST_CASE(
    "node: failed binding retains applied revision, unchanged reload retries it and restart flags clear on revert"
)
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            tau::edge::testing::temp_directory root;
            auto path = root.write("edge.toml", forwarding("original", 0));
            auto source = config::config_source::open(path, {&io}, {.extra = node::check});
            REQUIRE(source);
            pace::runtime workers(1);
            auto created = node::edge_node::create((*source)->current(), {.tun = false});
            REQUIRE(created);
            auto& running = **created;
            co_await pace::with_task_group(
                {.deadline = pace::deadline::after(5s)},
                [&](pace::task_group& group) -> pace::task<void>
                {
                    auto run = group.spawn(running.run(workers));
                    auto follow = group.spawn(running.follow(**source));
                    while (!running.listening("forward") || running.status().applied_revision != 1)
                    {
                        co_await pace::yield();
                    }
                    const auto original = running.listening("forward")->port;
                    auto conflict = pace::tcp::listen(io, {"127.0.0.1", 0});
                    const auto wanted = conflict.local_endpoint().port;
                    root.write("edge.toml", forwarding("changed", wanted));
                    REQUIRE((*source)->reload().revision == 2);
                    while (running.status().last_apply_error.empty())
                    {
                        co_await pace::yield();
                    }
                    const auto failed = running.status();
                    CHECK(failed.published_revision == 2);
                    CHECK(failed.applied_revision == 1);
                    CHECK(failed.generation == 1);
                    CHECK(failed.pending_restart.empty());
                    REQUIRE(running.listening("forward"));
                    CHECK(running.listening("forward")->port == original);

                    conflict.close();
                    REQUIRE((*source)->reload().status == config::reload_status::unchanged);
                    while (running.status().applied_revision != 2)
                    {
                        co_await pace::yield();
                    }
                    const auto applied = running.status();
                    CHECK(applied.generation == 2);
                    CHECK(applied.pending_restart == std::vector<std::string>{"node.id"});
                    CHECK(applied.last_apply_error.empty());
                    REQUIRE(running.listening("forward"));
                    CHECK(running.listening("forward")->port == wanted);

                    root.write("edge.toml", forwarding("original", wanted));
                    REQUIRE((*source)->reload().revision == 3);
                    while (running.status().applied_revision != 3)
                    {
                        co_await pace::yield();
                    }
                    CHECK(running.status().pending_restart.empty());
                    CHECK(running.status().retired_generations == 0);
                    (*source)->stop();
                    running.stop();
                    co_await std::move(follow);
                    co_await std::move(run);
                }
            );
        }
    );
}
