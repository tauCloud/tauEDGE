#ifndef TAUEDGE_GATEWAY_ONLY
#include <pace/http1/protocol.hpp>
#include <pace/runtime.hpp>
#include "config_test_support.hpp"
#include "outbound_test_support.hpp"

#include <chrono>
#include <cstdint>
#include <format>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include <doctest/doctest.h>
#include <edge/backend/client.hpp>
#include <edge/backend/ledger.hpp>
#include <edge/core/outbound/socks.hpp>
#include <edge/node/node.hpp>
#include <glaze/json.hpp>

namespace
{
using namespace std::chrono_literals;
using namespace tau::edge::testing;
using tau::edge::socks_outbound;
using tau::edge::node::edge_node;
namespace backend = tau::edge::backend;
namespace config = tau::edge::config;

struct control_plane
{
    std::uint64_t revision = 1;
    unsigned quota = 64;
    bool acknowledge = false;
    bool registered = false;
    bool announced_added = false;
    bool announced_failed = false;
    bool fetched_before_listen = false;
    bool revalidated = false;
    bool mismatched = false;
    bool recovered_base = false;
    bool applied_delta = false;
    std::uint64_t status_revision = 0;
    std::vector<backend::traffic_batch> reports;

    pace::http::response handle(const pace::http::request& request, const edge_node& node)
    {
        if (request.method == "GET" && request.target == "/api/v1/edge/test/config")
        {
            const auto tag = std::format("\"{}\"", revision);
            const auto previous = request.header("If-None-Match");
            fetched_before_listen |= previous.empty() && !node.listening("proxy");
            if (previous == tag)
            {
                revalidated = true;
                return pace::http::text("", 304);
            }
            if (revision == 2 && !previous.empty() && !mismatched)
            {
                mismatched = true;
                return pace::http::json(R"({"base_revision":42,"revision":43,"limits":[{"id":"team"}]})");
            }
            recovered_base |= revision == 2 && previous.empty() && mismatched;
            const bool incremental = revision == 2 && previous == "\"1\"";
            applied_delta |= incremental && quota == 16;
            auto reply = pace::http::json(
                std::format(
                    R"({{{}"revision":{},"limits":[{{"id":"team","quota_bytes":{},"max_sessions":{}}}]}})",
                    incremental ? "\"base_revision\":1," : "",
                    revision,
                    quota,
                    revision == 1 ? 2 : 1
                )
            );
            reply.headers.push_back({"ETag", tag});
            return reply;
        }
        if (request.method == "POST" && request.target == "/api/v1/edge/register")
        {
            registered = true;
            announced_added |= request.body.contains("\"added-proxy\"");
            announced_failed |= request.body.contains("\"failed-proxy\"");
            return pace::http::text("", 204);
        }
        if (request.method == "POST" && request.target == "/api/v1/edge/test/status")
        {
            backend::heartbeat heartbeat{};
            if (!glz::read_json(heartbeat, request.body))
            {
                status_revision = heartbeat.revision;
            }
            return pace::http::text("", 204);
        }
        if (request.method == "POST" && request.target == "/api/v1/edge/test/traffic")
        {
            backend::traffic_batch batch;
            if (!glz::read_json(batch, request.body))
            {
                const auto seq = acknowledge ? batch.seq : batch.seq + 1;
                reports.push_back(std::move(batch));
                return pace::http::json(std::format(R"({{"seq":{}}})", seq));
            }
        }
        return pace::http::text("", 400);
    }
};

std::shared_ptr<const config::edge_config> local_settings(const temp_directory& dir, std::uint16_t port)
{
    auto settings = std::make_shared<config::edge_config>();
    settings->node.id = "test";
    settings->node.services = std::vector<std::string>{"proxy"};
    auto& proxy = settings->inbound.emplace_back();
    proxy.tag = "proxy";
    proxy.type = "socks";
    proxy.listen = "127.0.0.1:0";
    proxy.users = std::vector<config::user_config>{
        {.username = "alice", .password = "test", .account_id = "team", .device_id = "phone"}
    };
    // Local policy alone denies access. Only the remote limits or their authenticated cache can grant it.
    settings->account = std::vector<config::account_config>{{.id = "team", .blocked = true}};
    settings->accounting = config::accounting_config{(dir.path() / "state.json").string(), "50ms"};
    settings->backend = config::backend_config{
        .url = std::format("http://127.0.0.1:{}/api/v1", port),
        .token_file = dir.write("token", "node-secret\n").string(),
        .managed = {"limits"},
        .sync_interval = "50ms",
        .report_interval = "50ms",
        .enabled = true,
    };
    return settings;
}

pace::task<void> wait_for(auto ready)
{
    while (!ready())
    {
        co_await pace::sleep_for(5ms);
    }
}

pace::task<void> with_node(std::shared_ptr<const config::edge_config> settings, auto body)
{
    pace::runtime workers(1);
    auto result = edge_node::create(std::move(settings), {.tun = false});
    REQUIRE_MESSAGE(result, (result ? "" : result.error()));
    auto& node = **result;
    co_await pace::with_task_group(
        {.deadline = pace::deadline::after(15s)},
        [&](pace::task_group& group) -> pace::task<void>
        {
            auto serving = group.spawn(node.run(workers));
            co_await body(group, node);
            node.stop();
            co_await std::move(serving);
            group.cancel();
        }
    );
}

socks_outbound client(const edge_node& node)
{
    const auto endpoint = node.listening("proxy");
    REQUIRE(endpoint);
    return socks_outbound("client", {.server = {"127.0.0.1", endpoint->port}, .username = "alice", .password = "test"});
}
} // namespace

TEST_CASE("backend node: managed limits, matching traffic receipts and offline recovery over loopback")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            temp_directory dir;
            auto listener = pace::tcp::listen(io, {"127.0.0.1", 0});
            const auto settings = local_settings(dir, listener.local_endpoint().port);
            const auto echo = tcp_session("127.0.0.1", start_tcp_echo(io));
            const std::vector<tau::edge::traffic_record> expected{{"team", "phone", "proxy", "alice", 1, 3, 3}};
            control_plane backend;
            co_await with_node(
                settings,
                [&](pace::task_group& group, edge_node& node) -> pace::task<void>
                {
                    (void)group.spawn(
                        pace::http1::serve(
                            listener,
                            [&](const pace::http::request& request) { return backend.handle(request, node); }
                        )
                    );
                    co_await wait_for([&] { return node.listening("proxy") && node.status().backend_revision == 1; });
                    CHECK(backend.fetched_before_listen);
                    auto socks = client(node);
                    auto existing = co_await socks.connect(echo);
                    CHECK(co_await round_trip(*existing, "a") == "a");
                    co_await wait_for([&]
                                      { return !backend.reports.empty() && !node.status().last_report_error.empty(); });
                    CHECK(node.status().last_report_seq == 0);
                    CHECK(backend.reports.front().seq == 1);

                    // New traffic must wait behind the frozen unacknowledged batch.
                    CHECK(co_await round_trip(*existing, "b") == "b");
                    backend.acknowledge = true;
                    co_await wait_for([&] { return node.status().last_report_seq >= 2 && backend.revalidated; });
                    CHECK(node.status().last_report_error.empty());
                    REQUIRE(backend.reports.size() >= 3);
                    CHECK(backend.reports[0] == backend.reports[1]);
                    CHECK(backend.reports.back().seq == 2);
                    CHECK(backend.registered);

                    auto changed = std::make_shared<config::edge_config>(*settings);
                    auto extra = changed->inbound.front();
                    extra.tag = "failed-proxy";
                    extra.listen = std::format("127.0.0.1:{}", listener.local_endpoint().port);
                    changed->inbound.push_back(extra);
                    CHECK_FALSE((co_await node.apply(changed)).applied);
                    changed->inbound.back().tag = "added-proxy";
                    changed->inbound.back().listen = "127.0.0.1:0";
                    REQUIRE((co_await node.apply(changed)).applied);
                    co_await wait_for([&] { return backend.announced_added; });
                    CHECK_FALSE(backend.announced_failed);

                    const auto generation = node.generation();
                    backend.revision = 2;
                    backend.quota = 0; // Invalid even though the revision is newer.
                    co_await wait_for([&] { return !node.status().last_sync_error.empty(); });
                    CHECK(node.status().backend_revision == 1);
                    CHECK(backend.recovered_base);
                    CHECK(node.generation() == generation);
                    backend.quota = 16;
                    co_await wait_for(
                        [&]
                        {
                            const auto status = node.status();
                            return status.backend_revision == 2 && backend.status_revision == 2
                                   && status.last_sync_error.empty();
                        }
                    );
                    REQUIRE(node.listening("proxy"));
                    CHECK(backend.applied_delta);
                    CHECK(node.listening("proxy")->port == socks.options().server.port);
                    CHECK(co_await round_trip(*existing, "c") == "c");

                    const auto installed = node.generation();
                    backend.revision = 1;
                    backend.quota = 64;
                    co_await wait_for([&] { return !node.status().last_sync_error.empty(); });
                    CHECK(node.status().backend_revision == 2);
                    CHECK(node.generation() == installed);
                    auto denied = co_await socks.connect(echo);
                    CHECK(co_await failure_of(round_trip(*denied, "second session")));
                    CHECK(node.sessions().traffic() == expected);
                }
            );

            listener.close();
            co_await with_node(
                settings,
                [&](pace::task_group&, edge_node& node) -> pace::task<void>
                {
                    co_await wait_for([&]
                                      { return node.listening("proxy") && !node.status().last_sync_error.empty(); });
                    CHECK(node.status().backend_revision == 2);
                    CHECK(node.sessions().traffic() == expected);
                    auto socks = client(node);
                    auto restored = co_await socks.connect(echo);
                    CHECK(co_await round_trip(*restored, "ok") == "ok");
                    auto denied = co_await socks.connect(echo);
                    CHECK(co_await failure_of(round_trip(*denied, "second session")));
                }
            );
        }
    );
}
#endif
