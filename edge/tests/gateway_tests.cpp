// Gateway listeners exercised through the node, its router and real loopback sockets.
#include <pace/net.hpp>
#include <pace/runtime.hpp>
#include "fakes.hpp"
#include "inbound_test_support.hpp"
#include "outbound_test_support.hpp"
#include "route_fakes.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <format>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include <doctest/doctest.h>
#include <edge/config/config.hpp>
#include <edge/core/log.hpp>
#include <edge/core/outbound/direct.hpp>
#include <edge/node/node.hpp>

using namespace std::chrono_literals;
using namespace tau::edge::testing;
namespace config = tau::edge::config;
namespace node = tau::edge::node;

namespace
{
std::shared_ptr<const config::edge_config> gateway_config(
    std::string_view transport,
    std::uint16_t target_port,
    std::string_view outbound = "direct"
)
{
    auto parsed = config::parse(
        std::format(
            R"(
[node]
id = "loopback"
services = ["gateway"]

[[inbound]]
tag = "forward"
type = "{}"
listen = "127.0.0.1:0"
target = "127.0.0.1:{}"

[[outbound]]
tag = "direct"
type = "direct"

[[outbound]]
tag = "block"
type = "block"

[route]
final = "block"

[[route.rules]]
inbound = ["forward"]
network = ["{}"]
outbound = "{}"
)",
            transport,
            target_port,
            transport,
            outbound
        )
    );
    REQUIRE_MESSAGE(parsed, (parsed ? "" : parsed.error().front().message));
    auto problems = config::validate(*parsed);
    const auto more = node::check(*parsed);
    problems.insert(problems.end(), more.begin(), more.end());
    for (const auto& problem : problems)
    {
        MESSAGE(problem.path << ": " << problem.message);
    }
    REQUIRE(problems.empty());
    return std::make_shared<const config::edge_config>(std::move(*parsed));
}

std::shared_ptr<config::edge_config> group_config(
    std::string_view transport,
    std::uint16_t first,
    std::uint16_t second,
    std::string_view strategy = "round_robin"
)
{
    auto result = std::make_shared<config::edge_config>(*gateway_config(transport, first));
    auto& listener = result->inbound.front();
    listener.upstream = "web";
    auto& group = result->upstream.emplace().emplace_back();
    group.tag = "web";
    group.strategy = strategy;
    group.targets = {*listener.target, std::format("127.0.0.1:{}", second)};
    listener.target.reset();
    return result;
}

template <class Body>
pace::task<void> with_gateway(std::shared_ptr<const config::edge_config> initial, Body body)
{
    pace::runtime workers(1);
    auto created = node::edge_node::create(std::move(initial), {.tun = false});
    REQUIRE_MESSAGE(created, (created ? "" : created.error()));
    auto& running = **created;
    co_await pace::with_task_group(
        {.deadline = pace::deadline::after(15s)},
        [&](pace::task_group& group) -> pace::task<void>
        {
            auto served = group.spawn(running.run(workers));
            while (!running.listening("forward"))
            {
                co_await pace::yield();
            }
            const auto endpoint = *running.listening("forward");
            REQUIRE(endpoint.address == "127.0.0.1");
            REQUIRE(endpoint.port != 0);
            co_await body(running, endpoint.port);
            running.stop();
            co_await std::move(served);
            CHECK_FALSE(running.listening("forward"));
        }
    );
}

template <class Body>
pace::task<void> with_gateway(std::string_view transport, std::uint16_t target_port, Body body)
{
    return with_gateway(gateway_config(transport, target_port), std::move(body));
}

pace::task<void> replace_members(node::edge_node& running, std::uint16_t target_port)
{
    auto next = std::make_shared<config::edge_config>(running.current()->configuration());
    next->upstream->front().targets = {std::format("127.0.0.1:{}", target_port)};
    const auto port = running.listening("forward")->port;
    const auto result = co_await running.apply(next);
    REQUIRE_MESSAGE(result.applied, result.error);
    CHECK(result.updated == std::vector<std::string>{"forward"});
    CHECK(result.restarted.empty());
    REQUIRE(running.listening("forward"));
    CHECK(running.listening("forward")->port == port);
    const auto status = running.upstream_status("web");
    REQUIRE(status.size() == 1);
    CHECK(status.front().address.port == target_port);
    CHECK(status.front().selections == 0);
}

pace::task<void> retarget(node::edge_node& running, std::string_view transport, std::uint16_t target_port)
{
    const auto port = running.listening("forward")->port;
    const auto result = co_await running.apply(gateway_config(transport, target_port));
    REQUIRE_MESSAGE(result.applied, result.error);
    CHECK(result.updated == std::vector<std::string>{"forward"});
    CHECK(result.restarted.empty());
    REQUIRE(running.listening("forward"));
    CHECK(running.listening("forward")->port == port);
}

pace::task<void> expect_reply(pace::udp::socket& client, const pace::udp::endpoint& gateway, std::string_view text)
{
    const auto reply = co_await client.receive();
    CHECK(reply.sender.address == gateway.address);
    CHECK(reply.sender.port == gateway.port);
    CHECK(to_text(reply.data) == text);
}
} // namespace

TEST_CASE("gateway: TCP round robin and group-only reload preserve an existing connection")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto first = pace::tcp::listen(io, {"127.0.0.1", 0});
            auto second = pace::tcp::listen(io, {"127.0.0.1", 0});
            const auto next = start_tcp_echo(io);
            co_await with_gateway(
                group_config("tcp", first.local_endpoint().port, second.local_endpoint().port),
                [&](node::edge_node& running, std::uint16_t port) -> pace::task<void>
                {
                    const pace::tcp::endpoint gateway{"127.0.0.1", port};
                    auto existing = co_await pace::tcp::connect(gateway);
                    auto peer = co_await first.accept();
                    for (auto* listener : {&second, &first})
                    {
                        auto client = co_await pace::tcp::connect(gateway);
                        auto backend = co_await listener->accept();
                        co_await backend.write_all(pace::as_bytes("ready"));
                        CHECK(to_text(co_await client.read_exact(5)) == "ready");
                    }
                    const auto status = running.upstream_status("web");
                    REQUIRE(status.size() == 2);
                    CHECK(status[0].selections == 2);
                    CHECK(status[1].selections == 1);
                    CHECK(running.upstream_status("unknown").empty());

                    co_await replace_members(running, next);
                    auto fresh = co_await pace::tcp::connect(gateway);
                    CHECK(co_await echo_once(fresh, "new") == "new");
                    co_await existing.write_all(pace::as_bytes("old"));
                    CHECK(to_text(co_await peer.read_exact(3)) == "old");
                }
            );
        }
    );
}

TEST_CASE("gateway: UDP round robin is per client and group-only reload preserves old mappings")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            pace::udp::socket first(io, {"127.0.0.1", 0});
            pace::udp::socket second(io, {"127.0.0.1", 0});
            pace::udp::socket next(io, {"127.0.0.1", 0});
            pace::udp::socket a(io, {"127.0.0.1", 0});
            pace::udp::socket b(io, {"127.0.0.1", 0});
            pace::udp::socket c(io, {"127.0.0.1", 0});
            pace::udp::socket d(io, {"127.0.0.1", 0});
            co_await with_gateway(
                group_config("udp", first.local_endpoint().port, second.local_endpoint().port),
                [&](node::edge_node& running, std::uint16_t port) -> pace::task<void>
                {
                    const pace::udp::endpoint gateway{"127.0.0.1", port};
                    const auto exchange = [&](pace::udp::socket& client,
                                              pace::udp::socket& backend,
                                              std::string_view text) -> pace::task<std::uint16_t>
                    {
                        co_await client.send_to(pace::as_bytes(text), gateway);
                        const auto request = co_await backend.receive();
                        CHECK(to_text(request.data) == text);
                        co_await backend.send_to(request.data, request.sender);
                        co_await expect_reply(client, gateway, text);
                        co_return request.sender.port;
                    };
                    const auto from_a = co_await exchange(a, first, "a");
                    CHECK(co_await exchange(a, first, "again") == from_a);
                    const auto from_b = co_await exchange(b, second, "b");
                    CHECK(co_await exchange(c, first, "c") != from_a);
                    const auto status = running.upstream_status("web");
                    REQUIRE(status.size() == 2);
                    CHECK(status[0].selections == 2);
                    CHECK(status[1].selections == 1);

                    co_await replace_members(running, next.local_endpoint().port);
                    CHECK(co_await exchange(a, first, "old a") == from_a);
                    CHECK(co_await exchange(b, second, "old b") == from_b);
                    CHECK(co_await exchange(d, next, "new") != 0);
                    CHECK(running.upstream_status("web").front().selections == 1);
                }
            );
        }
    );
}

TEST_CASE("gateway: TCP failover retries a refusal but respects policy on the primary and alternate")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto reserved = pace::tcp::listen(io, {"127.0.0.1", 0});
            const auto primary = reserved.local_endpoint().port;
            const auto backup = start_tcp_echo(io);
            const auto initial = group_config("tcp", primary, backup, "failover");
            co_await with_gateway(
                initial,
                [&](node::edge_node& running, std::uint16_t port) -> pace::task<void>
                {
                    reserved.close();
                    const pace::tcp::endpoint gateway{"127.0.0.1", port};
                    auto available = co_await pace::tcp::connect(gateway);
                    CHECK(co_await echo_once(available, "retry") == "retry");

                    for (const auto denied : {primary, backup})
                    {
                        for (const bool reject : {true, false})
                        {
                            auto next = std::make_shared<config::edge_config>(*initial);
                            auto& rules = *next->route->rules;
                            auto& deny = *rules.emplace(rules.begin());
                            deny.port = std::vector<std::uint16_t>{denied};
                            if (reject)
                            {
                                deny.action = "reject";
                            }
                            else
                            {
                                deny.outbound = "block";
                            }
                            const auto result = co_await running.apply(next);
                            REQUIRE_MESSAGE(result.applied, result.error);
                            auto blocked = co_await pace::tcp::connect(gateway);
                            const auto failure = co_await failure_of(echo_once(blocked, "reject"));
                            CHECK((failure == std::errc::connection_reset || failure == std::errc::broken_pipe));
                        }
                    }
                    CHECK(co_await echo_once(available, "still connected") == "still connected");
                }
            );
        }
    );
}

TEST_CASE("gateway: active TCP probes remove a failed primary and restore it after successful probes")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto reserved = pace::tcp::listen(io, {"127.0.0.1", 0});
            const auto primary = reserved.local_endpoint();
            const auto backup = start_tcp_echo(io);
            const auto initial = group_config("tcp", primary.port, backup, "failover");
            co_await with_gateway(
                initial,
                [&](node::edge_node& running, std::uint16_t port) -> pace::task<void>
                {
                    reserved.close();
                    auto next = std::make_shared<config::edge_config>(*initial);
                    auto& group = next->upstream->front();
                    group.health_interval = "20ms";
                    group.health_timeout = "500ms";
                    group.failure_threshold = 2;
                    group.recovery_threshold = 2;
                    const auto result = co_await running.apply(next);
                    REQUIRE_MESSAGE(result.applied, result.error);
                    auto status = running.upstream_status("web");
                    REQUIRE(status.size() == 2);
                    while (status[0].healthy || !status[1].probes)
                    {
                        co_await pace::sleep_for(10ms);
                        status = running.upstream_status("web");
                    }
                    CHECK(status[0].failed_probes >= 2);
                    CHECK(status[1].healthy);
                    const pace::tcp::endpoint gateway{"127.0.0.1", port};
                    auto standby = co_await pace::tcp::connect(gateway);
                    CHECK(co_await echo_once(standby, "backup") == "backup");
                    status = running.upstream_status("web");
                    CHECK(status[0].selections == 0);
                    CHECK(status[1].selections == 1);

                    io.spawn(tcp_echo_server(pace::tcp::listen(io, primary)));
                    while (!status[0].healthy)
                    {
                        co_await pace::sleep_for(10ms);
                        status = running.upstream_status("web");
                    }
                    CHECK(status[0].probes >= status[0].failed_probes + 2);
                    auto fresh = co_await pace::tcp::connect(gateway);
                    CHECK(co_await echo_once(fresh, "recovered") == "recovered");
                    status = running.upstream_status("web");
                    CHECK(status[0].selections == 1);
                    CHECK(status[1].selections == 1);
                }
            );
        }
    );
}

TEST_CASE("gateway: TCP retargets new connections and enforces route changes without interrupting open streams")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto first = pace::tcp::listen(io, {"127.0.0.1", 0});
            const auto second = start_tcp_echo(io);
            pace::tcp::stream existing(io);
            pace::tcp::stream peer(io);
            co_await with_gateway(
                "tcp",
                first.local_endpoint().port,
                [&](node::edge_node& running, std::uint16_t port) -> pace::task<void>
                {
                    const pace::tcp::endpoint gateway{"127.0.0.1", port};
                    existing = co_await pace::tcp::connect(gateway);
                    peer = co_await first.accept();
                    // A server can speak first, without a proxy handshake.
                    co_await peer.write_all(pace::as_bytes("ready"));
                    CHECK(to_text(co_await existing.read_exact(5)) == "ready");

                    co_await retarget(running, "tcp", second);
                    auto fresh = co_await pace::tcp::connect(gateway);
                    CHECK(co_await echo_once(fresh, "second") == "second");
                    co_await existing.write_all(pace::as_bytes("first"));
                    CHECK(to_text(co_await peer.read_exact(5)) == "first");

                    const auto result = co_await running.apply(gateway_config("tcp", second, "block"));
                    REQUIRE_MESSAGE(result.applied, result.error);
                    auto blocked = co_await pace::tcp::connect(gateway);
                    CHECK(co_await failure_of(blocked.read_exact(1)) == std::errc::connection_reset);
                    CHECK(co_await echo_once(fresh, "still open") == "still open");

                    // The upstream can wait for FIN before sending its response.
                    co_await existing.shutdown_write();
                    std::array<std::byte, 1> buffer{};
                    CHECK(co_await peer.read_some(buffer) == 0);
                    co_await peer.write_all(pace::as_bytes("after FIN"));
                    CHECK(to_text(co_await existing.read_exact(9)) == "after FIN");
                }
            );
            // Stop joined the relay even though the upstream kept the return direction open.
            CHECK(
                co_await pace::with_deadline(pace::deadline::after(5s), failure_of(existing.read_exact(1)))
                == std::errc::connection_reset
            );
        }
    );
}

TEST_CASE("gateway: UDP replies follow their client and only new clients use the updated target")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            pace::udp::socket first(io, {"127.0.0.1", 0});
            pace::udp::socket second(io, {"127.0.0.1", 0});
            pace::udp::socket a(io, {"127.0.0.1", 0});
            pace::udp::socket b(io, {"127.0.0.1", 0});
            pace::udp::socket c(io, {"127.0.0.1", 0});
            co_await with_gateway(
                "udp",
                first.local_endpoint().port,
                [&](node::edge_node& running, std::uint16_t port) -> pace::task<void>
                {
                    const pace::udp::endpoint gateway{"127.0.0.1", port};
                    co_await a.send_to(pace::as_bytes("a"), gateway);
                    const auto from_a = co_await first.receive();
                    CHECK(to_text(from_a.data) == "a");
                    co_await b.send_to(pace::as_bytes("b"), gateway);
                    const auto from_b = co_await first.receive();
                    CHECK(to_text(from_b.data) == "b");
                    REQUIRE(from_a.sender.port != from_b.sender.port);
                    const auto stats = running.udp_status("forward");
                    REQUIRE(stats);
                    CHECK(stats->active_clients == 2);
                    CHECK(stats->received_packets == 2);
                    CHECK(stats->dropped_packets == 0);
                    CHECK_FALSE(running.udp_status("missing"));

                    // Reply in reverse order while both clients have a request outstanding.
                    co_await first.send_to(pace::as_bytes("for b"), from_b.sender);
                    co_await first.send_to(pace::as_bytes("for a"), from_a.sender);
                    co_await expect_reply(a, gateway, "for a");
                    co_await expect_reply(b, gateway, "for b");

                    co_await retarget(running, "udp", second.local_endpoint().port);
                    co_await a.send_to({}, gateway);
                    const auto empty = co_await first.receive();
                    CHECK(empty.data.empty());
                    CHECK(empty.sender.port == from_a.sender.port);
                    // The new target cannot answer for a client still associated with the old one.
                    co_await second.send_to(pace::as_bytes("wrong source"), empty.sender);
                    co_await first.send_to({}, empty.sender);
                    co_await expect_reply(a, gateway, "");

                    co_await c.send_to(pace::as_bytes("new"), gateway);
                    const auto from_c = co_await second.receive();
                    CHECK(to_text(from_c.data) == "new");
                    co_await second.send_to(pace::as_bytes("second"), from_c.sender);
                    co_await expect_reply(c, gateway, "second");
                }
            );
        }
    );
}

TEST_CASE("gateway: fixed direct UDP pins the resolved endpoint and discards replies from another port")
{
    pace::run(
        pace::with_deadline(
            pace::deadline::after(5s),
            [](pace::io_context& io) -> pace::task<void>
            {
                pace::udp::socket backend(io, {"127.0.0.1", 0});
                pace::udp::socket other(io, {"127.0.0.1", 0});
                table_resolver names;
                names.names["backend.test"] = {"127.0.0.1"};
                tau::edge::direct_outbound direct("direct", {.name_resolver = &names});
                auto meta = udp_session("backend.test", backend.local_endpoint().port);
                meta.fixed_destination = true;
                auto session = co_await direct.open_datagram(meta);
                co_await session->send(meta.destination, pace::as_bytes("request"));
                const auto request = co_await backend.receive();
                CHECK(to_text(request.data) == "request");

                // Check the outbound itself, before the gateway's own reply filter.
                co_await other.send_to(pace::as_bytes("wrong source"), request.sender);
                co_await backend.send_to(pace::as_bytes("valid"), request.sender);
                std::array<std::byte, 32> buffer{};
                const auto reply = co_await session->receive(buffer);
                CHECK(reply.peer == tau::edge::target{"127.0.0.1", meta.destination.port});
                CHECK(to_text(std::span(buffer).first(reply.size)) == "valid");

                names.names.clear();
                co_await session->send(meta.destination, pace::as_bytes("again"));
                REQUIRE(names.calls == 1);
                const auto again = co_await backend.receive();
                CHECK(again.sender.port == request.sender.port);
                CHECK(to_text(again.data) == "again");
            }
        )
    );
}

TEST_CASE("gateway: service constraints hold at startup and a failed bind cannot publish a new target")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            const auto echo = start_tcp_echo(io);
            auto invalid = std::make_shared<config::edge_config>(*gateway_config("tcp", echo));
            invalid->node.services = std::vector<std::string>{"proxy"};
            const auto refused = node::edge_node::create(invalid);
            REQUIRE_FALSE(refused);
            CHECK(refused.error().find("node.services") != std::string::npos);

            co_await with_gateway(
                "tcp",
                echo,
                [&](node::edge_node& running, std::uint16_t port) -> pace::task<void>
                {
                    CHECK_FALSE((co_await running.apply(invalid)).applied);
                    auto duplicate = std::make_shared<config::edge_config>(running.current()->configuration());
                    duplicate->inbound.push_back(duplicate->inbound.front());
                    const auto rejected = co_await running.apply(duplicate);
                    CHECK_FALSE(rejected.applied);
                    CHECK(rejected.error.contains("duplicate tag"));
                    auto next = std::make_shared<config::edge_config>(*gateway_config("tcp", 1));
                    auto extra = next->inbound.front();
                    extra.tag = "conflict";
                    extra.listen = std::format("127.0.0.1:{}", echo);
                    next->inbound.push_back(extra);
                    const auto failed = co_await running.apply(next);
                    CHECK_FALSE(failed.applied);
                    CHECK(failed.updated.empty());
                    CHECK(running.generation() == 1);
                    CHECK_FALSE(running.listening("conflict"));

                    auto client = co_await pace::tcp::connect(pace::tcp::endpoint{"127.0.0.1", port});
                    CHECK(co_await echo_once(client, "preserved") == "preserved");
                }
            );
        }
    );
}

TEST_CASE("gateway: simple generations are released after their last session across 1000 target changes")
{
    namespace log = tau::edge::log;

    struct restore_level
    {
        log::level original = log::current_level();

        ~restore_level()
        {
            log::set_level(original);
        }
    } guard;

    log::set_level(log::level::warn);
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            const auto echo = start_tcp_echo(io);
            const auto other = start_tcp_echo(io);
            co_await with_gateway(
                "tcp",
                echo,
                [&](node::edge_node& running, std::uint16_t port) -> pace::task<void>
                {
                    const auto a = gateway_config("tcp", echo);
                    const auto b = gateway_config("tcp", other);
                    auto client = co_await pace::tcp::connect(pace::tcp::endpoint{"127.0.0.1", port});
                    CHECK(co_await echo_once(client, "before") == "before");
                    std::weak_ptr<node::pipeline> original = running.current();
                    for (int i = 0; i < 1000; ++i)
                    {
                        std::weak_ptr<node::pipeline> previous = running.current();
                        const auto result = co_await running.apply(i % 2 == 0 ? b : a);
                        REQUIRE_MESSAGE(result.applied, result.error);
                        REQUIRE(previous.expired() == (i != 0));
                    }
                    CHECK(running.generation() == 1001);
                    CHECK_FALSE(original.expired());
                    CHECK(co_await echo_once(client, "after") == "after");
                    client.close();
                    while (!original.expired())
                    {
                        co_await pace::yield();
                    }
                }
            );
        }
    );
}

#ifndef TAUEDGE_GATEWAY_ONLY
TEST_CASE("gateway: adding and removing proxy egress keeps the listener and routes new connections")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            const auto echo = start_tcp_echo(io);
            socks_counter counter;
            const auto proxy_port = start_socks(io, counter);
            co_await with_gateway(
                "tcp",
                echo,
                [&](node::edge_node& running, std::uint16_t port) -> pace::task<void>
                {
                    const pace::tcp::endpoint gateway{"127.0.0.1", port};
                    auto via = std::make_shared<config::edge_config>(*gateway_config("tcp", echo));
                    via->node.services->push_back("proxy");
                    auto& socks = via->outbound->emplace_back();
                    socks.tag = "via";
                    socks.type = "socks";
                    socks.server = std::format("127.0.0.1:{}", proxy_port);
                    via->route->rules->front().outbound = "via";
                    const auto enabled = co_await running.apply(via);
                    REQUIRE_MESSAGE(enabled.applied, enabled.error);
                    auto proxied = co_await pace::tcp::connect(gateway);
                    CHECK(co_await echo_once(proxied, "via socks") == "via socks");
                    CHECK(counter.requests->load() == 1);

                    const auto plain = co_await running.apply(gateway_config("tcp", echo));
                    REQUIRE_MESSAGE(plain.applied, plain.error);
                    auto direct = co_await pace::tcp::connect(gateway);
                    CHECK(co_await echo_once(direct, "direct") == "direct");
                    CHECK(co_await echo_once(proxied, "existing") == "existing");
                    CHECK(counter.requests->load() == 1);
                }
            );
        }
    );
}
#endif
