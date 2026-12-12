#ifndef TAUEDGE_GATEWAY_ONLY
#include <pace/net.hpp>
#include <pace/runtime.hpp>
#include <pace/tls.hpp>
#include "config_test_support.hpp"
#include "inbound_test_support.hpp"
#include "outbound_test_support.hpp"

#include <chrono>
#include <cstdint>
#include <format>
#include <memory>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include <doctest/doctest.h>
#include <edge/config/config.hpp>
#include <edge/core/relay.hpp>
#include <edge/node/node.hpp>
#include <edge/services/tunnel/udp.hpp>

namespace
{
using namespace std::chrono_literals;
using namespace tau::edge::testing;
using tau::edge::node::edge_node;
namespace config = tau::edge::config;
namespace tcp = pace::tcp;
namespace udp = pace::udp;
namespace tunnel = tau::edge::services::tunnel;

std::string address(std::uint16_t port)
{
    return std::format("127.0.0.1:{}", port);
}

std::unique_ptr<edge_node> make_node(std::shared_ptr<const config::edge_config> settings)
{
    auto node = edge_node::create(std::move(settings), {.tun = false});
    REQUIRE_MESSAGE(node, (node ? "" : node.error()));
    return std::move(*node);
}

pace::task<void> wait_for_channel(const edge_node& server, std::string_view tag = "home", bool expected = true)
{
    while (server.tunnel_available(tag) != expected)
    {
        co_await pace::sleep_for(5ms);
    }
}

enum class scenario
{
    remove,
    wrong_token,
    wrong_tag,
    wrong_name,
    wrong_network,
    rotate
};

void run_tunnel(scenario test)
{
    pace::run(
        [=](pace::io_context& io) -> pace::task<void>
        {
            temp_directory files;
            pace::runtime workers(1);
            // Reserve distinct ports while the local business service binds. Both tunnel ports must be nonzero.
            auto registration = tcp::listen(io, {"127.0.0.1", 0});
            auto handoff = tcp::listen(io, {"127.0.0.1", 0});
            const auto endpoint = registration.local_endpoint();
            const auto local = handoff.local_endpoint();
            const auto echo = start_tcp_echo(io);

            auto publish = std::make_shared<config::edge_config>();
            publish->node.id = "server";
            publish->node.services = std::vector<std::string>{"gateway", "tunnel"};
            auto& gateway = publish->inbound.emplace_back();
            gateway.type = "tcp";
            gateway.tag = "public";
            gateway.listen = "127.0.0.1:0";
            gateway.target = address(local.port);
            auto& inbound = publish->tunnel.emplace().emplace_back();
            inbound.role = "server";
            inbound.tag = "home";
            inbound.endpoint = address(endpoint.port);
            inbound.local = address(local.port);
            inbound.token_file = files.write("server", std::string(32, 'a') + "\n").string();
            inbound.certificate_path = TAUEDGE_TEST_DATA "/tls/localhost.pem";
            inbound.key_path = TAUEDGE_TEST_DATA "/tls/localhost.key";

            auto connect = std::make_shared<config::edge_config>();
            connect->node.id = "client";
            connect->node.services = std::vector<std::string>{"tunnel"};
            auto& outbound = connect->tunnel.emplace().emplace_back();
            outbound.role = "client";
            outbound.tag = test == scenario::wrong_tag ? "different-service" : "home";
            outbound.endpoint = inbound.endpoint;
            outbound.local = address(echo);
            outbound.token_file =
                files.write("client", std::string(32, test == scenario::wrong_token ? 'b' : 'a')).string();
            outbound.server_name = test == scenario::wrong_name ? "other.invalid" : "localhost";
            outbound.ca_file = TAUEDGE_TEST_DATA "/tls/ca.pem";
            outbound.pool_size = 2;
            outbound.network = test == scenario::wrong_network ? "udp" : "tcp";

            auto server = make_node(publish);
            auto client = make_node(connect);
            registration.close();
            handoff.close();
            co_await pace::with_task_group(
                {.deadline = pace::deadline::after(15s)},
                [&](pace::task_group& group) -> pace::task<void>
                {
                    // The client must survive dialing before a server is present and refill its pool on retry.
                    auto dialing = group.spawn(client->run(workers));
                    co_await pace::sleep_for(50ms);
                    auto serving = group.spawn(server->run(workers));
                    while (!server->listening("public"))
                    {
                        co_await pace::yield();
                    }
                    const auto entry = *server->listening("public");
                    CHECK_FALSE(server->tunnel_available("unknown"));
                    if (test == scenario::remove)
                    {
                        co_await wait_for_channel(*server);
                        auto first = co_await tcp::connect(entry);
                        CHECK(co_await echo_once(first, "one") == "one");
                        co_await wait_for_channel(*server);
                        auto second = co_await tcp::connect(entry);
                        CHECK(co_await echo_once(second, "two") == "two");
                        const std::string binary("a\0b", 3);
                        CHECK(co_await echo_once(first, binary) == binary);

                        auto revoked = std::make_shared<config::edge_config>(*publish);
                        revoked->tunnel.reset();
                        const auto result = co_await server->apply(revoked);
                        REQUIRE_MESSAGE(result.applied, result.error);
                        CHECK(result.restarted.empty());
                        CHECK_FALSE(server->tunnel_available("home"));
                        CHECK(co_await failure_of(first.read_exact(1)));
                        CHECK(co_await failure_of(second.read_exact(1)));
                    }
                    else if (test == scenario::rotate)
                    {
                        co_await wait_for_channel(*server);
                        auto live = co_await tcp::connect(entry);
                        CHECK(co_await echo_once(live, "before") == "before");

                        // Only the files change. A failed refresh or identical credentials must keep this relay.
                        files.write("server", "short");
                        CHECK_FALSE((co_await server->apply(publish)).applied);
                        files.write("client", "short");
                        CHECK_FALSE((co_await client->apply(connect)).applied);
                        CHECK(co_await echo_once(live, "rollback") == "rollback");
                        files.write("server", std::string(32, 'a') + "\n");
                        files.write("client", std::string(32, 'a'));
                        REQUIRE((co_await server->apply(publish)).applied);
                        REQUIRE((co_await client->apply(connect)).applied);
                        CHECK(co_await echo_once(live, "unchanged") == "unchanged");

                        files.write("server", std::string(32, 'b'));
                        const auto rotated = co_await server->apply(publish);
                        REQUIRE_MESSAGE(rotated.applied, rotated.error);
                        CHECK(rotated.restarted.empty());
                        CHECK(co_await failure_of(live.read_exact(1)));
                    }
                    if (test != scenario::remove)
                    {
                        const auto rejected = co_await failure_of(
                            pace::with_deadline(pace::deadline::after(1s), wait_for_channel(*server))
                        );
                        CHECK(rejected == std::errc::timed_out);
                    }
                    // The gateway remains bound, but neither a revoked nor an unauthenticated tunnel can serve it.
                    auto denied = co_await tcp::connect(entry);
                    CHECK(co_await failure_of(echo_once(denied, "denied")));
                    if (test == scenario::rotate)
                    {
                        files.write("client", std::string(32, 'b'));
                        const auto refreshed = co_await client->apply(connect);
                        REQUIRE_MESSAGE(refreshed.applied, refreshed.error);
                        co_await wait_for_channel(*server);
                        auto restored = co_await tcp::connect(entry);
                        CHECK(co_await echo_once(restored, "new token") == "new token");
                    }
                    client->stop();
                    server->stop();
                    co_await std::move(dialing);
                    co_await std::move(serving);
                    CHECK(co_await failure_of(tcp::connect(entry)));
                    CHECK(co_await failure_of(tcp::connect(endpoint)));
                    CHECK(co_await failure_of(tcp::connect(local)));
                }
            );
        }
    );
}
} // namespace

TEST_CASE("tunnel node: a late server accepts pooled TCP work and hot removal revokes live forwards")
{
    run_tunnel(scenario::remove);
}

TEST_CASE("tunnel node: a client with the wrong token cannot serve the gateway")
{
    run_tunnel(scenario::wrong_token);
}

TEST_CASE("tunnel node: the same token for another service cannot authorize the gateway")
{
    run_tunnel(scenario::wrong_tag);
}

TEST_CASE("tunnel node: a trusted certificate for another name cannot authenticate the endpoint")
{
    run_tunnel(scenario::wrong_name);
}

TEST_CASE("tunnel node: a UDP worker cannot claim TCP assignments with the same tag and token")
{
    run_tunnel(scenario::wrong_network);
}

TEST_CASE("tunnel node: same-path token rotation rejects stale clients and preserves relays on failed refresh")
{
    run_tunnel(scenario::rotate);
}

TEST_CASE("tunnel node: independent TCP and UDP registrations share one endpoint across live allowlist changes")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            temp_directory files;
            pace::runtime workers(1);
            auto registration = tcp::listen(io, {"127.0.0.1", 0});
            auto primary = tcp::listen(io, {"127.0.0.1", 0});
            auto secondary = tcp::listen(io, {"127.0.0.1", 0});
            udp::socket datagrams(io, {"127.0.0.1", 0});
            udp::socket requester(io, {"127.0.0.1", 0});
            const auto endpoint = registration.local_endpoint();
            const auto home = primary.local_endpoint();
            const auto work = secondary.local_endpoint();
            const auto dns = datagrams.local_endpoint();
            auto settings = [](std::string id)
            {
                auto config = std::make_shared<tau::edge::config::edge_config>();
                config->node.id = std::move(id);
                config->node.services = std::vector<std::string>{"tunnel"};
                config->tunnel.emplace();
                return config;
            };
            auto single = settings("server");
            const config::tunnel_config first{
                .tag = "home",
                .role = "server",
                .endpoint = address(endpoint.port),
                .local = address(home.port),
                .token_file = files.write("home", std::string(32, 'a')).string(),
                .certificate_path = TAUEDGE_TEST_DATA "/tls/localhost.pem",
                .key_path = TAUEDGE_TEST_DATA "/tls/localhost.key"
            };
            single->tunnel->push_back(first);
            auto shared = std::make_shared<config::edge_config>(*single);
            auto second = first;
            second.tag = "work";
            second.endpoint += "/tcp";
            second.local = address(work.port);
            second.token_file = files.write("work", std::string(32, 'a')).string(); // different file, same key
            shared->tunnel->push_back(second);
            auto third = first;
            third.tag = "dns";
            third.local = address(dns.port);
            third.network = "udp";
            third.token_file = files.write("dns", std::string(32, 'd')).string();
            shared->tunnel->push_back(third);

            auto connect = [&](const config::tunnel_config& publish, std::uint16_t port)
            {
                return config::tunnel_config{
                    .tag = publish.tag,
                    .role = "client",
                    .endpoint = first.endpoint,
                    .local = address(port),
                    .token_file = publish.token_file,
                    .server_name = "localhost",
                    .ca_file = TAUEDGE_TEST_DATA "/tls/ca.pem",
                    .pool_size = 1,
                    .network = publish.network
                };
            };
            auto left = settings("left");
            left->tunnel->push_back(connect(first, start_tcp_echo(io)));
            left->tunnel->push_back(connect(third, start_udp_echo(io)));
            auto right = settings("right");
            auto other = connect(second, start_tcp_echo(io));
            other.token_file = files.write("dial", std::string(32, 'a')).string();
            right->tunnel->push_back(other);
            auto server = make_node(single);
            auto client = make_node(left);
            auto extra = make_node(right);
            registration.close();
            primary.close();
            co_await pace::with_task_group(
                {.deadline = pace::deadline::after(20s)},
                [&](pace::task_group& group) -> pace::task<void>
                {
                    auto serving = group.spawn(server->run(workers));
                    auto dialing = group.spawn(client->run(workers));
                    co_await wait_for_channel(*server);
                    auto live = co_await tcp::connect(home);
                    CHECK(co_await echo_once(live, "one") == "one");
                    secondary.close();
                    datagrams.close();
                    CHECK_FALSE((co_await server->apply(shared)).applied);
                    CHECK(co_await echo_once(live, "rollback") == "rollback");
                    files.write("work", std::string(32, 'b'));
                    const auto added = co_await server->apply(shared);
                    REQUIRE_MESSAGE(added.applied, added.error);
                    auto joining = group.spawn(extra->run(workers));
                    // The first client's UDP registration was already retrying before the label was allowed.
                    co_await wait_for_channel(*server, "dns");
                    co_await requester.send_to(pace::as_bytes("datagram"), dns);
                    CHECK(to_text((co_await requester.receive()).data) == "datagram");
                    // A valid key for home cannot register work.
                    CHECK(
                        co_await failure_of(
                            pace::with_deadline(pace::deadline::after(500ms), wait_for_channel(*server, "work"))
                        )
                        == std::errc::timed_out
                    );
                    files.write("dial", std::string(32, 'b'));
                    REQUIRE((co_await extra->apply(right)).applied);
                    co_await wait_for_channel(*server, "work");
                    auto second_live = co_await tcp::connect(work);
                    CHECK(co_await echo_once(second_live, "two") == "two");

                    // Leave one challenge unanswered. Rotating only work must invalidate the pre-rotation
                    // handshake and work relay, but keep the existing home and UDP assignments.
                    pace::tls::config tls;
                    tls.alpn = {"tauedge-tunnel/1"};
                    pace::tls::load_verify_file(tls, TAUEDGE_TEST_DATA "/tls/ca.pem");
                    auto pending = co_await pace::tls::connect(io, std::move(tls), endpoint, "localhost");
                    (void)co_await pace::read_exact(pending, 32);
                    files.write("work", std::string(32, 'c'));
                    REQUIRE((co_await server->apply(shared)).applied);
                    auto expired = co_await failure_of(
                        pace::with_deadline(pace::deadline::after(1s), pace::read_exact(pending, 1))
                    );
                    CHECK(expired);
                    CHECK(expired != std::errc::timed_out);
                    CHECK(co_await failure_of(second_live.read_exact(1)));
                    CHECK(co_await echo_once(live, "rotated") == "rotated");
                    co_await requester.send_to(pace::as_bytes("still here"), dns);
                    CHECK(to_text((co_await requester.receive()).data) == "still here");

                    files.write("dial", std::string(32, 'c'));
                    REQUIRE((co_await extra->apply(right)).applied);
                    co_await wait_for_channel(*server, "work");
                    extra->stop();
                    co_await std::move(joining);
                    co_await wait_for_channel(*server, "work", false);
                    CHECK(co_await echo_once(live, "offline") == "offline");
                    REQUIRE((co_await server->apply(single)).applied);
                    CHECK_FALSE(server->tunnel_available("dns"));
                    CHECK(co_await echo_once(live, "removed") == "removed");
                    client->stop();
                    server->stop();
                    co_await std::move(dialing);
                    co_await std::move(serving);
                }
            );
        }
    );
}

TEST_CASE("tunnel node: UDP preserves datagrams, isolates sources and revokes live routes on rotation")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            temp_directory files;
            pace::runtime workers(1);
            auto registration = tcp::listen(io, {"127.0.0.1", 0});
            udp::socket handoff(io, {"127.0.0.1", 0});
            udp::socket business(io, {"127.0.0.1", 0});
            udp::socket stranger(io, {"127.0.0.1", 0});
            udp::socket a(io, {"127.0.0.1", 0});
            udp::socket b(io, {"127.0.0.1", 0});

            auto publish = std::make_shared<config::edge_config>();
            publish->node.id = "server";
            publish->node.services = std::vector<std::string>{"gateway", "tunnel"};
            auto& gateway = publish->inbound.emplace_back();
            gateway.type = "udp";
            gateway.tag = "public";
            gateway.listen = "127.0.0.1:0";
            gateway.target = address(handoff.local_endpoint().port);
            auto& inbound = publish->tunnel.emplace().emplace_back();
            inbound.role = "server";
            inbound.network = "udp";
            inbound.tag = "home";
            inbound.endpoint = address(registration.local_endpoint().port);
            inbound.local = *gateway.target + "/udp";
            inbound.token_file = files.write("server", std::string(32, 'a')).string();
            inbound.certificate_path = TAUEDGE_TEST_DATA "/tls/localhost.pem";
            inbound.key_path = TAUEDGE_TEST_DATA "/tls/localhost.key";

            auto connect = std::make_shared<config::edge_config>();
            connect->node.id = "client";
            connect->node.services = std::vector<std::string>{"tunnel"};
            auto& outbound = connect->tunnel.emplace().emplace_back();
            outbound.role = "client";
            outbound.network = "udp";
            outbound.tag = "home";
            outbound.endpoint = inbound.endpoint;
            outbound.local = address(business.local_endpoint().port);
            outbound.token_file = files.write("client", std::string(32, 'a')).string();
            outbound.server_name = "localhost";
            outbound.ca_file = TAUEDGE_TEST_DATA "/tls/ca.pem";
            outbound.pool_size = 1;

            auto server = make_node(publish);
            auto client = make_node(connect);
            registration.close();
            handoff.close();
            co_await pace::with_task_group(
                {.deadline = pace::deadline::after(15s)},
                [&](pace::task_group& group) -> pace::task<void>
                {
                    auto serving = group.spawn(server->run(workers));
                    auto dialing = group.spawn(client->run(workers));
                    co_await wait_for_channel(*server);
                    REQUIRE(server->listening("public"));
                    const udp::endpoint entry{"127.0.0.1", server->listening("public")->port};

                    // A single idle worker is enough. Multiple packets may arrive before OPENED.
                    const std::string binary("a\0b", 3);
                    co_await a.send_to({}, entry);
                    co_await a.send_to(pace::as_bytes(binary), entry);
                    const auto first = co_await business.receive();
                    CHECK(first.data.empty());
                    const auto again = co_await business.receive();
                    CHECK(to_text(again.data) == binary);
                    CHECK(again.sender.port == first.sender.port);
                    co_await wait_for_channel(*server);
                    const std::string larger(2048, 'x');
                    co_await b.send_to(pace::as_bytes(larger), entry);
                    const auto second = co_await business.receive();
                    CHECK(to_text(second.data) == larger);
                    REQUIRE(first.sender.port != second.sender.port);

                    // A third socket cannot inject replies, even if it knows the assigned loopback port.
                    co_await stranger.send_to(pace::as_bytes("forged"), first.sender);
                    co_await business.send_to(pace::as_bytes(larger), second.sender);
                    co_await business.send_to({}, first.sender);
                    co_await business.send_to(pace::as_bytes(binary), first.sender);
                    CHECK(to_text((co_await b.receive()).data) == larger);
                    CHECK((co_await a.receive()).data.empty());
                    CHECK(to_text((co_await a.receive()).data) == binary);

                    files.write("server", std::string(32, 'b'));
                    auto update = co_await server->apply(publish);
                    REQUIRE_MESSAGE(update.applied, update.error);
                    CHECK(update.restarted.empty());
                    CHECK_FALSE(server->tunnel_available("home"));
                    co_await a.send_to(pace::as_bytes("revoked"), entry);
                    co_await business.send_to(pace::as_bytes("revoked"), second.sender);
                    CHECK(
                        co_await failure_of(pace::with_deadline(pace::deadline::after(150ms), business.receive()))
                        == std::errc::timed_out
                    );
                    CHECK(
                        co_await failure_of(pace::with_deadline(pace::deadline::after(150ms), b.receive()))
                        == std::errc::timed_out
                    );

                    // The same gateway source can claim a fresh connection after the client refresh.
                    files.write("client", std::string(32, 'b'));
                    REQUIRE((co_await client->apply(connect)).applied);
                    co_await wait_for_channel(*server);
                    co_await a.send_to(pace::as_bytes("fresh"), entry);
                    const auto fresh = co_await business.receive();
                    CHECK(to_text(fresh.data) == "fresh");
                    co_await business.send_to(fresh.data, fresh.sender);
                    CHECK(to_text((co_await a.receive()).data) == "fresh");
                    client->stop();
                    server->stop();
                    co_await std::move(dialing);
                    co_await std::move(serving);
                }
            );
        }
    );
}

TEST_CASE("tunnel UDP: bounded queues, oversize loss, revocation and idle reuse keep the listener alive")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            udp::socket client(io, {"127.0.0.1", 0});
            udp::socket other(io, {"127.0.0.1", 0});
            tunnel::udp_listener listener(io, {"127.0.0.1", 0});
            std::vector<std::byte> buffer(65536);
            const auto attempt = [&]() -> pace::task<void>
            {
                const tau::edge::target ignored;
                auto route = listener.assign(client.local_endpoint(), std::span(buffer).first(65507));
                // PACE rejects >65507 before the OS. A valid reply must still leave on the same socket.
                co_await route->send(ignored, buffer);
                co_await route->send(ignored, pace::as_bytes("reply"));
                const auto reply = co_await client.receive();
                CHECK(to_text(reply.data) == "reply");
                const auto endpoint = reply.sender;

                // 29 bytes remain. Drop the 30-byte packet, retain the next empty packet.
                co_await client.send_to(std::span(buffer).first(30), endpoint);
                co_await client.send_to({}, endpoint);
                co_await other.send_to({}, endpoint);
                CHECK((co_await listener.receive_new(buffer)).sender.port == other.local_endpoint().port);
                CHECK((co_await route->receive(buffer)).size == 65507);
                CHECK((co_await route->receive(buffer)).size == 0);

                listener.revoke();
                CHECK(co_await failure_of(route->receive(buffer)) == std::errc::operation_canceled);
                auto next = listener.assign(client.local_endpoint(), pace::as_bytes("next"));
                route.reset(); // Destruction of an old route must not deregister its replacement.
                co_await client.send_to(pace::as_bytes("again"), endpoint);
                co_await other.send_to({}, endpoint);
                CHECK((co_await listener.receive_new(buffer)).sender.port == other.local_endpoint().port);
                CHECK((co_await next->receive(buffer)).size == 4);
                CHECK((co_await next->receive(buffer)).size == 5);
                auto business = tunnel::udp_target(io, other.local_endpoint());
                co_await business->send(ignored, buffer);
                co_await business->send(ignored, pace::as_bytes("business"));
                CHECK(to_text((co_await other.receive()).data) == "business");

                co_await tau::edge::pump_datagrams(*next, *business, 30ms);
                co_await client.send_to(pace::as_bytes("return"), endpoint);
                const auto reopened = co_await listener.receive_new(buffer);
                CHECK(reopened.sender.port == client.local_endpoint().port);
                CHECK(to_text(std::span(buffer).first(reopened.size)) == "return");
            };
            co_await pace::with_deadline(pace::deadline::after(3s), attempt);
        }
    );
}

TEST_CASE("tunnel UDP: context shutdown can close the queue before the listener is revoked")
{
    pace::io_context io;
    tunnel::udp_listener listener(io, {"127.0.0.1", 0});
    auto route = listener.assign({"127.0.0.1", 1234}, {});
    io.stop();
    listener.revoke();
    route.reset();
    listener.close();
}
#endif
