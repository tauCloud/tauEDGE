#include <pace/runtime.hpp>
#include "fakes.hpp"
#include "outbound_test_support.hpp"

#include <array>
#include <chrono>
#include <cstdlib>
#include <memory>
#include <string_view>

#include <doctest/doctest.h>
#include <tau/transfer/peer_path.hpp>

namespace
{
using namespace std::chrono_literals;
using namespace tau::edge::testing;
using tau::edge::target;
using tau::transfer::peer_grant;
using tau::transfer::peer_offer;
using tau::transfer::peer_route;
using path = tau::transfer::peer_path<target>;
using role = pace::p2p::ice_role;

peer_grant authorize(const peer_offer& peer, role side)
{
    return {peer.local, {peer.socket.local_endpoint()}, pace::deadline::after(5s), side, {.timeout = 2s}};
}

pace::task<peer_offer> loopback(pace::io_context& io)
{
    return peer_offer::gather(pace::udp::socket(io, {"127.0.0.1", 0}));
}
} // namespace

TEST_CASE("peer path: one socket per peer, bidirectional ICE, restart and close")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            co_await pace::with_task_group(
                [&](pace::task_group& group) -> pace::task<void>
                {
                    const target alice{"alice", 1}, bob{"bob", 2};
                    auto a = co_await loopback(io);
                    auto b = co_await loopback(io);
                    auto to_a = authorize(a, role::controlled);
                    auto to_b = authorize(b, role::controlling);
                    auto pending = group.spawn(path::open(group, bob, std::move(a), std::move(to_b)));
                    auto right = co_await path::open(group, alice, std::move(b), std::move(to_a));
                    auto left = co_await std::move(pending);
                    REQUIRE(left->route() == peer_route::direct);
                    REQUIRE(right->route() == peer_route::direct);
                    CHECK(co_await failure_of(left->send(alice, {})) == std::errc::permission_denied);
                    co_await left->send(bob, pace::as_bytes("hello"));
                    std::array<std::byte, 4> data{};
                    auto first = co_await pace::with_deadline(pace::deadline::after(2s), right->receive(data));
                    CHECK(first.peer == alice);
                    CHECK(first.size == 4);
                    CHECK(to_text(data) == "hell");

                    auto waiting = group.spawn(pace::with_deadline(pace::deadline::after(5s), left->receive(data)));
                    auto c = co_await loopback(io);
                    auto d = co_await loopback(io);
                    auto to_c = authorize(c, role::controlled);
                    auto to_d = authorize(d, role::controlling);
                    auto restarting = group.spawn(left->restart(std::move(c), std::move(to_d)));
                    co_await right->restart(std::move(d), std::move(to_c));
                    co_await std::move(restarting);
                    co_await right->send(alice, pace::as_bytes("pong"));
                    auto reply = co_await std::move(waiting);
                    CHECK(reply.peer == bob);
                    CHECK(to_text(data) == "pong");
                    co_await right->send(alice, {});
                    CHECK((co_await pace::with_deadline(pace::deadline::after(2s), left->receive(data))).size == 0);
                    auto closed = group.spawn(failure_of(left->receive(data)));
                    co_await io.yield();
                    left->close();
                    CHECK(co_await std::move(closed) == std::errc::operation_canceled);
                    co_await right->shutdown();
                }
            );
        }
    );
}

TEST_CASE("peer path: only a connectivity timeout allows an explicit relay")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            co_await pace::with_task_group(
                [&](pace::task_group& group) -> pace::task<void>
                {
                    const target other{"other", 7};
                    auto silent = co_await loopback(io);
                    auto grant = authorize(silent, role::controlling);
                    grant.options.timeout = 100ms;
                    fake_datagram_session* relay = nullptr;
                    path::relay_factory fallback =
                        [&](const target& peer) -> pace::task<std::unique_ptr<tau::edge::datagram_session>>
                    {
                        CHECK(peer == other);
                        auto transport = std::make_unique<fake_datagram_session>(io);
                        relay = transport.get();
                        co_return transport;
                    };
                    auto denied = grant;
                    denied.allowed.clear();
                    CHECK(
                        co_await failure_of(path::open(group, other, co_await loopback(io), denied, fallback))
                        == std::errc::permission_denied
                    );
                    CHECK(!relay);
                    auto expired = grant;
                    expired.expires = pace::deadline::after(0ms);
                    CHECK(
                        co_await failure_of(path::open(group, other, co_await loopback(io), expired, fallback))
                        == std::errc::permission_denied
                    );
                    CHECK(!relay);
                    auto attempt = path::open(group, other, co_await loopback(io), grant, fallback);
                    CHECK(
                        co_await failure_of(pace::with_deadline(pace::deadline::after(10ms), std::move(attempt)))
                        == std::errc::timed_out
                    );
                    CHECK(!relay);

                    auto connected = co_await path::open(group, other, co_await loopback(io), grant, fallback);
                    REQUIRE(connected->route() == peer_route::relay);
                    REQUIRE(relay);
                    relay->inject({"wrong", 7}, to_bytes("drop"));
                    relay->inject(other, to_bytes("pass"));
                    std::array<std::byte, 8> data{};
                    auto packet = co_await connected->receive(data);
                    CHECK(to_text(std::span(data).first(packet.size)) == "pass");
                    co_await connected->send(other, pace::as_bytes("ok"));
                    auto sent = co_await relay->next_sent();
                    REQUIRE(sent);
                    CHECK(sent->peer == other);
                    CHECK(to_text(sent->payload) == "ok");
                    connected->close();
                    CHECK(relay->closed());
                }
            );
        }
    );
}

TEST_CASE("peer path: an authenticated check from a different port cannot elicit a nomination")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto first = co_await loopback(io);
            auto second = co_await loopback(io);
            auto unused = co_await loopback(io);
            auto remote = authorize(second, role::controlled);
            remote.remote.candidates.front().port = unused.socket.local_endpoint().port;
            remote.allowed.front() = unused.socket.local_endpoint();
            remote.options.timeout = 600ms;
            auto description = first.local;
            const target dest{"peer", 1};
            co_await pace::with_task_group(
                [&](pace::task_group& group) -> pace::task<void>
                {
                    auto pending =
                        group.spawn(failure_of(path::open(group, dest, std::move(first), std::move(remote))));
                    auto other = pace::p2p::connect(second.socket, second.local, description, role::controlling, 400ms);
                    CHECK(co_await failure_of(std::move(other)) == std::errc::timed_out);
                    CHECK(co_await std::move(pending) == std::errc::timed_out);
                }
            );
        }
    );
}

#if defined(__linux__)
TEST_CASE("peer path: coturn carries traffic when the direct pair is blocked")
{
    const auto* enabled = std::getenv("TAUEDGE_TEST_TURN");
    if (!enabled || std::string_view(enabled) != "1")
    {
        return;
    }
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            co_await pace::with_task_group(
                [&](pace::task_group& group) -> pace::task<void>
                {
                    const target alice{"alice", 1}, bob{"bob", 2};
                    const pace::udp::endpoint server{"192.0.2.1", 3478};
                    const pace::p2p::turn_server turn{server, "tau", "loopback-only"};
                    std::vector<pace::udp::endpoint> stun{server};
                    auto a = co_await peer_offer::gather(pace::udp::socket(io, {"192.0.2.2", 0}), stun, turn);
                    auto b = co_await peer_offer::gather(pace::udp::socket(io, {"192.0.2.3", 0}), stun);
                    REQUIRE(a.turn.has_value());
                    auto to_a = authorize(a, role::controlled);
                    const auto& mapped = a.local.candidates.back();
                    REQUIRE(mapped.type == "relay");
                    CHECK(mapped.address == server.address);
                    to_a.allowed.push_back({mapped.address, mapped.port});
                    auto to_b = authorize(b, role::controlling);
                    auto pending = group.spawn(path::open(group, bob, std::move(a), std::move(to_b)));
                    auto right = co_await path::open(group, alice, std::move(b), std::move(to_a));
                    auto left = co_await std::move(pending);
                    CHECK(left->route() == peer_route::turn);
                    CHECK(right->route() == peer_route::turn);
                    std::array<std::byte, 4> buffer{};
                    co_await left->send(bob, pace::as_bytes("ping"));
                    auto first = co_await pace::with_deadline(pace::deadline::after(2s), right->receive(buffer));
                    CHECK(first.peer == alice);
                    CHECK(to_text(buffer) == "ping");
                    co_await right->send(alice, pace::as_bytes("pong"));
                    auto second = co_await pace::with_deadline(pace::deadline::after(2s), left->receive(buffer));
                    CHECK(second.peer == bob);
                    CHECK(to_text(buffer) == "pong");
                    co_await left->shutdown();
                    co_await right->shutdown();
                }
            );
        }
    );
}
#endif
