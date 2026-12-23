#include "outbound_test_support.hpp"

#include <doctest/doctest.h>
#include <edge/services/tunnel/xtcp.hpp>

namespace
{
namespace xtcp = tau::edge::services::tunnel::xtcp;
using namespace std::chrono_literals;
using tau::edge::testing::failure_of;
using udp_socket = pace::udp::socket;

xtcp::signal offer(const udp_socket& peer, bool sender)
{
    xtcp::signal data;
    data.sid = "test-session";
    data.protocol = "quic";
    data.transaction_id = sender ? "client" : "visitor";
    data.candidate_addrs.push_back("127.0.0.1:" + std::to_string(peer.local_endpoint().port));
    data.detect_behavior.role = sender ? "sender" : "receiver";
    data.detect_behavior.read_timeout = 2000;
    data.detect_behavior.mode = 2;
    return data;
}

xtcp::config options()
{
    xtcp::config settings;
    settings.bind = "127.0.0.1";
    settings.allow.push_back(settings.bind);
    settings.random_ports = true;
    return settings;
}
} // namespace

TEST_CASE("xtcp: NatHole wire fields and control address constraints")
{
    xtcp::signal msg;
    msg.mapped_addrs = {"127.0.0.1:24000", "127.0.0.1:24001"};
    msg.detect_behavior.send_random_ports = 1000;
    msg.detect_behavior.listen_random_ports = 256;
    msg.detect_behavior.candidate_ports.push_back({20000, 20020});
    auto decoded = xtcp::parse(xtcp::encode(tau::proxy::frp::type::hole_response, msg));
    CHECK(decoded.detect_behavior.send_random_ports == 1000);
    CHECK(decoded.detect_behavior.listen_random_ports == 256);
    REQUIRE(decoded.detect_behavior.candidate_ports.size() == 1);
    CHECK(decoded.detect_behavior.candidate_ports.front().to == 20020);
    CHECK(xtcp::varies(decoded, "127.0.0.1") == true);
    CHECK_FALSE(xtcp::varies(decoded, "192.0.2.1").has_value());
    decoded.mapped_addrs.back() = decoded.mapped_addrs.front();
    CHECK(xtcp::varies(decoded, "127.0.0.1") == false);
}

TEST_CASE("xtcp: select an auxiliary port, authenticate a remapped source and reuse the socket")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto settings = options();
            auto secret = pace::as_bytes("loopback-test-secret");
            udp_socket rx(io, {"127.0.0.1", 0}), tx(io, {"127.0.0.1", 0}), observer(io, {"127.0.0.1", 0});
            auto rx_plan = offer(observer, false);
            rx_plan.detect_behavior.listen_random_ports = 2;
            auto tx_plan = offer(observer, true);
            auto original = rx.local_endpoint().port;
            std::array<std::byte, 2048> bytes{};
            co_await pace::with_task_group(
                [&](pace::task_group& group) -> pace::task<void>
                {
                    auto waiting = group.spawn(xtcp::establish(rx, settings, secret, rx_plan));
                    // The fixture observes the NAT-side source port. Only the auxiliary socket is reachable.
                    auto until = pace::deadline::after(1s);
                    std::uint16_t port = original;
                    while (port == original)
                    {
                        auto seen = co_await pace::with_deadline(until, observer.receive_from(bytes));
                        port = seen.sender.port;
                    }
                    tx_plan.detect_behavior.candidate_ports.push_back({port, port});
                    auto selected = co_await xtcp::establish(tx, settings, secret, tx_plan);
                    auto peer = co_await std::move(waiting);
                    CHECK(peer.port == tx.local_endpoint().port);
                    CHECK(selected.port == port);
                    CHECK(rx.local_endpoint().port == port);
                    CHECK(settings.listeners == 0);
                    CHECK(settings.exchanges == 0);
                    (void)co_await tx.send_to(pace::as_bytes("ok"), selected);
                    auto packet = co_await pace::with_deadline(pace::deadline::after(1s), rx.receive_from(bytes));
                    CHECK(packet.size == 2);
                }
            );
        }
    );
}

TEST_CASE("xtcp: deny unauthorized or oversized plans and release listeners on cancellation")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto settings = options();
            udp_socket socket(io, {"127.0.0.1", 0}), peer(io, {"127.0.0.1", 0});
            auto data = offer(peer, false);
            auto attempt = [&] { return xtcp::establish(socket, settings, pace::as_bytes("test-secret"), data); };
            data.detect_behavior.listen_random_ports = 257;
            CHECK(co_await failure_of(attempt()) == std::errc::protocol_error);
            data.detect_behavior.listen_random_ports = 3;
            data.candidate_addrs.push_back("192.0.2.2:20000");
            CHECK(co_await failure_of(attempt()) == std::errc::protocol_error);
            data.candidate_addrs.pop_back();
            CHECK(
                co_await failure_of(pace::with_deadline(pace::deadline::after(50ms), attempt())) == std::errc::timed_out
            );
            CHECK(settings.listeners == 0);
            CHECK(settings.exchanges == 0);
        }
    );
}

TEST_CASE("xtcp: an unreachable candidate leaves the others usable and then counts as a timeout")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto settings = options();
            settings.random_ports = false;
            settings.allow.push_back("198.51.100.0/24");
            const auto secret = pace::as_bytes("loopback-test-secret");
            udp_socket rx(io, {"127.0.0.1", 0}), tx(io, {"127.0.0.1", 0});
            auto to_rx = offer(rx, true), to_tx = offer(tx, false);
            // A loopback-bound socket cannot send to the documentation network.
            to_rx.candidate_addrs.insert(to_rx.candidate_addrs.begin(), "198.51.100.7:20000");
            co_await pace::with_task_group(
                [&](pace::task_group& group) -> pace::task<void>
                {
                    auto waiting = group.spawn(xtcp::establish(rx, settings, secret, to_tx));
                    const auto peer = co_await xtcp::establish(tx, settings, secret, to_rx);
                    CHECK(peer.port == rx.local_endpoint().port);
                    CHECK((co_await std::move(waiting)).port == tx.local_endpoint().port);
                }
            );
            to_rx.candidate_addrs.resize(1);
            to_rx.detect_behavior.read_timeout = 200;
            CHECK(co_await failure_of(xtcp::establish(tx, settings, secret, to_rx)) == std::errc::timed_out);
        }
    );
}

TEST_CASE("xtcp: missing STUN responses are a timeout, so a configured fallback applies")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            udp_socket silent(io, {"127.0.0.1", 0});
            for (const auto& server :
                 {tau::edge::target{"127.0.0.1", silent.local_endpoint().port},
                  tau::edge::target{"198.51.100.7", 3478}})
            {
                auto settings = options();
                settings.stun = {server};
                udp_socket socket(io, {"127.0.0.1", 0});
                xtcp::signal data;
                CHECK(co_await failure_of(xtcp::gather(socket, settings, data)) == std::errc::timed_out);
                CHECK(data.mapped_addrs.empty());
            }
        }
    );
}
