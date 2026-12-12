#ifndef TAUEDGE_GATEWAY_ONLY
#include <pace/net.hpp>
#include <pace/runtime.hpp>
#include <pace/tls.hpp>

#include <chrono>
#include <cstdint>
#include <format>
#include <string>
#include <system_error>
#include <utility>

#include <doctest/doctest.h>
#include <edge/services/tunnel/frp_udp.hpp>

namespace
{
using namespace std::chrono_literals;
namespace udp = pace::udp;
namespace frp = tau::proxy::frp;
namespace tunnel = tau::edge::services::tunnel;

template <class Test>
void work_session(Test test)
{
    pace::run(
        [&](pace::io_context& io) -> pace::task<void>
        {
            auto listener = pace::tcp::listen(io, {"127.0.0.1", 0});
            udp::socket local(io, {"127.0.0.1", 0});
            pace::tls::config server;
            server.identity = pace::crypto::credentials::from_pem_files(
                TAUEDGE_TEST_DATA "/tls/localhost.pem",
                TAUEDGE_TEST_DATA "/tls/localhost.key"
            );
            pace::tls::config client;
            pace::tls::load_verify_file(client, TAUEDGE_TEST_DATA "/tls/ca.pem");
            co_await pace::with_task_group(
                {.deadline = pace::deadline::after(10s)},
                [&](pace::task_group& setup) -> pace::task<void>
                {
                    auto connect =
                        setup.spawn(pace::tls::connect(io, std::move(client), listener.local_endpoint(), "localhost"));
                    pace::tls::stream inbound(co_await listener.accept(), server, pace::tls::role::server);
                    co_await inbound.handshake();
                    auto outbound = co_await std::move(connect);
                    frp::channel a(inbound);
                    frp::channel b(outbound);
                    co_await pace::with_task_group(
                        [&](pace::task_group& group) -> pace::task<void>
                        {
                            co_await test(group, a, b, local);
                            group.cancel();
                        }
                    );
                    CHECK(local.is_open());
                }
            );
        }
    );
}

std::string addr(std::uint16_t port)
{
    return std::format(R"({{"IP":"127.0.0.1","Port":{},"Zone":""}})", port);
}

pace::task<void> expect_no_reply(udp::socket& receiver)
{
    std::error_code failure;
    try
    {
        (void)co_await pace::with_deadline(pace::deadline::after(80ms), receiver.receive());
    }
    catch (const std::system_error& error)
    {
        failure = error.code();
    }
    CHECK(failure == std::errc::timed_out);
}
} // namespace

TEST_CASE("tunnel frp UDP: queued packets cannot cross a registration boundary")
{
    work_session(
        [](pace::task_group& group, frp::channel& server, frp::channel& worker, udp::socket& local) -> pace::task<void>
        {
            udp::socket old(local.context(), {"127.0.0.1", 0});
            udp::socket current(local.context(), {"127.0.0.1", 0});
            co_await old.send_to({}, local.local_endpoint());
            co_await old.send_to(pace::as_bytes("before registration"), local.local_endpoint());
            co_await tunnel::frp_udp_drain(local);
            co_await current.send_to(pace::as_bytes("a"), local.local_endpoint());
            (void)group.spawn(tunnel::frp_udp_server(server, local));
            const auto request = co_await worker.read();
            REQUIRE(request.body == R"({"c":"YQ==","r":)" + addr(current.local_endpoint().port) + "}");
            co_await worker.write({frp::type::datagram, R"({"r":)" + addr(old.local_endpoint().port) + "}"});
            co_await worker.write(request);
            CHECK(pace::as_string_view((co_await current.receive()).data) == "a");
            co_await expect_no_reply(old);
        }
    );
}

TEST_CASE("tunnel frp UDP: allow only observed source endpoints and discard malformed replies")
{
    work_session(
        [](pace::task_group& group, frp::channel& server, frp::channel& worker, udp::socket& local) -> pace::task<void>
        {
            (void)group.spawn(tunnel::frp_udp_server(server, local));
            udp::socket source(local.context(), {"127.0.0.1", 0});
            udp::socket stranger(local.context(), {"127.0.0.1", 0});
            const auto peer = addr(source.local_endpoint().port);
            const auto unknown = addr(stranger.local_endpoint().port);
            const std::string binary("a\0b", 3);
            co_await source.send_to(pace::as_bytes(binary), local.local_endpoint());
            const auto request = co_await worker.read();
            REQUIRE(request.code == frp::type::datagram);
            CHECK(request.body == R"({"c":"YQBi","r":)" + peer + "}");

            co_await worker.write({frp::type::ping, "{}"});
            co_await worker.write({frp::type::datagram, R"({"c":"YQBi","r":)" + unknown + "}"});
            co_await worker.write({frp::type::datagram, R"({"c":"YQBi!","r":)" + peer + "}"});
            co_await worker.write({frp::type::datagram, R"({"r":)" + peer + "}"});
            const auto empty = co_await source.receive();
            CHECK(empty.data.empty());
            CHECK(empty.sender.port == local.local_endpoint().port);
            co_await worker.write(request);
            CHECK(pace::as_string_view((co_await source.receive()).data) == binary);
            co_await expect_no_reply(stranger);
        }
    );
}

TEST_CASE("tunnel frp UDP: a client pins the destination and separates remote endpoints")
{
    work_session(
        [](pace::task_group& group, frp::channel& server, frp::channel& worker, udp::socket& local) -> pace::task<void>
        {
            (void)group.spawn(tunnel::frp_udp_client(worker, local.local_endpoint()));
            udp::socket stranger(local.context(), {"127.0.0.1", 0});
            const std::string first = R"({"IP":"192.0.2.10","Port":2011,"Zone":""})";
            const std::string second = R"({"IP":"192.0.2.10","Port":2012,"Zone":""})";
            const auto foreign = addr(stranger.local_endpoint().port);
            co_await server.write({frp::type::datagram, R"({"c":"YQ==","l":)" + foreign + R"(,"r":)" + first + "}"});
            const auto a = co_await local.receive();
            CHECK(pace::as_string_view(a.data) == "a");
            co_await server.write({frp::type::datagram, R"({"r":)" + second + "}"});
            const auto b = co_await local.receive();
            CHECK(b.data.empty());
            REQUIRE(a.sender.port != b.sender.port);
            co_await stranger.send_to(pace::as_bytes("injected"), a.sender);
            co_await local.send_to(pace::as_bytes("b"), b.sender);
            CHECK((co_await server.read()).body == R"({"c":"Yg==","r":)" + second + "}");
            co_await local.send_to(a.data, a.sender);
            CHECK((co_await server.read()).body == R"({"c":"YQ==","r":)" + first + "}");
            co_await server.write({frp::type::datagram, R"({"r":)" + first + "}"});
            CHECK((co_await local.receive()).sender.port == a.sender.port);
            co_await expect_no_reply(stranger);
        }
    );
}

TEST_CASE("tunnel frp UDP: one work channel carries concurrent loopback clients and preserves empty datagrams")
{
    work_session(
        [](pace::task_group& group, frp::channel& server, frp::channel& worker, udp::socket& local) -> pace::task<void>
        {
            auto& target = group.own(udp::socket(local.context(), {"127.0.0.1", 0}));
            udp::socket a(local.context(), {"127.0.0.1", 0});
            udp::socket b(local.context(), {"127.0.0.1", 0});
            (void)group.spawn(tunnel::frp_udp_server(server, local));
            (void)group.spawn(tunnel::frp_udp_client(worker, target.local_endpoint()));
            co_await a.send_to({}, local.local_endpoint());
            const auto first = co_await target.receive();
            CHECK(first.data.empty());
            const std::string payload(1500, '\xff');
            co_await b.send_to(pace::as_bytes(payload), local.local_endpoint());
            const auto second = co_await target.receive();
            CHECK(pace::as_string_view(second.data) == payload);
            REQUIRE(first.sender.port != second.sender.port);
            co_await target.send_to(second.data, second.sender);
            co_await target.send_to({}, first.sender);
            CHECK((co_await a.receive()).data.empty());
            CHECK(pace::as_string_view((co_await b.receive()).data) == payload);
        }
    );
}
#endif
