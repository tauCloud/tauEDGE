#include <pace/net.hpp>
#include <pace/runtime.hpp>
#include "fakes.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <string>
#include <system_error>

#include <doctest/doctest.h>
#include <edge/core/outbound/direct.hpp>

#if defined(__APPLE__)
#include <set>
#include <vector>

#include <net/if.h>
#include <netinet/in.h>
#include <sys/socket.h>
#endif

using namespace std::chrono_literals;
using tau::edge::direct_outbound;
using tau::edge::session_meta;
using tau::edge::testing::to_bytes;
using tau::edge::testing::to_text;

namespace
{
session_meta tcp_to(std::string host, std::uint16_t port)
{
    return {.id = 1, .transport = tau::edge::network::tcp, .destination = {std::move(host), port}};
}

session_meta udp_session()
{
    return {.id = 2, .transport = tau::edge::network::udp, .destination = {"127.0.0.1", 9}};
}

pace::task<std::string> echo_once(tau::edge::stream& connection, std::string text)
{
    co_await connection.write_all(pace::as_bytes(text));
    const auto reply = co_await pace::read_exact(connection, text.size());
    co_return to_text(reply);
}
} // namespace

TEST_CASE("direct outbound: TCP to a numeric loopback destination")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto listener = pace::tcp::listen(io, {"127.0.0.1", 0});
            const auto port = listener.local_endpoint().port;
            io.spawn(tau::edge::testing::tcp_echo_server(std::move(listener)));

            direct_outbound direct;
            CHECK(direct.tag() == "direct");
            auto connection = co_await direct.connect(tcp_to("127.0.0.1", port));
            CHECK(co_await echo_once(*connection, "ping") == "ping");
            co_await connection->shutdown_write();
            std::array<std::byte, 16> buffer{};
            CHECK(co_await connection->read_some(buffer) == 0); // the echo server half-closes after our FIN
        }
    );
}

TEST_CASE("direct outbound: TCP to a domain destination resolves it")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto listener = pace::tcp::listen(io, {"127.0.0.1", 0});
            const auto port = listener.local_endpoint().port;
            io.spawn(tau::edge::testing::tcp_echo_server(std::move(listener)));

            // "localhost" resolves to ::1 and 127.0.0.1; happy eyeballs falls through to the IPv4 listener.
            direct_outbound direct;
            auto connection = co_await direct.connect(tcp_to("localhost", port));
            CHECK(co_await echo_once(*connection, "by name") == "by name");
        }
    );
}

TEST_CASE("direct outbound: TCP errors")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            direct_outbound direct;
            // A port nobody listens on: refused at once.
            auto listener = pace::tcp::listen(io, {"127.0.0.1", 0});
            const auto port = listener.local_endpoint().port;
            listener.close();
            bool refused = false;
            try
            {
                (void)co_await direct.connect(tcp_to("127.0.0.1", port));
            }
            catch (const std::system_error&)
            {
                refused = true;
            }
            CHECK(refused);

            bool rejected = false;
            try
            {
                (void)co_await direct.connect(tcp_to("", 80));
            }
            catch (const std::system_error& error)
            {
                rejected = error.code() == std::errc::invalid_argument;
            }
            CHECK(rejected);
        }
    );
}

TEST_CASE("direct outbound: TCP connect timeout")
{
    pace::run(
        []() -> pace::task<void>
        {
            // TEST-NET-1 is not routed: the SYN goes unanswered (or the host has no route and fails at once).
            direct_outbound direct("direct", {.connect_timeout = 200ms});
            const auto start = std::chrono::steady_clock::now();
            std::error_code failure;
            try
            {
                (void)co_await direct.connect(tcp_to("192.0.2.1", 9));
            }
            catch (const std::system_error& error)
            {
                failure = error.code();
            }
            const auto elapsed = std::chrono::steady_clock::now() - start;
            CHECK(failure);
            CHECK(elapsed < 2s);
            if (elapsed >= 150ms)
            {
                CHECK(failure == std::errc::timed_out);
            }
        }
    );
}

TEST_CASE("direct outbound: UDP round trip, numeric and domain peers")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            pace::udp::socket server(io, {"127.0.0.1", 0});
            const auto port = server.local_endpoint().port;
            io.spawn(tau::edge::testing::udp_echo_server(std::move(server)));

            direct_outbound direct;
            auto session = co_await direct.open_datagram(udp_session());
            std::array<std::byte, 2048> buffer{};

            co_await session->send({"127.0.0.1", port}, to_bytes("numeric"));
            auto reply = co_await session->receive(buffer);
            CHECK(to_text(std::span(buffer).first(reply.size)) == "numeric");
            CHECK(reply.peer.host == "127.0.0.1"); // not the dual-stack socket's ::ffff:127.0.0.1
            CHECK(reply.peer.port == port);

            co_await session->send({"localhost", port}, to_bytes("by name"));
            reply = co_await session->receive(buffer);
            CHECK(to_text(std::span(buffer).first(reply.size)) == "by name");
            CHECK(reply.peer == tau::edge::target{"127.0.0.1", port});

            // A name that cannot resolve drops the datagram instead of failing the session.
            co_await session->send({"no-such-host.invalid", port}, to_bytes("lost"));
            co_await session->send({"127.0.0.1", port}, to_bytes("still here"));
            reply = co_await session->receive(buffer);
            CHECK(to_text(std::span(buffer).first(reply.size)) == "still here");

            session->close();
            bool canceled = false;
            try
            {
                (void)co_await session->receive(buffer);
            }
            catch (const std::system_error& error)
            {
                canceled = error.code() == std::errc::operation_canceled;
            }
            CHECK(canceled);
        }
    );
}

TEST_CASE("direct outbound: the protect hook sees every socket and set_egress applies to the next one")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto listener = pace::tcp::listen(io, {"127.0.0.1", 0});
            const auto port = listener.local_endpoint().port;
            io.spawn(tau::edge::testing::tcp_echo_server(std::move(listener)));

            int first = 0;
            int second = 0;
            direct_outbound direct(
                "direct",
                {.egress = {
                     .protect = [&first](pace::native_socket_type fd)
                     {
                         CHECK(fd != pace::invalid_socket);
                         ++first;
                     }
                 }}
            );
            auto connection = co_await direct.connect(tcp_to("127.0.0.1", port));
            auto session = co_await direct.open_datagram(udp_session());
            CHECK(first == 2);

            direct.set_egress({.protect = [&second](pace::native_socket_type) { ++second; }});
            auto again = co_await direct.connect(tcp_to("127.0.0.1", port));
            CHECK(first == 2);
            CHECK(second == 1);
            CHECK(direct.egress()->protect);
        }
    );
}

#if defined(__APPLE__)
TEST_CASE("direct outbound: UDP relay sockets avoid ports held by IPv4 clients on Darwin")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            std::vector<pace::udp::socket> clients;
            std::set<std::uint16_t> ports;
            std::set<std::uint16_t> ipv6_ports;
            for (unsigned i = 0; i < 64; ++i)
            {
                auto& client = clients.emplace_back(io, pace::udp::endpoint{"127.0.0.1", 0});
                ports.insert(client.local_endpoint().port);
                auto& ipv6 = clients.emplace_back(io, pace::udp::endpoint{"::1", 0});
                ipv6_ports.insert(ipv6.local_endpoint().port);
            }
            auto meta = udp_session();
            unsigned checked = 0;
            direct_outbound direct(
                "direct",
                {.egress = {
                     .protect = [&](pace::native_socket_type fd)
                     {
                         sockaddr_storage addr{};
                         socklen_t size = sizeof(addr);
                         REQUIRE(::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &size) == 0);
                         REQUIRE(addr.ss_family == (meta.fixed_destination ? AF_INET : AF_INET6));
                         const auto port = addr.ss_family == AF_INET
                                               ? reinterpret_cast<const sockaddr_in*>(&addr)->sin_port
                                               : reinterpret_cast<const sockaddr_in6*>(&addr)->sin6_port;
                         CHECK_FALSE(ports.contains(ntohs(port)));
                         if (!meta.fixed_destination)
                         {
                             CHECK_FALSE(ipv6_ports.contains(ntohs(port)));
                         }
                         ++checked;
                     }
                 }}
            );
            meta.fixed_destination = true;
            co_await direct.open_datagram(meta);
            meta.fixed_destination = false;
            for (unsigned i = 0; i < 1024; ++i)
            {
                co_await direct.open_datagram(meta);
            }
            CHECK(checked == 1025);
        }
    );
}

TEST_CASE("direct outbound: interface_index reaches TCP and dual-stack UDP sockets (IP_BOUND_IF)")
{
    const unsigned loopback = ::if_nametoindex("lo0");
    REQUIRE(loopback != 0);
    pace::run(
        [loopback](pace::io_context& io) -> pace::task<void>
        {
            auto listener = pace::tcp::listen(io, {"127.0.0.1", 0});
            const auto port = listener.local_endpoint().port;
            io.spawn(tau::edge::testing::tcp_echo_server(std::move(listener)));

            const auto bound = [](pace::native_socket_type fd, int level, int name)
            {
                int index = 0;
                socklen_t size = sizeof(index);
                return ::getsockopt(fd, level, name, &index, &size) == 0 ? index : -1;
            };
            int tcp_v4 = -1;
            int udp_v4 = -1;
            int udp_v6 = -1;
            bool udp = false;
            direct_outbound direct(
                "direct",
                {.egress = {
                     .interface_index = loopback,
                     .protect = [&](pace::native_socket_type fd)
                     {
                         if (!udp)
                         {
                             if (tcp_v4 != -1)
                             {
                                 return;
                             }
                             tcp_v4 = bound(fd, IPPROTO_IP, IP_BOUND_IF);
                             return;
                         }
                         udp_v4 = bound(fd, IPPROTO_IP, IP_BOUND_IF);
                         udp_v6 = bound(fd, IPPROTO_IPV6, IPV6_BOUND_IF);
                     }
                 }}
            );
            // Bound to lo0, loopback traffic still flows.
            auto connection = co_await direct.connect(tcp_to("127.0.0.1", port));
            CHECK(co_await echo_once(*connection, "bound") == "bound");
            CHECK(tcp_v4 == static_cast<int>(loopback));

            udp = true;
            pace::udp::socket server(io, {"127.0.0.1", 0});
            const auto udp_port = server.local_endpoint().port;
            io.spawn(tau::edge::testing::udp_echo_server(std::move(server)));
            auto session = co_await direct.open_datagram(udp_session());
            // xnu keeps one bound interface per socket: IPV6_BOUND_IF also scopes IPv4-mapped traffic, and
            // IP_BOUND_IF is rejected on an IPv6 socket.
            CHECK(udp_v6 == static_cast<int>(loopback));
            CHECK(udp_v4 == -1);
            co_await session->send({"127.0.0.1", udp_port}, to_bytes("bound"));
            std::array<std::byte, 64> buffer{};
            const auto reply = co_await session->receive(buffer);
            CHECK(to_text(std::span(buffer).first(reply.size)) == "bound");

            // The binding takes effect: lo0 has no route to TEST-NET-1, so the connect fails at once instead of
            // following the default route.
            std::error_code failure;
            try
            {
                (void)co_await direct.connect(tcp_to("192.0.2.1", 9));
            }
            catch (const std::system_error& error)
            {
                failure = error.code();
            }
            CHECK(failure == std::errc::network_unreachable);
        }
    );
}
#endif
