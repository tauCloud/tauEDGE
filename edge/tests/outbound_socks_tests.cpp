#include <pace/net.hpp>
#include <pace/proxy.hpp>
#include <pace/runtime.hpp>
#include "fakes.hpp"
#include "outbound_test_support.hpp"

#include <array>
#include <chrono>
#include <string>
#include <system_error>

#include <doctest/doctest.h>
#include <edge/core/outbound/direct.hpp>
#include <edge/core/outbound/socks.hpp>

using namespace std::chrono_literals;
using tau::edge::direct_outbound;
using tau::edge::socks_options;
using tau::edge::socks_outbound;
using tau::edge::target;
using namespace tau::edge::testing;

namespace
{
using password_auth = pace::proxy::authentication<pace::proxy::password_method>;

password_auth require_password(std::string username, std::string password)
{
    return password_auth(
        pace::proxy::password_method{
            .verify = [username, password](const pace::proxy::password_request& request)
            { return request.login.username == username && request.login.password == password; },
        }
    );
}

socks_options server_at(std::uint16_t port)
{
    return {.server = {"127.0.0.1", port}};
}

/// Sends `text` to the UDP echo server through `session` and checks the reply and its peer.
pace::task<void> udp_round_trip(tau::edge::datagram_session& session, std::uint16_t echo_port, std::string text)
{
    co_await session.send({"127.0.0.1", echo_port}, to_bytes(text));
    std::array<std::byte, 2048> buffer{};
    const auto reply = co_await pace::with_deadline(pace::deadline::after(5s), session.receive(buffer));
    CHECK(to_text(std::span(buffer).first(reply.size)) == text);
    CHECK(reply.peer == target{"127.0.0.1", echo_port});
}
} // namespace

TEST_CASE("socks outbound: CONNECT through PACE's SOCKS5 server")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            const auto echo = start_tcp_echo(io);
            socks_counter counter;
            const auto proxy = start_socks(io, counter);

            direct_outbound direct;
            socks_outbound socks("proxy", server_at(proxy), &direct);
            CHECK(socks.tag() == "proxy");
            CHECK(&socks.detour() == &direct);
            auto connection = co_await socks.connect(tcp_session("127.0.0.1", echo));
            CHECK(co_await round_trip(*connection, "through socks") == "through socks");
            CHECK(counter.requests->load() == 1);

            // A domain destination is resolved by the server.
            auto by_name = co_await socks.connect(tcp_session("localhost", echo));
            CHECK(co_await round_trip(*by_name, "by name") == "by name");

            // Half-close passes through: the echo server answers our FIN with its own.
            co_await connection->shutdown_write();
            std::array<std::byte, 16> buffer{};
            CHECK(co_await connection->read_some(buffer) == 0);
        }
    );
}

TEST_CASE("socks outbound: without a detour it connects directly")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            const auto echo = start_tcp_echo(io);
            const auto proxy = start_socks(io);
            socks_outbound socks("proxy", server_at(proxy));
            CHECK(socks.detour().tag() == "proxy/direct");
            auto connection = co_await socks.connect(tcp_session("127.0.0.1", echo));
            CHECK(co_await round_trip(*connection, "ping") == "ping");
        }
    );
}

TEST_CASE("socks outbound: the server's reply becomes the error")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            const auto proxy = start_socks(io);
            auto closed = pace::tcp::listen(io, {"127.0.0.1", 0});
            const auto nobody = closed.local_endpoint().port;
            closed.close();

            socks_outbound socks("proxy", server_at(proxy));
            CHECK(
                co_await failure_of(socks.connect(tcp_session("127.0.0.1", nobody))) == std::errc::connection_refused
            );
            CHECK(co_await failure_of(socks.connect(tcp_session("", 80))) == std::errc::invalid_argument);
        }
    );
}

TEST_CASE("socks outbound: username and password")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            const auto echo = start_tcp_echo(io);
            const auto proxy = start_socks(io, {}, require_password("alice", "secret"));

            auto good = server_at(proxy);
            good.username = "alice";
            good.password = "secret";
            socks_outbound authorized("good", good);
            auto connection = co_await authorized.connect(tcp_session("127.0.0.1", echo));
            CHECK(co_await round_trip(*connection, "authenticated") == "authenticated");

            auto wrong = good;
            wrong.password = "guess";
            socks_outbound rejected("wrong", wrong);
            CHECK(
                co_await failure_of(rejected.connect(tcp_session("127.0.0.1", echo))) == std::errc::permission_denied
            );

            // No credentials: the server offers no acceptable method.
            socks_outbound anonymous("anonymous", server_at(proxy));
            CHECK(
                co_await failure_of(anonymous.connect(tcp_session("127.0.0.1", echo))) == std::errc::permission_denied
            );
            CHECK(co_await failure_of(anonymous.open_datagram(udp_session())) == std::errc::permission_denied);
        }
    );
}

TEST_CASE("socks outbound: UDP ASSOCIATE round trips, full-cone")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            const auto first = start_udp_echo(io);
            const auto second = start_udp_echo(io);
            const auto proxy = start_socks(io);

            direct_outbound direct;
            socks_outbound socks("proxy", server_at(proxy), &direct);
            auto session = co_await socks.open_datagram(udp_session());
            CHECK(&session->context() == &io);
            co_await udp_round_trip(*session, first, "one");
            co_await udp_round_trip(*session, second, "two"); // another peer on the same association
            co_await udp_round_trip(*session, first, "three");

            session->close();
            std::array<std::byte, 64> buffer{};
            CHECK(co_await failure_of(session->receive(buffer)) == std::errc::operation_canceled);
            CHECK(
                co_await failure_of(session->send({"127.0.0.1", first}, to_bytes("late")))
                == std::errc::operation_canceled
            );
        }
    );
}

TEST_CASE("socks outbound: a named relay stays on a verified path and pins its first address")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            struct names final : tau::edge::resolver
            {
                unsigned calls = 0;
                pace::task<tau::edge::resolved_addresses> resolve(
                    std::string name,
                    std::optional<tau::edge::query_strategy>
                ) override
                {
                    CHECK(name == "relay.test");
                    ++calls;
                    co_return tau::edge::resolved_addresses{{"127.0.0.1"}};
                }
            } dns;
            auto listener = pace::tcp::listen(io, {"127.0.0.1", 0});
            const auto port = listener.local_endpoint().port;
            // Echo the entire encapsulated datagram. Only this detour knows relay.test.
            io.spawn(
                [](pace::tcp::listener server, std::uint16_t relay) -> pace::task<void>
                {
                    for (int i = 0; i < 2; ++i)
                    {
                        auto control = co_await server.accept();
                        (void)co_await pace::read_exact(control, 3);
                        co_await control.write_all(std::array{std::byte{5}, std::byte{0}});
                        (void)co_await pace::read_exact(control, 10);
                        co_await control.write_all(
                            pace::proxy::socks5::wire::encode_reply(pace::proxy::reply::success, {"relay.test", relay})
                        );
                        std::array<std::byte, 1> eof{};
                        (void)co_await control.read_some(eof);
                    }
                }(std::move(listener), start_udp_echo(io))
            );
            direct_outbound direct("direct", {.name_resolver = &dns});
            socks_outbound socks("proxy", server_at(port), &direct);
            auto session = co_await socks.open_datagram(udp_session());
            co_await udp_round_trip(*session, 10001, "first");
            co_await udp_round_trip(*session, 10002, "second");
            CHECK(dns.calls == 1);
            session->close();

            struct unverified final : tau::edge::outbound
            {
                direct_outbound tcp;
                std::string_view tag() const noexcept override
                {
                    return "unverified";
                }
                pace::task<std::unique_ptr<tau::edge::stream>> connect(const tau::edge::session_meta& hop) override
                {
                    return tcp.connect(hop);
                }
                pace::task<std::unique_ptr<tau::edge::datagram_session>> open_datagram(
                    const tau::edge::session_meta& hop
                ) override
                {
                    CHECK(hop.fixed_destination);
                    CHECK(hop.destination.host == "relay.test");
                    co_return std::make_unique<fake_datagram_session>(pace::this_context());
                }
            } detour;
            socks_outbound denied("denied", server_at(port), &detour);
            CHECK(co_await failure_of(denied.open_datagram(udp_session())) == std::errc::operation_not_supported);
        }
    );
}

TEST_CASE("socks outbound: the association ends when the server closes its TCP connection")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            // A fake server: answers UDP ASSOCIATE with a relay address, then closes the control connection.
            auto listener = pace::tcp::listen(io, {"127.0.0.1", 0});
            const auto port = listener.local_endpoint().port;
            pace::udp::socket relay(io, {"127.0.0.1", 0});
            const auto relay_port = relay.local_endpoint().port;
            io.spawn(
                [](pace::tcp::listener server, std::uint16_t answer) -> pace::task<void>
                {
                    namespace wire = pace::proxy::socks5::wire;
                    auto control = co_await server.accept();
                    (void)co_await pace::read_exact(control, 3); // greeting: 5, 1, 0
                    co_await control.write_all(std::array{std::byte{5}, std::byte{0}});
                    (void)co_await pace::read_exact(control, 10); // request with an IPv4 address
                    co_await control.write_all(wire::encode_reply(pace::proxy::reply::success, {"0.0.0.0", answer}));
                    co_await pace::sleep_for(50ms);
                    control.close();
                }(std::move(listener), relay_port)
            );

            socks_outbound socks("proxy", server_at(port));
            auto session = co_await socks.open_datagram(udp_session());
            std::array<std::byte, 64> buffer{};
            const auto ended =
                co_await pace::with_deadline(pace::deadline::after(5s), failure_of(session->receive(buffer)));
            CHECK(ended == std::errc::operation_canceled);
        }
    );
}

TEST_CASE("socks outbound: socks over socks through the detour, TCP and UDP")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            const auto echo = start_tcp_echo(io);
            const auto udp_echo = start_udp_echo(io);
            socks_counter inner_count;
            socks_counter outer_count;
            const auto inner_port = start_socks(io, inner_count);
            const auto outer_port = start_socks(io, outer_count, require_password("bob", "pw"));

            direct_outbound direct;
            socks_outbound inner("inner", server_at(inner_port), &direct);
            auto outer_options = server_at(outer_port);
            outer_options.username = "bob";
            outer_options.password = "pw";
            socks_outbound outer("outer", outer_options, &inner);

            auto connection = co_await outer.connect(tcp_session("127.0.0.1", echo));
            CHECK(co_await round_trip(*connection, "chained") == "chained");
            // The inner server carried the connection to the outer one, which carried it to the echo server.
            CHECK(inner_count.requests->load() == 1);
            CHECK(outer_count.requests->load() == 1);

            // UDP: the outer association's control connection goes through the inner server's CONNECT, and its
            // datagrams through the inner server's own association.
            auto session = co_await outer.open_datagram(udp_session());
            co_await udp_round_trip(*session, udp_echo, "nested datagram");
            co_await udp_round_trip(*session, udp_echo, "and another");
            CHECK(inner_count.requests->load() == 3); // CONNECT for the control, UDP ASSOCIATE for the datagrams
            CHECK(outer_count.requests->load() == 2);
        }
    );
}

TEST_CASE("socks outbound: connect_timeout bounds a server that never answers")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto listener = pace::tcp::listen(io, {"127.0.0.1", 0});
            const auto port = listener.local_endpoint().port;
            io.spawn(silent_server(std::move(listener)));

            auto options = server_at(port);
            options.connect_timeout = 200ms;
            socks_outbound socks("proxy", options);
            const auto start = std::chrono::steady_clock::now();
            CHECK(co_await failure_of(socks.connect(tcp_session("127.0.0.1", 9))) == std::errc::timed_out);
            CHECK(std::chrono::steady_clock::now() - start < 3s);
        }
    );
}

TEST_CASE("socks outbound: network restriction and invalid options")
{
    pace::run(
        []() -> pace::task<void>
        {
            auto options = server_at(1080);
            options.only = tau::edge::network::tcp;
            socks_outbound tcp_only("tcp-only", options);
            CHECK(co_await failure_of(tcp_only.open_datagram(udp_session())) == std::errc::operation_not_supported);
            options.only = tau::edge::network::udp;
            socks_outbound udp_only("udp-only", options);
            CHECK(
                co_await failure_of(udp_only.connect(tcp_session("127.0.0.1", 80)))
                == std::errc::operation_not_supported
            );
        }
    );
    CHECK_THROWS_AS(socks_outbound("", server_at(1080)), std::invalid_argument);
    CHECK_THROWS_AS(socks_outbound("x", socks_options{.server = {"", 1080}}), std::invalid_argument);
    CHECK_THROWS_AS(socks_outbound("x", socks_options{.server = {"127.0.0.1", 0}}), std::invalid_argument);
    CHECK_THROWS_AS(
        socks_outbound("x", socks_options{.server = {"127.0.0.1", 1080}, .username = "user"}),
        std::invalid_argument
    );
    CHECK_THROWS_AS(
        socks_outbound("x", socks_options{.server = {"127.0.0.1", 1080}, .connect_timeout = 0ms}),
        std::invalid_argument
    );
}
