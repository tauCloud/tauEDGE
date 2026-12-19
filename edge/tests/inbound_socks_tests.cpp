#include <pace/net.hpp>
#include <pace/proxy.hpp>
#include <pace/runtime.hpp>
#include "inbound_test_support.hpp"

#include <array>
#include <chrono>
#include <string>
#include <system_error>
#include <vector>

#include <doctest/doctest.h>
#include <edge/core/inbound/socks.hpp>

using namespace std::chrono_literals;
using tau::edge::proxy_inbound_options;
using tau::edge::socks_inbound;
using tau::edge::target;
using tau::edge::testing::echo_handler;
using tau::edge::testing::echo_once;
using tau::edge::testing::serving;

namespace
{
proxy_inbound_options socks_options(std::vector<tau::edge::proxy_user> users = {})
{
    return {.tag = "socks-in", .listen = {"127.0.0.1", 0}, .users = std::move(users)};
}

pace::proxy::authentication<pace::proxy::password_method> login(std::string username, std::string password)
{
    return pace::proxy::authentication{
        pace::proxy::password_method{.login = {std::move(username), std::move(password)}}
    };
}
} // namespace

TEST_CASE("socks inbound: SOCKS5 CONNECT without authentication hands the stream to the handler")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            echo_handler handler;
            socks_inbound inbound(io, socks_options(), handler);
            const auto port = inbound.local_endpoint().port;
            CHECK(port != 0);
            CHECK(inbound.tag() == "socks-in");
            co_await serving(
                inbound,
                [&]() -> pace::task<void>
                {
                    // socks5h: the name goes to the proxy unresolved.
                    const pace::proxy::chain route({"socks5h://127.0.0.1:" + std::to_string(port)});
                    auto tunnel = co_await route.connect({"example.com", 443});
                    CHECK(co_await echo_once(tunnel, "through socks5") == "through socks5");
                    CHECK(inbound.running());
                    co_await tunnel.shutdown_write();
                    std::array<std::byte, 16> buffer{};
                    CHECK(co_await tunnel.read_some(buffer) == 0);

                    REQUIRE(handler.streams.size() == 1);
                    const auto session = handler.streams.front(); // a copy: the vector grows below
                    CHECK(session.id != 0);
                    CHECK(session.inbound_tag == "socks-in");
                    CHECK(session.transport == tau::edge::network::tcp);
                    CHECK(session.destination == target{"example.com", 443});
                    CHECK(session.source.host == "127.0.0.1");
                    CHECK(session.source.port == tunnel.local_endpoint().port);
                    CHECK(session.user.empty());

                    // An IP literal stays one.
                    auto second = co_await route.connect({"192.0.2.7", 8080});
                    CHECK(co_await echo_once(second, "x") == "x");
                    REQUIRE(handler.streams.size() == 2);
                    CHECK(handler.streams[1].destination == target{"192.0.2.7", 8080});
                    CHECK(handler.streams[1].id != session.id);
                }
            );
            CHECK_FALSE(inbound.running());
        }
    );
}

TEST_CASE("socks inbound: SOCKS5 username/password authentication")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            echo_handler handler;
            socks_inbound inbound(io, socks_options({{"alice", "secret"}, {"bob", "hunter2"}}), handler);
            const pace::proxy::address proxy{"127.0.0.1", inbound.local_endpoint().port};
            co_await serving(
                inbound,
                [&]() -> pace::task<void>
                {
                    auto accepted = co_await pace::proxy::open(
                        proxy,
                        pace::proxy::command::connect,
                        {"example.org", 80},
                        login("bob", "hunter2")
                    );
                    CHECK(co_await echo_once(accepted.transport, "authenticated") == "authenticated");
                    REQUIRE(handler.streams.size() == 1);
                    CHECK(handler.streams.front().user == "bob");
                    CHECK(handler.streams.front().destination == target{"example.org", 80});

                    // The chain carries credentials in the URL.
                    const pace::proxy::chain route(
                        {"socks5h://alice:secret@" + proxy.host + ":" + std::to_string(proxy.port)}
                    );
                    auto by_url = co_await route.connect({"example.net", 22});
                    CHECK(co_await echo_once(by_url, "alice") == "alice");
                    REQUIRE(handler.streams.size() == 2);
                    CHECK(handler.streams[1].user == "alice");

                    // A wrong password is refused.
                    bool refused = false;
                    try
                    {
                        (void)co_await pace::proxy::open(
                            proxy,
                            pace::proxy::command::connect,
                            {"example.org", 80},
                            login("alice", "wrong")
                        );
                    }
                    catch (const std::system_error& error)
                    {
                        refused = true;
                        CHECK(error.code() == pace::proxy::reply::denied);
                    }
                    CHECK(refused);

                    // So is a client that offers no authentication.
                    refused = false;
                    try
                    {
                        (void)co_await pace::proxy::open(proxy, pace::proxy::command::connect, {"example.org", 80});
                    }
                    catch (const std::system_error&)
                    {
                        refused = true;
                    }
                    CHECK(refused);
                    CHECK(handler.streams.size() == 2);
                }
            );
        }
    );
}

TEST_CASE("socks inbound: SOCKS5 UDP ASSOCIATE round trip")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            echo_handler handler;
            socks_inbound inbound(io, socks_options({{"alice", "secret"}}), handler);
            const pace::proxy::address proxy{"127.0.0.1", inbound.local_endpoint().port};
            co_await serving(
                inbound,
                [&]() -> pace::task<void>
                {
                    auto control = co_await pace::proxy::open(
                        proxy,
                        pace::proxy::command::udp_associate,
                        {"0.0.0.0", 0},
                        login("alice", "secret")
                    );
                    CHECK(control.bound.host == "127.0.0.1");
                    CHECK(control.bound.port != 0);
                    auto association = co_await pace::proxy::udp_association::attach(std::move(control));

                    co_await association.send_to(pace::as_bytes("first"), {"192.0.2.53", 53});
                    auto reply = co_await pace::with_deadline(pace::deadline::after(5s), association.receive_from());
                    CHECK(reply.target == pace::proxy::address{"192.0.2.53", 53});
                    CHECK(std::string(pace::as_string_view(reply.data)) == "first");

                    // Full cone: the same association reaches another destination, by name too.
                    co_await association.send_to(pace::as_bytes("second"), {"dns.example", 5353});
                    reply = co_await pace::with_deadline(pace::deadline::after(5s), association.receive_from());
                    CHECK(reply.target == pace::proxy::address{"dns.example", 5353});
                    CHECK(std::string(pace::as_string_view(reply.data)) == "second");

                    REQUIRE(handler.datagrams.size() == 1);
                    const auto& session = handler.datagrams.front();
                    CHECK(session.transport == tau::edge::network::udp);
                    CHECK(session.inbound_tag == "socks-in");
                    CHECK(session.destination == target{"192.0.2.53", 53}); // the first datagram's
                    CHECK(session.source.host == "127.0.0.1");
                    CHECK(session.source.port == association.local_endpoint().port);
                    CHECK(session.user == "alice");

                    // Closing the control connection ends the association and the handler.
                    association.close();
                    for (int i = 0; i < 200 && handler.datagrams_ended == 0; ++i)
                    {
                        co_await pace::this_context().sleep_for(5ms);
                    }
                    CHECK(handler.datagrams_ended == 1);
                }
            );
        }
    );
}

TEST_CASE("socks inbound: only the control peer and declared UDP port can start the session")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            echo_handler handler;
            socks_inbound inbound(io, socks_options(), handler);
            const pace::proxy::address proxy{"127.0.0.1", inbound.local_endpoint().port};
            co_await serving(
                inbound,
                [&]() -> pace::task<void>
                {
                    pace::udp::socket client(io, {"127.0.0.1", 0});
                    pace::udp::socket other(io, {"127.0.0.1", 0});
                    const auto port = client.local_endpoint().port;
                    auto control =
                        co_await pace::proxy::open(proxy, pace::proxy::command::udp_associate, {"192.0.2.42", port});
                    auto packets = pace::proxy::socks5::wire::encode_udp({"ignored.test", 53}, pace::as_bytes("wrong"));
                    co_await other.send_to(packets.front(), {control.bound.host, control.bound.port});
                    auto association =
                        co_await pace::proxy::udp_association::attach(std::move(control), std::move(client));
                    co_await association.send_to(pace::as_bytes("right"), {"origin.test", 80});
                    auto reply = co_await pace::with_deadline(pace::deadline::after(5s), association.receive_from());
                    CHECK(pace::as_string_view(reply.data) == "right");
                    REQUIRE(handler.datagrams.size() == 1);
                    CHECK(handler.datagrams.front().source == target{"127.0.0.1", port});
                    CHECK(handler.datagrams.front().destination == target{"origin.test", 80});
                }
            );
        }
    );
}

TEST_CASE("socks inbound: UDP ASSOCIATE is refused when udp is off; BIND always")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            echo_handler handler;
            auto options = socks_options();
            options.udp = false;
            socks_inbound inbound(io, options, handler);
            const pace::proxy::address proxy{"127.0.0.1", inbound.local_endpoint().port};
            co_await serving(
                inbound,
                [&]() -> pace::task<void>
                {
                    for (const auto cmd : {pace::proxy::command::udp_associate, pace::proxy::command::bind})
                    {
                        bool refused = false;
                        try
                        {
                            (void)co_await pace::proxy::open(proxy, cmd, {"0.0.0.0", 0});
                        }
                        catch (const std::system_error& error)
                        {
                            refused = true;
                            CHECK(error.code() == pace::proxy::reply::command_unsupported);
                        }
                        CHECK(refused);
                    }
                    CHECK(handler.datagrams.empty());
                }
            );
        }
    );
}

TEST_CASE("socks inbound: SOCKS4a CONNECT, and SOCKS4 refused when users are configured")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            echo_handler handler;
            socks_inbound open(io, socks_options(), handler);
            socks_inbound locked(io, socks_options({{"alice", "secret"}}), handler);
            co_await serving(
                open,
                [&]() -> pace::task<void>
                {
                    co_await serving(
                        locked,
                        [&]() -> pace::task<void>
                        {
                            // VN 4, CONNECT, port 8443, 0.0.0.1 (4a), user "u", then the name.
                            const std::string request(
                                "\x04\x01\x20\xfb\x00\x00\x00\x01u\x00"
                                "example.com\x00",
                                22
                            );
                            auto client = co_await pace::tcp::connect({"127.0.0.1", open.local_endpoint().port});
                            co_await client.write_all(pace::as_bytes(request));
                            const auto reply = co_await pace::read_exact(client, 8);
                            CHECK(reply[0] == std::byte{0});
                            CHECK(reply[1] == std::byte{0x5a});
                            CHECK(co_await echo_once(client, "socks4a") == "socks4a");
                            REQUIRE(handler.streams.size() == 1);
                            CHECK(handler.streams.front().destination == target{"example.com", 8443});

                            // Plain SOCKS4 to an address.
                            const std::string plain("\x04\x01\x00\x50\xc0\x00\x02\x07\x00", 9);
                            auto second = co_await pace::tcp::connect({"127.0.0.1", open.local_endpoint().port});
                            co_await second.write_all(pace::as_bytes(plain));
                            CHECK((co_await pace::read_exact(second, 8))[1] == std::byte{0x5a});
                            CHECK(co_await echo_once(second, "socks4") == "socks4");
                            REQUIRE(handler.streams.size() == 2);
                            CHECK(handler.streams[1].destination == target{"192.0.2.7", 80});

                            auto refused = co_await pace::tcp::connect({"127.0.0.1", locked.local_endpoint().port});
                            co_await refused.write_all(pace::as_bytes(request));
                            CHECK((co_await pace::read_exact(refused, 8))[1] == std::byte{0x5b});
                            CHECK(handler.streams.size() == 2);
                        }
                    );
                }
            );
        }
    );
}

TEST_CASE("socks inbound: a stalled handshake times out; stop() ends active sessions")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            echo_handler handler;
            auto options = socks_options();
            options.handshake_timeout = 100ms;
            socks_inbound inbound(io, options, handler);
            const auto port = inbound.local_endpoint().port;
            pace::proxy::stream* open_tunnel = nullptr;
            std::optional<pace::proxy::stream> tunnel;
            co_await serving(
                inbound,
                [&]() -> pace::task<void>
                {
                    // Sends nothing: closed by the inbound after the handshake timeout.
                    auto silent = co_await pace::tcp::connect({"127.0.0.1", port});
                    std::array<std::byte, 8> buffer{};
                    std::size_t read = 1;
                    try
                    {
                        read = co_await pace::with_deadline(pace::deadline::after(5s), silent.read_some(buffer));
                    }
                    catch (const std::system_error& error)
                    {
                        CHECK(error.code() != std::errc::timed_out);
                        read = 0;
                    }
                    CHECK(read == 0);

                    const pace::proxy::chain route({"socks5://127.0.0.1:" + std::to_string(port)});
                    tunnel.emplace(co_await route.connect({"127.0.0.1", 9}));
                    open_tunnel = &*tunnel;
                    CHECK(co_await echo_once(*tunnel, "alive") == "alive");
                    CHECK(inbound.connections() == 1);
                }
            );
            // run() returned after stop(): the session was cancelled and joined.
            CHECK(inbound.connections() == 0);
            CHECK(handler.streams_ended == 1);
            std::array<std::byte, 8> buffer{};
            std::size_t read = 1;
            try
            {
                read = co_await open_tunnel->read_some(buffer);
            }
            catch (const std::system_error&)
            {
                read = 0;
            }
            CHECK(read == 0);
        }
    );
}

TEST_CASE("socks inbound: invalid options are refused")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            echo_handler handler;
            auto options = socks_options();
            options.max_connections = 0;
            CHECK_THROWS_AS(socks_inbound(io, options, handler), std::invalid_argument);
            options = socks_options({{"a:b", "secret"}});
            CHECK_THROWS_AS(socks_inbound(io, options, handler), std::invalid_argument);
            options = socks_options({{"alice", ""}});
            CHECK_THROWS_AS(socks_inbound(io, options, handler), std::invalid_argument);
            co_return;
        }
    );
}
