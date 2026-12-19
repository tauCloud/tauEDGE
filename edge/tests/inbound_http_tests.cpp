#include <pace/http.hpp>
#include <pace/http1.hpp>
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
#include <edge/core/inbound/http.hpp>
#include <edge/core/inbound/mixed.hpp>
#include <edge/core/outbound/direct.hpp>
#include <edge/core/relay.hpp>

using namespace std::chrono_literals;
using tau::edge::http_inbound;
using tau::edge::mixed_inbound;
using tau::edge::proxy_inbound_options;
using tau::edge::target;
using tau::edge::testing::echo_handler;
using tau::edge::testing::echo_once;
using tau::edge::testing::read_until;
using tau::edge::testing::serving;

namespace
{
proxy_inbound_options options_for(std::string tag, std::vector<tau::edge::proxy_user> users = {})
{
    return {.tag = std::move(tag), .listen = {"127.0.0.1", 0}, .users = std::move(users)};
}

std::string proxy_url(std::string_view scheme, const tau::edge::proxy_inbound& inbound, std::string_view login = {})
{
    return std::string(scheme) + "://" + std::string(login) + (login.empty() ? "" : "@")
           + "127.0.0.1:" + std::to_string(inbound.local_endpoint().port);
}

// Tunnels echo arbitrary bytes. Forward requests need an HTTP origin with a framed response.
class http_origin final : public echo_handler
{
public:
    std::string until;
    std::string forwarded;

    pace::task<void> handle_stream(tau::edge::session_meta meta, std::unique_ptr<tau::edge::stream> client) override
    {
        if (until.empty())
        {
            co_await echo_handler::handle_stream(std::move(meta), std::move(client));
            co_return;
        }
        streams.push_back(std::move(meta));
        forwarded = co_await read_until(*client, std::exchange(until, {}));
        co_await client->write_all(
            pace::as_bytes("HTTP/1.1 204 No Content\r\nConnection: X-Hop\r\nX-Hop: private\r\nX-End: kept\r\n\r\n")
        );
    }
};

/// Send a request through the proxy and read the final response head.
pace::task<std::string> forward_raw(std::uint16_t port, std::string request)
{
    auto client = co_await pace::tcp::connect({"127.0.0.1", port});
    co_await client.write_all(pace::as_bytes(request));
    co_return co_await read_until(client, "\r\n\r\n");
}

/// The CONNECT request's answer head.
pace::task<std::string> connect_raw(std::uint16_t port, std::string extra_fields = {})
{
    auto client = co_await pace::tcp::connect({"127.0.0.1", port});
    co_await client.write_all(
        pace::as_bytes("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n" + extra_fields + "\r\n")
    );
    co_return co_await read_until(client, "\r\n\r\n");
}
} // namespace

TEST_CASE("http inbound: CONNECT through PACE's proxy chain")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            http_origin handler;
            http_inbound inbound(io, options_for("http-in"), handler);
            co_await serving(
                inbound,
                [&]() -> pace::task<void>
                {
                    const pace::proxy::chain route({proxy_url("http", inbound)});
                    auto tunnel = co_await route.connect({"example.com", 443});
                    CHECK(co_await echo_once(tunnel, "tls bytes") == "tls bytes");
                    co_await tunnel.shutdown_write();
                    std::array<std::byte, 8> buffer{};
                    CHECK(co_await tunnel.read_some(buffer) == 0);

                    auto v6 = co_await route.connect({"2001:db8::1", 8443});
                    CHECK(co_await echo_once(v6, "v6") == "v6");

                    REQUIRE(handler.streams.size() == 2);
                    const auto& session = handler.streams.front();
                    CHECK(session.inbound_tag == "http-in");
                    CHECK(session.transport == tau::edge::network::tcp);
                    CHECK(session.destination == target{"example.com", 443});
                    CHECK(session.source.host == "127.0.0.1");
                    CHECK(session.user.empty());
                    CHECK(handler.streams[1].destination == target{"2001:db8::1", 8443});
                }
            );
        }
    );
}

TEST_CASE("http inbound: Basic authentication, 407 without it")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            http_origin handler;
            http_inbound inbound(io, options_for("http-auth", {{"alice", "secret"}}), handler);
            const auto port = inbound.local_endpoint().port;
            co_await serving(
                inbound,
                [&]() -> pace::task<void>
                {
                    const pace::proxy::chain route({proxy_url("http", inbound, "alice:secret")});
                    auto tunnel = co_await route.connect({"example.com", 443});
                    CHECK(co_await echo_once(tunnel, "ok") == "ok");
                    REQUIRE(handler.streams.size() == 1);
                    CHECK(handler.streams.front().user == "alice");

                    const auto missing = co_await connect_raw(port);
                    CHECK(missing.starts_with("HTTP/1.1 407"));
                    CHECK(missing.find("Proxy-Authenticate: Basic realm=\"tauEDGE\"") != std::string::npos);

                    // "alice:wrong"
                    const auto wrong = co_await connect_raw(port, "Proxy-Authorization: Basic YWxpY2U6d3Jvbmc=\r\n");
                    CHECK(wrong.starts_with("HTTP/1.1 407"));

                    bool refused = false;
                    try
                    {
                        const pace::proxy::chain anonymous({proxy_url("http", inbound)});
                        (void)co_await anonymous.connect({"example.com", 443});
                    }
                    catch (const std::system_error&)
                    {
                        refused = true;
                    }
                    CHECK(refused);

                    // A forwarded request needs it too; "alice:secret".
                    handler.until = "\r\n\r\n";
                    const auto response = co_await forward_raw(
                        port,
                        "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n"
                        "Proxy-Authorization: Basic YWxpY2U6c2VjcmV0\r\n\r\n"
                    );
                    CHECK(response.starts_with("HTTP/1.1 204"));
                    CHECK(handler.forwarded.starts_with("GET / HTTP/1.1\r\n"));
                    CHECK(handler.forwarded.find("Proxy-Authorization") == std::string::npos);
                    REQUIRE(handler.streams.size() == 2);
                    CHECK(handler.streams[1].user == "alice");
                }
            );
        }
    );
}

TEST_CASE("http inbound: a forwarded request reaches the handler in origin form")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            http_origin handler;
            http_inbound inbound(io, options_for("http-in"), handler);
            const auto port = inbound.local_endpoint().port;
            co_await serving(
                inbound,
                [&]() -> pace::task<void>
                {
                    handler.until = "\r\n\r\nbody";
                    auto client = co_await pace::tcp::connect({"127.0.0.1", port});
                    co_await client.write_all(
                        pace::as_bytes(
                            "POST http://example.com:8080/path?q=1 HTTP/1.1\r\n"
                            "Host: example.com:8080\r\n"
                            "Proxy-Connection: keep-alive\r\n"
                            "Connection: keep-alive, X-Hop\r\n"
                            "X-Hop: drop me\r\n"
                            "Keep-Alive: timeout=5\r\n"
                            "Content-Length: 4\r\n"
                            "User-Agent: test\r\n"
                            "\r\n"
                            "bodyGET /pipelined HTTP/1.1\r\nHost: other.example\r\n\r\n"
                        )
                    );
                    const auto response = co_await read_until(client, "\r\n\r\n");
                    CHECK(response.starts_with("HTTP/1.1 204"));
                    CHECK(response.find("X-Hop") == std::string::npos);
                    CHECK(response.find("X-End: kept") != std::string::npos);
                    const auto& echoed = handler.forwarded;
                    CHECK(echoed.starts_with("POST /path?q=1 HTTP/1.1\r\n"));
                    CHECK(echoed.find("Host: example.com:8080\r\n") != std::string::npos);
                    CHECK(echoed.find("Content-Length: 4\r\n") != std::string::npos);
                    CHECK(echoed.find("User-Agent: test\r\n") != std::string::npos);
                    CHECK(echoed.find("Connection: close\r\n") != std::string::npos);
                    CHECK(echoed.find("Proxy-Connection") == std::string::npos);
                    CHECK(echoed.find("X-Hop") == std::string::npos);
                    CHECK(echoed.find("Keep-Alive") == std::string::npos);
                    CHECK(echoed.find("keep-alive") == std::string::npos);
                    CHECK(echoed.ends_with("\r\n\r\nbody"));

                    REQUIRE(handler.streams.size() == 1);
                    CHECK(handler.streams.front().destination == target{"example.com", 8080});

                    // The default port, and an IPv6 literal.
                    handler.until = "\r\n\r\n";
                    (void)co_await forward_raw(port, "GET http://example.org/ HTTP/1.1\r\nHost: example.org\r\n\r\n");
                    handler.until = "\r\n\r\n";
                    (void)co_await forward_raw(port, "GET http://[2001:db8::2]/ HTTP/1.0\r\n\r\n");
                    REQUIRE(handler.streams.size() == 3);
                    CHECK(handler.streams[1].destination == target{"example.org", 80});
                    CHECK(handler.streams[2].destination == target{"2001:db8::2", 80});

                    // https:// needs CONNECT.
                    const auto https =
                        co_await forward_raw(port, "GET https://example.org/ HTTP/1.1\r\nHost: example.org\r\n\r\n");
                    CHECK(https.starts_with("HTTP/1.1 400"));
                    CHECK(handler.streams.size() == 3);
                }
            );
        }
    );
}

TEST_CASE("http inbound: forward proxying end to end through PACE's HTTP client and the direct outbound")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto origin = pace::tcp::listen(io, {"127.0.0.1", 0});
            const auto origin_port = origin.local_endpoint().port;
            tau::edge::direct_outbound direct;
            tau::edge::relay_handler relay(direct);
            http_inbound inbound(io, options_for("http-in"), relay);
            co_await pace::with_task_group(
                [&](pace::task_group& group) -> pace::task<void>
                {
                    (void)group.spawn(
                        pace::http1::serve(
                            origin,
                            [](pace::http::request request)
                            {
                                return pace::http::text(
                                    request.method + " " + request.target
                                    + " host=" + std::string(request.header("Host"))
                                    + " proxy=" + std::string(request.header("Proxy-Connection"))
                                );
                            }
                        )
                    );
                    co_await serving(
                        inbound,
                        [&]() -> pace::task<void>
                        {
                            const pace::proxy::chain route({proxy_url("http", inbound)});
                            const auto url = "http://127.0.0.1:" + std::to_string(origin_port) + "/hello?x=1";
                            auto response = co_await pace::http1::async_get(io, url, {}, {.proxy = &route});
                            CHECK(response.status == 200);
                            CHECK(
                                response.body
                                == "GET /hello?x=1 host=127.0.0.1:" + std::to_string(origin_port) + " proxy="
                            );
                            // Again, on a new connection.
                            response = co_await pace::http1::async_get(io, url, {}, {.proxy = &route});
                            CHECK(response.status == 200);
                        }
                    );
                    group.cancel();
                }
            );
        }
    );
}

TEST_CASE("mixed inbound: SOCKS5, SOCKS4a and HTTP on one port")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            http_origin handler;
            mixed_inbound inbound(io, options_for("mixed-in"), handler);
            const auto port = inbound.local_endpoint().port;
            co_await serving(
                inbound,
                [&]() -> pace::task<void>
                {
                    const pace::proxy::chain socks({proxy_url("socks5h", inbound)});
                    auto a = co_await socks.connect({"socks.example", 1});
                    CHECK(co_await echo_once(a, "socks5") == "socks5");

                    const pace::proxy::chain http({proxy_url("http", inbound)});
                    auto b = co_await http.connect({"connect.example", 2});
                    CHECK(co_await echo_once(b, "connect") == "connect");

                    handler.until = "\r\n\r\n";
                    const auto response = co_await forward_raw(
                        port,
                        "GET http://forward.example:3/x HTTP/1.1\r\nHost: forward.example:3\r\n\r\n"
                    );
                    CHECK(response.starts_with("HTTP/1.1 204"));
                    CHECK(handler.forwarded.starts_with("GET /x HTTP/1.1\r\n"));

                    auto c = co_await pace::tcp::connect({"127.0.0.1", port});
                    co_await c.write_all(
                        pace::as_bytes(
                            std::string(
                                "\x04\x01\x00\x04\x00\x00\x00\x01\x00"
                                "four.example\x00",
                                22
                            )
                        )
                    );
                    CHECK((co_await pace::read_exact(c, 8))[1] == std::byte{0x5a});
                    CHECK(co_await echo_once(c, "socks4a") == "socks4a");

                    auto control = co_await pace::proxy::open(
                        {"127.0.0.1", port},
                        pace::proxy::command::udp_associate,
                        {"0.0.0.0", 0}
                    );
                    auto association = co_await pace::proxy::udp_association::attach(std::move(control));
                    co_await association.send_to(pace::as_bytes("udp"), {"udp.example", 5});
                    const auto reply =
                        co_await pace::with_deadline(pace::deadline::after(5s), association.receive_from());
                    CHECK(std::string(pace::as_string_view(reply.data)) == "udp");

                    REQUIRE(handler.streams.size() == 4);
                    CHECK(handler.streams[0].destination == target{"socks.example", 1});
                    CHECK(handler.streams[1].destination == target{"connect.example", 2});
                    CHECK(handler.streams[2].destination == target{"forward.example", 3});
                    CHECK(handler.streams[3].destination == target{"four.example", 4});
                    REQUIRE(handler.datagrams.size() == 1);
                    CHECK(handler.datagrams[0].destination == target{"udp.example", 5});
                    for (const auto& session : handler.streams)
                    {
                        CHECK(session.inbound_tag == "mixed-in");
                    }
                }
            );
        }
    );
}

TEST_CASE("mixed inbound: users apply to every protocol")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            http_origin handler;
            mixed_inbound inbound(io, options_for("mixed-auth", {{"alice", "secret"}}), handler);
            const auto port = inbound.local_endpoint().port;
            co_await serving(
                inbound,
                [&]() -> pace::task<void>
                {
                    const pace::proxy::chain socks({proxy_url("socks5h", inbound, "alice:secret")});
                    auto a = co_await socks.connect({"socks.example", 1});
                    CHECK(co_await echo_once(a, "s") == "s");
                    const pace::proxy::chain http({proxy_url("http", inbound, "alice:secret")});
                    auto b = co_await http.connect({"connect.example", 2});
                    CHECK(co_await echo_once(b, "h") == "h");
                    REQUIRE(handler.streams.size() == 2);
                    CHECK(handler.streams[0].user == "alice");
                    CHECK(handler.streams[1].user == "alice");

                    CHECK((co_await connect_raw(port)).starts_with("HTTP/1.1 407"));
                    bool refused = false;
                    try
                    {
                        const pace::proxy::chain anonymous({proxy_url("socks5h", inbound)});
                        (void)co_await anonymous.connect({"socks.example", 1});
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

TEST_CASE("http inbound: tunnels outlive the handshake timeout")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            http_origin handler;
            auto options = options_for("http-in");
            options.handshake_timeout = 100ms;
            http_inbound inbound(io, options, handler);
            const auto port = inbound.local_endpoint().port;
            co_await serving(
                inbound,
                [&]() -> pace::task<void>
                {
                    const pace::proxy::chain route({proxy_url("http", inbound)});
                    auto tunnel = co_await route.connect({"example.com", 443});
                    handler.until = "\r\n\r\nand here";
                    auto forward = co_await pace::tcp::connect({"127.0.0.1", port});
                    co_await forward.write_all(
                        pace::as_bytes(
                            "POST http://example.com/ HTTP/1.1\r\nHost: example.com\r\nContent-Length: 8\r\n\r\n"
                        )
                    );
                    co_await pace::this_context().sleep_for(300ms);
                    CHECK(co_await echo_once(tunnel, "still here") == "still here");
                    co_await forward.write_all(pace::as_bytes("and here"));
                    CHECK((co_await read_until(forward, "\r\n\r\n")).starts_with("HTTP/1.1 204"));
                    CHECK(handler.forwarded.ends_with("and here"));
                }
            );
        }
    );
}
