#include <pace/crypto.hpp>
#include <pace/net.hpp>
#include <pace/runtime.hpp>
#include <pace/tls.hpp>
#include "fakes.hpp"
#include "outbound_test_support.hpp"

#include <charconv>
#include <chrono>
#include <format>
#include <optional>
#include <string>
#include <system_error>

#include <doctest/doctest.h>
#include <edge/core/outbound/direct.hpp>
#include <edge/core/outbound/http.hpp>
#include <edge/core/outbound/socks.hpp>

using namespace std::chrono_literals;
using tau::edge::direct_outbound;
using tau::edge::http_options;
using tau::edge::http_outbound;
using namespace tau::edge::testing;

namespace
{
const std::string test_data = TAUEDGE_TEST_DATA;

/// What the tiny CONNECT proxy expects and does.
struct proxy_behaviour
{
    /// Required Proxy-Authorization value; empty accepts anything.
    std::string authorization;
    std::string informational;
    /// Sent right after the 200 answer, in the same write, before relaying.
    std::string banner;
    /// The last request head seen.
    std::shared_ptr<std::string> last_head = std::make_shared<std::string>();
};

std::optional<std::string> header(std::string_view head, std::string_view name)
{
    std::size_t at = 0;
    while ((at = head.find("\r\n", at)) != std::string_view::npos)
    {
        at += 2;
        const auto line = head.substr(at, head.find("\r\n", at) - at);
        if (line.size() > name.size() + 1 && line.substr(0, name.size()) == name && line[name.size()] == ':')
        {
            auto value = line.substr(name.size() + 1);
            while (value.starts_with(' '))
            {
                value.remove_prefix(1);
            }
            return std::string(value);
        }
    }
    return std::nullopt;
}

/// One CONNECT exchange, then a relay to the requested (numeric) destination.
template <pace::byte_stream Stream>
pace::task<void> serve_connect(Stream& client, proxy_behaviour behaviour)
{
    const auto head = co_await read_request_head(client);
    *behaviour.last_head = head;
    const auto line = head.substr(0, head.find("\r\n"));
    if (!line.starts_with("CONNECT ") || !line.ends_with(" HTTP/1.1"))
    {
        co_await client.write_all(pace::as_bytes("HTTP/1.1 400 Bad Request\r\n\r\n"));
        co_return;
    }
    if (!behaviour.authorization.empty() && header(head, "Proxy-Authorization") != behaviour.authorization)
    {
        co_await client.write_all(pace::as_bytes("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"));
        co_return;
    }
    const auto authority = line.substr(8, line.size() - 8 - 9);
    const auto colon = authority.rfind(':');
    auto host = authority.substr(0, colon);
    if (host.starts_with('[') && host.ends_with(']'))
    {
        host = host.substr(1, host.size() - 2);
    }
    std::uint16_t port = 0;
    std::from_chars(authority.data() + colon + 1, authority.data() + authority.size(), port);
    std::optional<pace::tcp::stream> upstream;
    try
    {
        upstream.emplace(co_await pace::tcp::connect(pace::tcp::endpoint{std::string(host), port}));
    }
    catch (const std::system_error&)
    {
    }
    if (!upstream)
    {
        co_await client.write_all(pace::as_bytes("HTTP/1.1 502 Bad Gateway\r\n\r\n"));
        co_return;
    }
    const auto answer = behaviour.informational + "HTTP/1.1 200 Connection established\r\n\r\n" + behaviour.banner;
    co_await client.write_all(pace::as_bytes(answer));
    (void)co_await pace::relay(client, *upstream);
}

pace::task<void> connect_proxy(pace::tcp::listener listener, proxy_behaviour behaviour)
{
    const auto session = [](pace::tcp::stream client, proxy_behaviour behaviour) -> pace::task<void>
    {
        try
        {
            co_await serve_connect(client, std::move(behaviour));
        }
        catch (const std::exception&)
        {
        }
    };
    try
    {
        while (true)
        {
            listener.context().spawn(session(co_await listener.accept(), behaviour));
        }
    }
    catch (const std::exception&)
    {
    }
}

/// The same proxy behind TLS with the test certificate for localhost and 127.0.0.1.
pace::task<void> connect_proxy_tls(pace::tcp::listener listener, proxy_behaviour behaviour)
{
    pace::tls::config config;
    config.identity =
        pace::crypto::credentials::from_pem_files(test_data + "/tls/localhost.pem", test_data + "/tls/localhost.key");
    const auto session =
        [](pace::tcp::stream client, pace::tls::config config, proxy_behaviour behaviour) -> pace::task<void>
    {
        try
        {
            pace::tls::stream secured(std::move(client), std::move(config), pace::tls::role::server);
            co_await secured.handshake();
            co_await serve_connect(secured, std::move(behaviour));
        }
        catch (const std::exception&)
        {
        }
    };
    try
    {
        while (true)
        {
            listener.context().spawn(session(co_await listener.accept(), config, behaviour));
        }
    }
    catch (const std::exception&)
    {
    }
}

std::uint16_t start_connect_proxy(pace::io_context& io, proxy_behaviour behaviour = {}, bool tls = false)
{
    auto listener = pace::tcp::listen(io, {"127.0.0.1", 0});
    const auto port = listener.local_endpoint().port;
    if (tls)
    {
        io.spawn(connect_proxy_tls(std::move(listener), std::move(behaviour)));
    }
    else
    {
        io.spawn(connect_proxy(std::move(listener), std::move(behaviour)));
    }
    return port;
}

http_options proxy_at(std::uint16_t port)
{
    return {.server = {"127.0.0.1", port}};
}
} // namespace

TEST_CASE("http outbound: CONNECT through a loopback proxy")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            const auto echo = start_tcp_echo(io);
            proxy_behaviour behaviour;
            const auto proxy = start_connect_proxy(io, behaviour);

            direct_outbound direct;
            auto options = proxy_at(proxy);
            options.headers = {{"X-Test", "yes"}};
            http_outbound http("http", options, &direct);
            CHECK(http.tag() == "http");
            auto connection = co_await http.connect(tcp_session("127.0.0.1", echo));
            CHECK(co_await round_trip(*connection, "through http") == "through http");
            CHECK(behaviour.last_head->starts_with(std::format("CONNECT 127.0.0.1:{} HTTP/1.1\r\n", echo)));
            CHECK(header(*behaviour.last_head, "Host") == std::format("127.0.0.1:{}", echo));
            CHECK(header(*behaviour.last_head, "X-Test") == "yes");
            CHECK_FALSE(header(*behaviour.last_head, "Proxy-Authorization").has_value());

            // IPv6 destinations are bracketed in the request target.
            (void)co_await failure_of(http.connect(tcp_session("::1", echo)));
            CHECK(behaviour.last_head->starts_with(std::format("CONNECT [::1]:{} HTTP/1.1\r\n", echo)));
        }
    );
}

TEST_CASE("http outbound: basic authentication")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            const auto echo = start_tcp_echo(io);
            // base64("user:pass") is dXNlcjpwYXNz.
            const auto proxy = start_connect_proxy(io, {.authorization = "Basic dXNlcjpwYXNz"});

            auto good = proxy_at(proxy);
            good.username = "user";
            good.password = "pass";
            http_outbound authorized("good", good);
            auto connection = co_await authorized.connect(tcp_session("127.0.0.1", echo));
            CHECK(co_await round_trip(*connection, "authorized") == "authorized");

            auto wrong = good;
            wrong.password = "nope";
            http_outbound rejected("wrong", wrong);
            CHECK(
                co_await failure_of(rejected.connect(tcp_session("127.0.0.1", echo))) == std::errc::permission_denied
            );

            http_outbound anonymous("anonymous", proxy_at(proxy));
            CHECK(
                co_await failure_of(anonymous.connect(tcp_session("127.0.0.1", echo))) == std::errc::permission_denied
            );
        }
    );
}

TEST_CASE("http outbound: answers other than 2xx and bytes after the answer")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            const auto echo = start_tcp_echo(io);
            const auto proxy =
                start_connect_proxy(io, {.informational = "HTTP/1.1 103 Early Hints\r\n\r\n", .banner = "BANNER"});
            http_outbound http("http", proxy_at(proxy));

            // The proxy cannot reach the destination: 502.
            auto closed = pace::tcp::listen(io, {"127.0.0.1", 0});
            const auto nobody = closed.local_endpoint().port;
            closed.close();
            CHECK(co_await failure_of(http.connect(tcp_session("127.0.0.1", nobody))) == std::errc::connection_refused);

            // Bytes the proxy sends right after its answer reach the caller first.
            auto connection = co_await http.connect(tcp_session("127.0.0.1", echo));
            const auto banner = co_await pace::read_exact(*connection, 6);
            CHECK(to_text(banner) == "BANNER");
            CHECK(co_await round_trip(*connection, "after banner") == "after banner");
        }
    );
}

TEST_CASE("http outbound: TLS to the proxy")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            const auto echo = start_tcp_echo(io);
            const auto proxy = start_connect_proxy(io, {}, true);

            // Verified against the test CA, by name.
            auto verified = proxy_at(proxy);
            verified.tls = {.enabled = true, .server_name = "localhost", .certificate_path = test_data + "/tls/ca.pem"};
            http_outbound trusted("trusted", verified);
            auto connection = co_await trusted.connect(tcp_session("127.0.0.1", echo));
            CHECK(co_await round_trip(*connection, "over tls") == "over tls");

            // By IP address: the certificate lists 127.0.0.1 too.
            auto by_address = verified;
            by_address.tls.server_name.clear();
            http_outbound address("address", by_address);
            auto second = co_await address.connect(tcp_session("127.0.0.1", echo));
            CHECK(co_await round_trip(*second, "by address") == "by address");

            // The system roots do not trust the test CA.
            auto untrusted = proxy_at(proxy);
            untrusted.tls = {.enabled = true, .server_name = "localhost"};
            http_outbound strict("strict", untrusted);
            CHECK(static_cast<bool>(co_await failure_of(strict.connect(tcp_session("127.0.0.1", echo)))));

            // insecure accepts it anyway.
            untrusted.tls.insecure = true;
            http_outbound lax("lax", untrusted);
            auto third = co_await lax.connect(tcp_session("127.0.0.1", echo));
            CHECK(co_await round_trip(*third, "insecure") == "insecure");
        }
    );
}

TEST_CASE("http outbound: through a SOCKS detour")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            const auto echo = start_tcp_echo(io);
            const auto proxy = start_connect_proxy(io);
            socks_counter counter;
            const auto socks_port = start_socks(io, counter);
            tau::edge::socks_outbound socks("socks", {.server = {"127.0.0.1", socks_port}});
            http_outbound http("http", proxy_at(proxy), &socks);
            auto connection = co_await http.connect(tcp_session("127.0.0.1", echo));
            CHECK(co_await round_trip(*connection, "http over socks") == "http over socks");
            CHECK(counter.requests->load() == 1);
        }
    );
}

TEST_CASE("http outbound: no UDP, and invalid options")
{
    pace::run(
        []() -> pace::task<void>
        {
            http_outbound http("http", proxy_at(8080));
            CHECK(co_await failure_of(http.open_datagram(udp_session())) == std::errc::operation_not_supported);
        }
    );
    CHECK_THROWS_AS(http_outbound("", proxy_at(8080)), std::invalid_argument);
    CHECK_THROWS_AS(http_outbound("x", proxy_at(0)), std::invalid_argument);
    CHECK_THROWS_AS(
        http_outbound("x", http_options{.server = {"127.0.0.1", 8080}, .headers = {{"X-Bad", "a\r\nb"}}}),
        std::invalid_argument
    );
}
