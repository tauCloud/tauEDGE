// Hysteria 2 client and server over loopback QUIC.
#include <pace/http3.hpp>
#include <pace/runtime.hpp>
#include "data/certs.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <string>
#include <vector>

#include <doctest/doctest.h>
#include <tau/proxy/hysteria2/client.hpp>
#include <tau/proxy/hysteria2/server.hpp>

namespace hy2 = tau::proxy::hysteria2;
using namespace std::chrono_literals;
using tau::proxy::destination;

namespace
{
std::span<const std::byte> bytes(std::string_view text)
{
    return std::as_bytes(std::span(text.data(), text.size()));
}

std::string text(std::span<const std::byte> in)
{
    return {reinterpret_cast<const char*>(in.data()), in.size()};
}

// Echoes TCP streams and UDP datagrams; refuses TCP port 9 by dropping the stream untouched.
struct echo_handler final : tau::proxy::server_handler
{
    std::vector<destination> targets;
    std::vector<std::string> users;
    int sessions = 0;

    pace::task<void> handle_stream(
        std::unique_ptr<tau::proxy::stream> client,
        destination target,
        std::string user
    ) override
    {
        targets.push_back(target);
        users.push_back(user);
        if (target.port == 9)
        {
            client->close();
            co_return;
        }
        std::array<std::byte, 4096> buffer{};
        for (;;)
        {
            const auto count = co_await client->read_some(buffer);
            if (count == 0)
            {
                break;
            }
            co_await client->write_all(std::span(buffer).first(count));
        }
        co_await client->shutdown_write();
        client->close();
    }

    pace::task<void> handle_datagram(std::unique_ptr<tau::proxy::datagram_session> session, std::string user) override
    {
        users.push_back(user);
        ++sessions;
        std::vector<std::byte> buffer(65536);
        for (;;)
        {
            const auto received = co_await session->receive(buffer);
            co_await session->send(received.peer, std::span(buffer).first(received.size));
        }
    }
};

std::shared_ptr<const pace::crypto::trust_store> test_trust()
{
    auto store = std::make_shared<pace::crypto::trust_store>(pace::crypto::trust_roots::none);
    store->add_root(pace::crypto::certificates_from_pem(hysteria2_test::ca_pem).front());
    return store;
}

hy2::server_options server_settings()
{
    hy2::server_options options;
    options.certificate_pem = hysteria2_test::localhost_pem;
    options.private_key_pem = hysteria2_test::localhost_key;
    options.users = {{"alice", "alice-secret"}, {"Bob", "bob-secret"}};
    return options;
}

hy2::client_options client_settings(std::uint16_t port)
{
    hy2::client_options options;
    options.server = {"127.0.0.1", port};
    options.server_name = "localhost";
    options.trust = test_trust();
    options.auth = "alice-secret";
    return options;
}

pace::task<std::string> read_all(tau::proxy::stream& stream)
{
    std::string out;
    std::array<std::byte, 4096> buffer{};
    for (;;)
    {
        const auto count = co_await stream.read_some(buffer);
        if (count == 0)
        {
            co_return out;
        }
        out += text(std::span(buffer).first(count));
    }
}

// The error a task fails with, if any. Keeps co_await out of doctest's macros.
template <class Task>
pace::task<std::optional<std::error_code>> failure_of(Task work)
{
    try
    {
        (void)co_await std::move(work);
    }
    catch (const std::system_error& error)
    {
        co_return error.code();
    }
    co_return std::nullopt;
}

pace::task<std::string> echo(tau::proxy::stream& stream, std::string_view payload)
{
    co_await stream.write_all(bytes(payload));
    co_await stream.shutdown_write();
    co_return co_await read_all(stream);
}

// Runs `body(client)` against a server on loopback, then shuts both down.
template <class Body>
void with_server(
    echo_handler& handler,
    hy2::server_options server_options,
    std::function<void(hy2::client_options&)> adjust,
    Body body
)
{
    pace::run(
        [&](pace::io_context& io) -> pace::task<void>
        {
            hy2::server server(std::move(server_options), handler);
            auto listener = server.listen(io, {"127.0.0.1", 0});
            auto options = client_settings(listener->local_endpoint().port);
            if (adjust)
            {
                adjust(options);
            }
            co_await pace::with_deadline(
                pace::deadline::after(30s),
                pace::with_task_group(
                    [&](pace::task_group& group) -> pace::task<void>
                    {
                        (void)group.spawn(server.serve(*listener));
                        hy2::client client(io, options);
                        std::exception_ptr failure;
                        try
                        {
                            co_await body(client, *listener);
                        }
                        catch (...)
                        {
                            failure = std::current_exception();
                        }
                        client.close();
                        listener->close();
                        if (failure)
                        {
                            std::rethrow_exception(failure);
                        }
                    }
                )
            );
        }
    );
}
} // namespace

TEST_CASE("hysteria2 TCP over loopback")
{
    echo_handler handler;
    with_server(
        handler,
        server_settings(),
        {},
        [&](hy2::client& client, hy2::quic_listener&) -> pace::task<void>
        {
            const auto info = co_await client.handshake();
            CHECK(info.udp_enabled);
            CHECK(info.tx == 0);
            auto first = co_await client.connect({std::string("example.com"), 80});
            const auto hello = co_await echo(*first, "hello, hysteria");
            CHECK(hello == "hello, hysteria");
            // Many streams over the same connection, one of them large.
            std::string large(300000, 'x');
            for (std::size_t i = 0; i < large.size(); ++i)
            {
                large[i] = static_cast<char>('a' + i % 26);
            }
            auto second = co_await client.connect({tau::proxy::ipv4_address{{10, 1, 2, 3}}, 443});
            const auto large_echo = co_await echo(*second, large);
            CHECK(large_echo == large);
            auto third = co_await client.connect(*tau::proxy::parse_destination("[2001:db8::1]:8443"));
            const auto v6 = co_await echo(*third, "v6");
            CHECK(v6 == "v6");
            CHECK(client.connections() == 1);
            // A refused target: the handler drops the stream, the client sees an error.
            const auto refused = co_await failure_of(client.connect({std::string("example.com"), 9}));
            CHECK(refused.has_value());
            auto after = co_await client.connect({std::string("example.com"), 80});
            const auto fine = co_await echo(*after, "still fine");
            CHECK(fine == "still fine");
        }
    );
    REQUIRE(handler.targets.size() == 5);
    CHECK(handler.targets[0] == destination{std::string("example.com"), 80});
    CHECK(handler.targets[1] == destination{tau::proxy::ipv4_address{{10, 1, 2, 3}}, 443});
    CHECK(handler.targets[2].to_string() == "[2001:db8::1]:8443");
    CHECK(handler.users[0] == "alice");
}

TEST_CASE("hysteria2 UDP over loopback, fragmented datagrams included")
{
    echo_handler handler;
    with_server(
        handler,
        server_settings(),
        [](hy2::client_options& options) { options.auth = "BOB:bob-secret"; },
        [&](hy2::client& client, hy2::quic_listener&) -> pace::task<void>
        {
            auto session = co_await client.open_datagram();
            const destination dns{tau::proxy::ipv4_address{{1, 1, 1, 1}}, 53};
            std::vector<std::byte> buffer(65536);
            for (const std::size_t size : {std::size_t{1}, std::size_t{100}, std::size_t{1000}, std::size_t{3000}})
            {
                std::vector<std::byte> payload(size);
                for (std::size_t i = 0; i < size; ++i)
                {
                    payload[i] = static_cast<std::byte>(i * 7 + size);
                }
                // Datagrams may be lost even on loopback: retry a few times.
                bool echoed = false;
                for (int attempt = 0; attempt < 5 && !echoed; ++attempt)
                {
                    co_await session->send(dns, payload);
                    try
                    {
                        const auto received =
                            co_await pace::with_deadline(pace::deadline::after(1s), session->receive(buffer));
                        CHECK(received.peer == dns);
                        CHECK(std::vector<std::byte>(buffer.begin(), buffer.begin() + received.size) == payload);
                        echoed = true;
                    }
                    catch (const std::system_error&)
                    {
                    }
                }
                CHECK_MESSAGE(echoed, "no echo for a datagram of ", size, " bytes");
            }
            // Over 4096 bytes with the header: dropped, as by the reference.
            co_await session->send(dns, std::vector<std::byte>(4090));
            // A second session gets its own ID and its own server-side session.
            auto other = co_await client.open_datagram();
            co_await other->send({std::string("example.org"), 123}, bytes("ping"));
            const auto received = co_await pace::with_deadline(pace::deadline::after(5s), other->receive(buffer));
            CHECK(received.peer == destination{std::string("example.org"), 123});
            CHECK(text(std::span(buffer).first(received.size)) == "ping");
        }
    );
    CHECK(handler.sessions == 2);
    CHECK(handler.users.front() == "Bob");
}

TEST_CASE("hysteria2 authentication failure gets the masquerade 404")
{
    echo_handler handler;
    with_server(
        handler,
        server_settings(),
        [](hy2::client_options& options) { options.auth = "wrong"; },
        [&](hy2::client& client, hy2::quic_listener& listener) -> pace::task<void>
        {
            try
            {
                (void)co_await client.handshake();
                FAIL("authentication should fail");
            }
            catch (const std::system_error& error)
            {
                CHECK(error.code() == std::errc::permission_denied);
                CHECK(std::string(error.what()).find("404") != std::string::npos);
            }
            // A plain HTTP/3 client sees an ordinary 404 page.
            pace::tls::config tls;
            tls.trust = test_trust();
            tls.alpn = {"h3"};
            auto connection = co_await pace::quic::connect(tls, listener.local_endpoint(), "localhost");
            const auto response = co_await pace::http3::async_get(std::move(connection), "localhost", "/index.html");
            CHECK(response.status == 404);
            CHECK(response.body == "404 page not found\n");
        }
    );
    CHECK(handler.targets.empty());
}

TEST_CASE("hysteria2 masquerade handler")
{
    echo_handler handler;
    auto options = server_settings();
    options.masquerade = [](pace::http::request request) -> pace::http::response
    { return pace::http::text("masquerade " + request.target, 200); };
    with_server(
        handler,
        std::move(options),
        {},
        [&](hy2::client& client, hy2::quic_listener& listener) -> pace::task<void>
        {
            pace::tls::config tls;
            tls.trust = test_trust();
            tls.alpn = {"h3"};
            auto connection = co_await pace::quic::connect(tls, listener.local_endpoint(), "localhost");
            const auto response = co_await pace::http3::async_get(std::move(connection), "localhost", "/page");
            CHECK(response.status == 200);
            CHECK(response.body == "masquerade /page");
            // The right password still authenticates.
            (void)co_await client.handshake();
        }
    );
}

TEST_CASE("hysteria2 Salamander, Brutal and fast open")
{
    echo_handler handler;
    auto options = server_settings();
    options.obfs_password = "salamander-secret";
    options.down = 3'000'000;
    with_server(
        handler,
        std::move(options),
        [](hy2::client_options& client)
        {
            client.obfs_password = "salamander-secret";
            client.up = 5'000'000;
            client.down = 4'000'000;
            client.fast_open = true;
        },
        [&](hy2::client& client, hy2::quic_listener&) -> pace::task<void>
        {
            const auto info = co_await client.handshake();
            // Client tx = min(client up, server down).
            CHECK(info.tx == 3'000'000);
            const auto statistics = client.statistics();
            REQUIRE(statistics);
            CHECK(statistics->pacing_rate == 3'000'000);
            auto stream = co_await client.connect({std::string("example.com"), 80});
            const auto echoed = co_await echo(*stream, "obfuscated");
            CHECK(echoed == "obfuscated");
            // Fast open: connect() returns before the refusal, which surfaces on the first read.
            auto refused = co_await client.connect({std::string("example.com"), 9});
            std::array<std::byte, 16> buffer{};
            const auto error = co_await failure_of(refused->read_some(buffer));
            CHECK(error.has_value());
        }
    );
}

TEST_CASE("hysteria2 Salamander mismatch fails the handshake")
{
    echo_handler handler;
    auto options = server_settings();
    options.obfs_password = "salamander-secret";
    with_server(
        handler,
        std::move(options),
        [](hy2::client_options& client)
        {
            client.obfs_password = "another-secret";
            client.transport.handshake_timeout = 1s;
        },
        [&](hy2::client& client, hy2::quic_listener&) -> pace::task<void>
        {
            const auto error = co_await failure_of(client.handshake());
            CHECK(error.has_value());
        }
    );
}
