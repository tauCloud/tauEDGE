// Hysteria 2 client and server over loopback QUIC.
#include <pace/http3.hpp>
#include <pace/runtime.hpp>
#include "data/certs.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstring>
#include <set>
#include <string>
#include <vector>

#include <doctest/doctest.h>
#include <tau/proxy/hysteria2/client.hpp>
#include <tau/proxy/hysteria2/protocol.hpp>
#include <tau/proxy/hysteria2/realm.hpp>
#include <tau/proxy/hysteria2/server.hpp>
#include <tau/transfer/peer_path.hpp>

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

pace::udp::endpoint loopback(std::uint16_t port)
{
    pace::udp::endpoint endpoint;
    endpoint.address = "127.0.0.1";
    endpoint.port = port;
    return endpoint;
}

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
    options.server = loopback(port);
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
            auto listener = server.listen(io, loopback(0));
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

TEST_CASE("hysteria2 supplies the peer fallback only on its dedicated server transport")
{
    const auto options = hy2::server_options::default_transport();
    CHECK(options.assume_peer_max_datagram_frame_size == 1200);
    CHECK(options.request_ack_frequency);
    CHECK(options.initial_max_stream_data == 1024 * 1024);
    CHECK(options.initial_max_data == 4 * 1024 * 1024);
    CHECK(options.max_datagram_frame_size == 1200);
    CHECK(hy2::client_options{}.transport.assume_peer_max_datagram_frame_size == 0);
    CHECK(pace::quic::transport_options{}.assume_peer_max_datagram_frame_size == 0);
}

TEST_CASE("hysteria2 native packet processing is limited to servers without Salamander")
{
    echo_handler handler;
    pace::run(
        [&](pace::io_context& io) -> pace::task<void>
        {
            auto options = server_settings();
            hy2::server plain(options, handler);
            auto native = plain.bind(io, loopback(0));
            CHECK(std::holds_alternative<std::unique_ptr<hy2::plain_listener>>(native));
            options.obfs_password = "test-password";
            hy2::server obfuscated(std::move(options), handler);
            auto transformed = obfuscated.bind(io, loopback(0));
            CHECK(std::holds_alternative<std::unique_ptr<hy2::quic_listener>>(transformed));
            co_return;
        }
    );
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
                // Send immediately, including the first packet while the server may still be awaiting
                // the 233 acknowledgement. Retrying would hide a handoff that consumed this datagram.
                co_await session->send(dns, payload);
                const auto received = co_await pace::with_deadline(pace::deadline::after(5s), session->receive(buffer));
                CHECK(received.peer == dns);
                CHECK(std::vector<std::byte>(buffer.begin(), buffer.begin() + received.size) == payload);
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
    {
        auto page = pace::http::text("masquerade " + request.target, 200);
        page.handoff = true; // The configured site cannot enable the protocol switch.
        return page;
    };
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
            pace::http3::connection site(std::move(connection), "localhost");
            for (const std::string path : {"/page", "/second"})
            {
                pace::http::request request;
                request.method = "GET";
                request.target = path;
                const auto response = co_await site.request(std::move(request));
                CHECK(response.status == 200);
                CHECK(response.body == "masquerade " + path);
            }
            site.close();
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

TEST_CASE("hysteria2 UDP disabled by the server")
{
    echo_handler handler;
    auto options = server_settings();
    options.disable_udp = true;
    with_server(
        handler,
        std::move(options),
        {},
        [&](hy2::client& client, hy2::quic_listener&) -> pace::task<void>
        {
            const auto info = co_await client.handshake();
            CHECK_FALSE(info.udp_enabled);
            const auto error = co_await failure_of(client.open_datagram());
            REQUIRE(error.has_value());
            CHECK(*error == std::errc::operation_not_supported);
        }
    );
}

TEST_CASE("hysteria2 certificate pinning")
{
    std::array<std::byte, 32> pin{};
    const std::string_view digest = hysteria2_test::localhost_sha256;
    for (std::size_t i = 0; i < pin.size(); ++i)
    {
        pin[i] = static_cast<std::byte>(std::stoi(std::string(digest.substr(2 * i, 2)), nullptr, 16));
    }
    echo_handler handler;
    SUBCASE("insecure with the right pin")
    {
        with_server(
            handler,
            server_settings(),
            [&](hy2::client_options& options)
            {
                options.trust = nullptr;
                options.insecure = true;
                options.server_name = "not-the-certificate-name.example";
                options.pin_sha256 = pin;
            },
            [&](hy2::client& client, hy2::quic_listener&) -> pace::task<void>
            {
                const auto error = co_await failure_of(client.handshake());
                CHECK_FALSE(error.has_value());
            }
        );
    }
    SUBCASE("a wrong pin fails before the password is sent")
    {
        pin[0] ^= std::byte{1};
        with_server(
            handler,
            server_settings(),
            [&](hy2::client_options& options) { options.pin_sha256 = pin; },
            [&](hy2::client& client, hy2::quic_listener&) -> pace::task<void>
            {
                const auto error = co_await failure_of(client.handshake());
                REQUIRE(error.has_value());
                CHECK(*error == std::errc::protocol_error);
            }
        );
    }
    SUBCASE("an untrusted certificate fails without insecure")
    {
        with_server(
            handler,
            server_settings(),
            [&](hy2::client_options& options)
            { options.trust = std::make_shared<pace::crypto::trust_store>(pace::crypto::trust_roots::none); },
            [&](hy2::client& client, hy2::quic_listener&) -> pace::task<void>
            {
                const auto error = co_await failure_of(client.handshake());
                CHECK(error.has_value());
            }
        );
    }
}

TEST_CASE("hysteria2 client reconnects after the connection is lost; keep-alive prevents it")
{
    echo_handler handler;
    SUBCASE("idle timeout, then reconnect")
    {
        with_server(
            handler,
            server_settings(),
            [](hy2::client_options& options)
            {
                options.keep_alive = {};
                options.transport.idle_timeout = 500ms;
            },
            [&](hy2::client& client, hy2::quic_listener&) -> pace::task<void>
            {
                (void)co_await client.handshake();
                CHECK(client.connections() == 1);
                co_await pace::sleep_for(1500ms);
                CHECK_FALSE(client.info().has_value());
                auto stream = co_await client.connect({std::string("example.com"), 80});
                const auto echoed = co_await echo(*stream, "again");
                CHECK(echoed == "again");
                CHECK(client.connections() == 2);
            }
        );
    }
    SUBCASE("QUIC PING keeps a TCP-only connection alive without DATAGRAM support")
    {
        auto server = server_settings();
        server.disable_udp = true;
        server.transport.max_datagram_frame_size = 0;
        with_server(
            handler,
            std::move(server),
            [](hy2::client_options& options)
            {
                options.keep_alive = 150ms;
                options.transport.idle_timeout = 500ms;
            },
            [&](hy2::client& client, hy2::quic_listener&) -> pace::task<void>
            {
                (void)co_await client.handshake();
                co_await pace::sleep_for(1500ms);
                CHECK(client.info().has_value());
                auto stream = co_await client.connect({std::string("example.com"), 80});
                const auto echoed = co_await echo(*stream, "same connection");
                CHECK(echoed == "same connection");
                CHECK(client.connections() == 1);
            }
        );
    }
}

namespace
{
// Forwards what arrives on `front` to `target` and the answers back to the last sender, as the DNAT rule of a port
// hopping deployment would (here the server sees the relay's address, which QUIC handles as a NAT rebinding).
pace::task<void> relay_udp(
    pace::udp::socket& front,
    pace::udp::socket& back,
    pace::udp::endpoint target,
    const bool& pause_replies
)
{
    std::optional<pace::udp::endpoint> sender;
    co_await pace::with_task_group(
        [&](pace::task_group& group) -> pace::task<void>
        {
            (void)group.spawn(
                [&]() -> pace::task<void>
                {
                    std::vector<std::byte> buffer(65536);
                    for (;;)
                    {
                        const auto answer = co_await back.receive_from(buffer);
                        if (sender && !pause_replies)
                        {
                            (void)co_await front.send_to(std::span(buffer).first(answer.size), *sender);
                        }
                    }
                }
            );
            std::vector<std::byte> buffer(65536);
            for (;;)
            {
                const auto request = co_await front.receive_from(buffer);
                sender = request.sender;
                (void)co_await back.send_to(std::span(buffer).first(request.size), target);
            }
        }
    );
}

// A caller's datagram path for the detour test: a plain UDP socket towards 127.0.0.1.
class udp_detour final : public tau::proxy::datagram_session
{
public:
    explicit udp_detour(pace::io_context& io)
        : io_(io)
        , socket_(io, loopback(0))
    {
    }

    pace::task<received> receive(std::span<std::byte> buffer) override
    {
        const auto datagram = co_await socket_.receive_from(buffer);
        co_return received{datagram.size, destination{tau::proxy::ipv4_address{{127, 0, 0, 1}}, datagram.sender.port}};
    }

    pace::task<void> send(const destination& peer, std::span<const std::byte> payload) override
    {
        ++sent;
        (void)co_await socket_.send_to(payload, loopback(peer.port));
    }

    void close() noexcept override
    {
        socket_.close();
    }

    [[nodiscard]] pace::io_context& context() const noexcept override
    {
        return io_;
    }

    static inline int sent = 0;

private:
    pace::io_context& io_;
    pace::udp::socket socket_;
};
} // namespace

TEST_CASE("hysteria2 client over a caller's datagram transport (detour)")
{
    echo_handler handler;
    int opened = 0;
    udp_detour::sent = 0;
    pace::run(
        [&](pace::io_context& io) -> pace::task<void>
        {
            auto options = server_settings();
            options.obfs_password = "detoured";
            hy2::server server(std::move(options), handler);
            auto listener = server.listen(io, loopback(0));
            auto settings = client_settings(0);
            settings.obfs_password = "detoured";
            hy2::datagram_transport detour;
            detour.server = {tau::proxy::ipv4_address{{127, 0, 0, 1}}, listener->local_endpoint().port};
            detour.open = [&]() -> pace::task<std::unique_ptr<tau::proxy::datagram_session>>
            {
                ++opened;
                co_return std::make_unique<udp_detour>(io);
            };
            co_await pace::with_deadline(
                pace::deadline::after(30s),
                pace::with_task_group(
                    [&](pace::task_group& group) -> pace::task<void>
                    {
                        (void)group.spawn(server.serve(*listener));
                        hy2::client client(io, settings, detour);
                        auto stream = co_await client.connect({std::string("example.com"), 80});
                        const auto echoed = co_await echo(*stream, "through a detour");
                        CHECK(echoed == "through a detour");
                        auto session = co_await client.open_datagram();
                        std::vector<std::byte> buffer(4096);
                        co_await session->send({std::string("example.net"), 53}, bytes("query"));
                        const auto received =
                            co_await pace::with_deadline(pace::deadline::after(5s), session->receive(buffer));
                        CHECK(text(std::span(buffer).first(received.size)) == "query");
                        client.close();
                        listener->close();
                    }
                )
            );
        }
    );
    CHECK(opened == 1);
    CHECK(udp_detour::sent > 0);
}

TEST_CASE("hysteria2 carries TCP and UDP over one ICE mapping with an injected listener")
{
    using path = tau::transfer::peer_path<destination>;
    using tau::transfer::peer_grant;
    using tau::transfer::peer_offer;
    using role = pace::p2p::ice_role;
    echo_handler handler;
    pace::run(
        [&](pace::io_context& io) -> pace::task<void>
        {
            auto a = co_await peer_offer::gather(pace::udp::socket(io, loopback(0)));
            auto b = co_await peer_offer::gather(pace::udp::socket(io, loopback(0)));
            const auto client_endpoint = a.socket.local_endpoint();
            const auto server_endpoint = b.socket.local_endpoint();
            const destination from{tau::proxy::ipv4_address{{127, 0, 0, 1}}, client_endpoint.port};
            const destination to{tau::proxy::ipv4_address{{127, 0, 0, 1}}, server_endpoint.port};
            auto deadline = pace::deadline::after(10s);
            peer_grant client_grant{b.local, {server_endpoint}, deadline, role::controlling};
            peer_grant server_grant{a.local, {client_endpoint}, deadline, role::controlled};
            co_await pace::with_task_group(
                {.deadline = deadline},
                [&](pace::task_group& readers) -> pace::task<void>
                {
                    auto opening = readers.spawn(path::open(readers, to, std::move(a), std::move(client_grant)));
                    auto incoming = co_await path::open(readers, from, std::move(b), std::move(server_grant));
                    auto outgoing = co_await std::move(opening);
                    hy2::server server(server_settings(), handler);
                    pace::quic::io::injected port{
                        .local = server_endpoint,
                        .send = [&](std::span<const std::byte> data,
                                    pace::udp::endpoint peer,
                                    pace::udp::packet_info) -> pace::task<std::size_t>
                        {
                            REQUIRE(peer.port == client_endpoint.port);
                            co_await incoming->send(from, data);
                            co_return data.size();
                        }
                    };
                    auto listener = server.listen_on(io, std::move(port));
                    hy2::datagram_transport transport;
                    transport.server = to;
                    transport.open = [&]() -> pace::task<std::unique_ptr<tau::proxy::datagram_session>>
                    { co_return std::move(outgoing); };
                    co_await pace::with_task_group(
                        [&](pace::task_group& group) -> pace::task<void>
                        {
                            (void)group.spawn(server.serve(*listener));
                            (void)group.spawn(
                                [&]() -> pace::task<void>
                                {
                                    std::vector<std::byte> data(65536);
                                    for (;;)
                                    {
                                        const auto packet = co_await incoming->receive(data);
                                        REQUIRE(packet.peer == from);
                                        listener->inject(std::span(data).first(packet.size), client_endpoint);
                                    }
                                }
                            );
                            hy2::client client(io, client_settings(0), transport);
                            auto stream = co_await client.connect({std::string("example.com"), 80});
                            const auto reply = co_await echo(*stream, "encrypted stream");
                            CHECK(reply == "encrypted stream");
                            auto udp = co_await client.open_datagram();
                            co_await udp->send({std::string("example.net"), 53}, bytes("query"));
                            std::array<std::byte, 64> response{};
                            const auto packet = co_await udp->receive(response);
                            CHECK(text(std::span(response).first(packet.size)) == "query");
                            client.close();
                            listener->close();
                            group.cancel();
                        }
                    );
                    co_await incoming->shutdown();
                }
            );
        }
    );
    CHECK(handler.sessions == 1);
    CHECK(handler.users == std::vector<std::string>{"alice", "alice"});
}

TEST_CASE("Realms v1 reuses the punched sockets for authenticated Hysteria 2")
{
    namespace realm = hy2::realm;
    echo_handler handler;
    pace::run(
        [&](pace::io_context& io) -> pace::task<void>
        {
            pace::udp::socket client_port(io, loopback(0)), server_port(io, loopback(0));
            const auto local = client_port.local_endpoint();
            const auto remote = server_port.local_endpoint();
            const auto attempt = realm::generate();
            std::vector<pace::udp::endpoint> to_server{remote}, to_client{local};
            const destination logical{std::string("localhost"), remote.port};
            std::unique_ptr<tau::proxy::datagram_session> mapped;
            co_await pace::with_task_group(
                [&](pace::task_group& group) -> pace::task<void>
                {
                    auto started = group.spawn(realm::open(std::move(client_port), to_server, attempt, logical, 2s));
                    const auto sender = co_await realm::punch(server_port, to_client, attempt, 2s);
                    mapped = co_await std::move(started);
                    CHECK(sender.port == local.port);
                }
            );
            pace::udp::socket unrelated(io, loopback(0));
            (void)co_await unrelated.send_to(bytes("wrong peer"), local);
            (void)co_await server_port.send_to(bytes("correct peer"), local);
            std::array<std::byte, 2048> buffer{};
            const auto verified = co_await pace::with_deadline(pace::deadline::after(2s), mapped->receive(buffer));
            CHECK(verified.peer == logical);
            CHECK(text(std::span(buffer).first(verified.size)) == "correct peer");
            hy2::server server(server_settings(), handler);
            auto listener = server.listen_on(io, pace::quic::io::injected::share(server_port));
            hy2::datagram_transport transport;
            transport.server = logical;
            transport.open = [&]() -> pace::task<std::unique_ptr<tau::proxy::datagram_session>>
            { co_return std::move(mapped); };
            co_await pace::with_task_group(
                {.deadline = pace::deadline::after(10s)},
                [&](pace::task_group& group) -> pace::task<void>
                {
                    (void)group.spawn(server.serve(*listener));
                    (void)group.spawn(
                        [&]() -> pace::task<void>
                        {
                            std::vector<std::byte> data(65536);
                            for (;;)
                            {
                                auto packet = co_await server_port.receive_from(data);
                                if (packet.sender.address != local.address || packet.sender.port != local.port
                                    || packet.truncated)
                                {
                                    continue;
                                }
                                auto payload = std::span(data).first(packet.size);
                                if (!realm::decode(payload, attempt))
                                {
                                    listener->inject(payload, packet.sender);
                                }
                            }
                        }
                    );
                    hy2::client client(io, client_settings(0), transport);
                    auto stream = co_await client.connect({std::string("example.com"), 80});
                    const auto reply = co_await echo(*stream, "mapped UDP");
                    CHECK(reply == "mapped UDP");
                    auto udp = co_await client.open_datagram();
                    co_await udp->send({std::string("example.net"), 53}, bytes("datagram"));
                    const auto response = co_await udp->receive(buffer);
                    CHECK(text(std::span(buffer).first(response.size)) == "datagram");
                    client.close();
                    listener->close();
                    group.cancel();
                }
            );
        }
    );
}

TEST_CASE("Realms v1 reaches a later candidate when an earlier one is unreachable")
{
    namespace realm = hy2::realm;
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            pace::udp::socket local(io, loopback(0)), remote(io, loopback(0));
            const auto attempt = realm::generate();
            // A loopback-bound socket cannot send to the documentation network.
            const std::vector<pace::udp::endpoint> candidates{{"198.51.100.7", 4433}, remote.local_endpoint()};
            const std::vector<pace::udp::endpoint> back{local.local_endpoint()};
            co_await pace::with_task_group(
                [&](pace::task_group& group) -> pace::task<void>
                {
                    auto started = group.spawn(realm::punch(local, candidates, attempt, 2s));
                    (void)co_await realm::punch(remote, back, attempt, 2s);
                    CHECK((co_await std::move(started)).port == remote.local_endpoint().port);
                }
            );
        }
    );
}

TEST_CASE("Realms v1 ignores an unrelated attempt and respects the total deadline")
{
    namespace realm = hy2::realm;
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            pace::udp::socket local(io, loopback(0)), remote(io, loopback(0));
            const auto unrelated = realm::encode(realm::message::ack, realm::generate());
            (void)co_await remote.send_to(unrelated, local.local_endpoint());
            const std::vector<pace::udp::endpoint> candidates{remote.local_endpoint()};
            const auto error = co_await failure_of(realm::punch(local, candidates, realm::generate(), 150ms));
            CHECK(error == std::errc::timed_out);
        }
    );
}

TEST_CASE("hysteria2 port hopping")
{
    bool silent = false;
    SUBCASE("switch local sockets without waiting for the server to answer path challenges")
    {
        silent = true;
    }
    SUBCASE("change server ports across a relayed port range")
    {
        silent = false;
    }
    echo_handler handler;
    pace::run(
        [&](pace::io_context& io) -> pace::task<void>
        {
            hy2::server server(server_settings(), handler);
            auto listener = server.listen(io, loopback(0));
            const auto first_port = listener->local_endpoint().port;
            // A relayed second port stands in for the DNAT'd port range of a real deployment.
            pace::udp::socket front(io, loopback(0));
            pace::udp::socket back(io, loopback(0));
            const auto second_port = front.local_endpoint().port;
            auto options = client_settings(first_port);
            options.hop_ports = {second_port};
            if (!silent)
            {
                options.hop_ports.push_back(first_port);
            }
            options.hop_interval = 100ms;
            options.hop_interval_max = 125ms;
            bool pause_replies = false;
            co_await pace::with_deadline(
                pace::deadline::after(30s),
                pace::with_task_group(
                    [&](pace::task_group& group) -> pace::task<void>
                    {
                        (void)group.spawn(server.serve(*listener));
                        (void)group.spawn(relay_udp(front, back, listener->local_endpoint(), pause_replies));
                        hy2::client client(io, options);
                        (void)co_await client.handshake();
                        auto stream = co_await client.connect({std::string("example.com"), 80});
                        co_await stream->write_all(bytes("before "));
                        // For the one-port case, suppress every response until two switches have completed.
                        // A client waiting for PATH_RESPONSE cannot switch during this interval.
                        pause_replies = silent;
                        std::set<std::uint16_t> local_ports;
                        std::set<std::uint16_t> remote_ports;
                        for (int i = 0; i < 200; ++i)
                        {
                            const auto local = client.local_endpoint();
                            const auto remote = client.remote_endpoint();
                            REQUIRE(local);
                            REQUIRE(remote);
                            local_ports.insert(local->port);
                            remote_ports.insert(remote->port);
                            if (local_ports.size() >= 3 && remote_ports.size() == options.hop_ports.size())
                            {
                                break;
                            }
                            co_await pace::sleep_for(25ms);
                        }
                        pause_replies = false;
                        CHECK(local_ports.size() >= 3);
                        CHECK(remote_ports.contains(second_port));
                        CHECK(remote_ports.size() == options.hop_ports.size());
                        CHECK(client.connections() == 1);
                        const auto echoed = co_await echo(*stream, "after");
                        CHECK(echoed == "before after");
                        client.close();
                        listener->close();
                        group.cancel();
                    }
                )
            );
        }
    );
}

namespace
{
pace::task<std::string> read_quic_to_end(pace::quic::stream& stream)
{
    std::string received;
    std::array<std::byte, 4096> buffer{};
    for (;;)
    {
        const auto count = co_await stream.read_some(buffer);
        if (count == 0)
        {
            co_return received;
        }
        received += text(std::span(buffer).first(count));
    }
}
} // namespace

TEST_CASE("hysteria2 server survives malformed requests")
{
    echo_handler handler;
    with_server(
        handler,
        server_settings(),
        {},
        [&](hy2::client&, hy2::quic_listener& listener) -> pace::task<void>
        {
            // Authenticate by hand, then send junk on some streams and valid requests on others.
            pace::tls::config tls;
            tls.trust = test_trust();
            tls.alpn = {"h3"};
            auto connection = co_await pace::quic::connect(tls, listener.local_endpoint(), "localhost");
            pace::http::request request;
            request.method = "POST";
            request.target = "/auth";
            request.headers.push_back({"hysteria-auth", "alice-secret", false});
            auto exchange =
                co_await pace::http3::exchange_for_handoff(std::move(connection), "hysteria", std::move(request));
            REQUIRE(exchange.first.status == 233);
            REQUIRE(exchange.second);
            auto& transport = exchange.second->transport();
            using namespace std::string_view_literals;
            for (const auto junk :
                 {"\x44\x02\x01x\x00"sv, "\x44\x01\x00\x00"sv, "\x44\x01\x48\x01\x00"sv, "\x01\x00"sv})
            {
                auto bad = co_await transport.open_stream();
                co_await bad.write_all(bytes(junk));
                bad.finish_write();
                const auto outcome = co_await failure_of(read_quic_to_end(bad));
                (void)outcome; // a reset: no crash and no handler call
            }
            // An address without a port gets an error response.
            auto unparsable = co_await transport.open_stream();
            std::vector<std::byte> wire;
            hy2::encode_tcp_request(wire, "no-port", 0);
            co_await unparsable.write_all(wire);
            unparsable.finish_write();
            const auto refusal = co_await read_quic_to_end(unparsable);
            const auto refused = hy2::parse_tcp_response(bytes(refusal));
            REQUIRE(refused);
            CHECK_FALSE(refused->ok);
            // A valid request with payload in the same write.
            auto good = co_await transport.open_stream();
            wire.clear();
            hy2::encode_tcp_request(wire, "example.com:80", 10);
            const auto raw = bytes("raw");
            wire.insert(wire.end(), raw.begin(), raw.end());
            co_await good.write_all(wire);
            good.finish_write();
            const auto received = co_await read_quic_to_end(good);
            const auto parsed = hy2::parse_tcp_response(bytes(received));
            REQUIRE(parsed);
            CHECK(parsed->ok);
            CHECK(received.substr(parsed->consumed) == "raw");
            transport.close(0x100);
        }
    );
    CHECK(handler.targets.size() == 1);
}
