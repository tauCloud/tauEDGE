// The protocol servers and clients over loopback: each inbound adapter with its outbound adapter (the sessions'
// metadata, TCP and UDP echo), then nodes built from configuration files: a server node with the protocol inbound
// and a client node whose mixed inbound sends everything to the protocol outbound (SOCKS5 CONNECT and UDP ASSOCIATE
// through both), VLESS over REALITY with a loopback TLS 1.3 site as dest, the VLESS fallback, and a reload that
// changes the users of a running inbound.
#include <pace/http3.hpp>
#include <pace/net.hpp>
#include <pace/runtime.hpp>
#include <pace/tls.hpp>
#include "fakes.hpp"
#include "inbound_test_support.hpp"
#include "outbound_test_support.hpp"
#include "protocol_test_support.hpp"

#include <array>
#include <chrono>
#include <format>
#include <fstream>
#include <iterator>
#include <memory>
#include <string>
#include <string_view>

#include <doctest/doctest.h>
#include <edge/config/config.hpp>
#include <edge/core/detail/proxy_types.hpp>
#include <edge/core/inbound/anytls.hpp>
#include <edge/core/inbound/hysteria2.hpp>
#include <edge/core/inbound/vless.hpp>
#include <edge/core/outbound/anytls.hpp>
#include <edge/core/outbound/direct.hpp>
#include <edge/core/outbound/hysteria2.hpp>
#include <edge/core/outbound/proxy_io.hpp>
#include <edge/core/outbound/socks.hpp>
#include <edge/core/outbound/vless.hpp>
#include <edge/node/node.hpp>
#include <edge/node/pipeline.hpp>
#include <tau/proxy/vless/client.hpp>
#include <tau/proxy/vless/protocol.hpp>

using namespace std::chrono_literals;
using namespace tau::edge::testing;
namespace config = tau::edge::config;
namespace node = tau::edge::node;
using tau::edge::target;

namespace
{
std::shared_ptr<const config::edge_config> parse_valid(const std::string& toml)
{
    auto parsed = config::parse(toml);
    REQUIRE_MESSAGE(parsed, (parsed ? "" : parsed.error().front().message));
    auto problems = config::validate(*parsed);
    const auto more = node::check(*parsed);
    problems.insert(problems.end(), more.begin(), more.end());
    for (const auto& problem : problems)
    {
        MESSAGE(problem.path << ": " << problem.message);
    }
    REQUIRE(problems.empty());
    return std::make_shared<const config::edge_config>(std::move(*parsed));
}

/// Runs `running` while `body()` runs (within 30 s), then stops it.
template <class Body>
pace::task<void> with_node(node::edge_node& running, std::string_view ready, Body body)
{
    pace::runtime unused(1);
    co_await pace::with_task_group(
        [&](pace::task_group& group) -> pace::task<void>
        {
            auto served = group.spawn(running.run(unused));
            while (!running.listening(ready))
            {
                co_await pace::yield();
            }
            co_await pace::with_deadline(pace::deadline::after(30s), body);
            running.stop();
            co_await std::move(served);
        }
    );
}

std::unique_ptr<node::edge_node> make_node(std::shared_ptr<const config::edge_config> configuration)
{
    auto created = node::edge_node::create(std::move(configuration), {.tun = false});
    REQUIRE_MESSAGE(created, (created ? "" : created.error()));
    return std::move(*created);
}

std::uint16_t port_of(const node::edge_node& running, std::string_view tag)
{
    const auto endpoint = running.listening(tag);
    REQUIRE(endpoint);
    return endpoint->port;
}

std::string node_config(std::string_view id, std::string_view body)
{
    return std::format(
        R"(
[node]
id = "{}"
roles = ["server", "client"]

[log]
level = "debug"
{}
)",
        id,
        body
    );
}

/// A server node: `inbound` (TOML) in front of a direct outbound.
std::string server_config(const std::string& inbound)
{
    return node_config("server", inbound + "\n[[outbound]]\ntag = \"direct\"\ntype = \"direct\"\n");
}

/// A client node: a mixed inbound in front of `outbound` (TOML, tagged "proxy", the default outbound).
std::string client_config(const std::string& outbound)
{
    return node_config(
        "client",
        "\n[[inbound]]\ntag = \"mixed-in\"\ntype = \"mixed\"\nlisten = \"127.0.0.1:0\"\n\n" + outbound
            + "\n[[outbound]]\ntag = \"direct\"\ntype = \"direct\"\n"
    );
}

std::string server_tls()
{
    return std::format(
        "\n[inbound.tls]\ncertificate_path = \"{}\"\nkey_path = \"{}\"\n",
        certificate_file(),
        key_file()
    );
}

std::string client_tls()
{
    return std::format("tls = {{ server_name = \"localhost\", certificate_path = \"{}\" }}\n", ca_file());
}

pace::task<void> udp_echo_once(tau::edge::datagram_session& session, std::uint16_t port, std::string text)
{
    const target peer{"127.0.0.1", port};
    co_await session.send(peer, to_bytes(text));
    std::array<std::byte, 2048> buffer{};
    const auto reply = co_await pace::with_deadline(pace::deadline::after(5s), session.receive(buffer));
    CHECK(to_text(std::span(buffer).first(reply.size)) == text);
    CHECK(reply.peer == peer);
}

/// SOCKS5 through the client node's mixed inbound: a TCP round trip (a large one too) and UDP round trips.
pace::task<void> through_mixed(std::uint16_t mixed, std::uint16_t tcp_echo, std::uint16_t udp_echo)
{
    tau::edge::socks_outbound socks("client", tau::edge::socks_options{.server = {"127.0.0.1", mixed}});
    auto connection = co_await socks.connect(tcp_session("127.0.0.1", tcp_echo));
    CHECK(co_await round_trip(*connection, "tcp through the chain") == "tcp through the chain");
    std::string big(256 * 1024, '\0');
    for (std::size_t i = 0; i < big.size(); ++i)
    {
        big[i] = static_cast<char>('a' + i % 26);
    }
    CHECK(co_await round_trip(*connection, big) == big);
    auto datagrams = co_await socks.open_datagram(udp_session("127.0.0.1", udp_echo));
    co_await udp_echo_once(*datagrams, udp_echo, "udp one");
    co_await udp_echo_once(*datagrams, udp_echo, "udp two");
    datagrams->close();
}

/// The metadata every protocol inbound fills.
void check_meta(const tau::edge::session_meta& meta, std::string_view type, std::string_view user)
{
    CHECK(meta.inbound_tag == std::string(type) + "-in");
    CHECK(meta.inbound_type == type);
    CHECK(meta.user == user);
    CHECK(meta.source.host == "127.0.0.1");
    CHECK(meta.source.port != 0);
    CHECK(meta.id != 0);
    CHECK(meta.connection_id != 0);
}

tau::edge::outbound_tls_options trusted_tls()
{
    tau::edge::outbound_tls_options tls;
    tls.enabled = true;
    tls.server_name = "localhost";
    tls.certificate_path = ca_file();
    return tls;
}

std::string read_text(const std::string& path)
{
    std::ifstream file(path, std::ios::binary);
    return std::string{std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
}
} // namespace

TEST_CASE("anytls inbound and outbound: sessions with user and source, TCP and UDP over TLS")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            const auto tcp_echo = start_tcp_echo(io);
            const auto udp_echo = start_udp_echo(io);
            echo_handler handler;
            tau::edge::anytls_inbound_options options;
            options.listener.tag = "anytls-in";
            options.server.users = {{.name = "alice", .password = "alice-secret"}};
            options.server.tls.certificate_pem = read_text(certificate_file());
            options.server.tls.private_key_pem = read_text(key_file());
            tau::edge::anytls_inbound inbound(io, std::move(options), handler);
            co_await serving(
                inbound,
                [&]() -> pace::task<void>
                {
                    tau::edge::anytls_options client;
                    client.server = {"127.0.0.1", inbound.local_endpoint().port};
                    client.password = "alice-secret";
                    client.tls = trusted_tls();
                    tau::edge::anytls_outbound outbound("anytls-out", client);
                    auto stream = co_await outbound.connect(tcp_session("echo.test", tcp_echo));
                    CHECK(co_await round_trip(*stream, "hello anytls") == "hello anytls");
                    auto datagrams = co_await outbound.open_datagram(udp_session("127.0.0.1", udp_echo));
                    co_await udp_echo_once(*datagrams, udp_echo, "datagram");
                    REQUIRE(handler.streams.size() == 1);
                    check_meta(handler.streams[0], "anytls", "alice");
                    CHECK(handler.streams[0].destination == target{"echo.test", tcp_echo});
                    REQUIRE(handler.datagrams.size() == 1);
                    check_meta(handler.datagrams[0], "anytls", "alice");
                    CHECK(handler.datagrams[0].destination == target{"127.0.0.1", udp_echo});
                    CHECK(inbound.spawned_sessions() == 2);
                    datagrams->close();
                    stream->close();
                    // A wrong password gets no session.
                    client.password = "wrong";
                    tau::edge::anytls_outbound stranger("stranger", client);
                    const auto refused = co_await failure_of(
                        [&]() -> pace::task<std::string>
                        {
                            auto attempt = co_await stranger.connect(tcp_session("127.0.0.1", tcp_echo));
                            co_return co_await round_trip(*attempt, "x");
                        }()
                    );
                    CHECK(refused);
                    CHECK(handler.streams.size() == 1);
                }
            );
            // stop() ended the sessions it ran.
            CHECK(inbound.spawned_sessions() == 0);
        }
    );
}

TEST_CASE("vless inbound and outbound: plain TCP and TLS, TCP and XUDP and the udp command")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            const auto tcp_echo = start_tcp_echo(io);
            const auto udp_echo = start_udp_echo(io);
            const auto id = *tau::proxy::uuid::parse("b831381d-6324-4d53-ad4f-8cda48b30811");
            for (const bool tls : {false, true})
            {
                INFO("tls: " << tls);
                echo_handler handler;
                tau::edge::vless_inbound_options options;
                options.listener.tag = "vless-in";
                options.server.users = {{.name = "bob", .id = id, .flow = ""}};
                if (tls)
                {
                    pace::tls::config server_tls;
                    server_tls.identity = pace::crypto::credentials::from_pem_files(certificate_file(), key_file());
                    options.tls = std::move(server_tls);
                }
                tau::edge::vless_inbound inbound(io, std::move(options), handler);
                co_await serving(
                    inbound,
                    [&]() -> pace::task<void>
                    {
                        tau::edge::vless_options client;
                        client.server = {"127.0.0.1", inbound.local_endpoint().port};
                        client.id = id;
                        if (tls)
                        {
                            client.tls = trusted_tls();
                        }
                        tau::edge::vless_outbound outbound("vless-out", client);
                        auto stream = co_await outbound.connect(tcp_session("127.0.0.1", tcp_echo));
                        CHECK(co_await round_trip(*stream, "hello vless") == "hello vless");
                        auto xudp = co_await outbound.open_datagram(udp_session("127.0.0.1", udp_echo));
                        co_await udp_echo_once(*xudp, udp_echo, "xudp");
                        client.packet_encoding = tau::proxy::vless::packet_encoding::none;
                        tau::edge::vless_outbound plain_udp("vless-udp", client);
                        auto single = co_await plain_udp.open_datagram(udp_session("127.0.0.1", udp_echo));
                        co_await udp_echo_once(*single, udp_echo, "udp command");
                        REQUIRE(handler.streams.size() == 1);
                        check_meta(handler.streams[0], "vless", "bob");
                        REQUIRE(handler.datagrams.size() == 2);
                        check_meta(handler.datagrams[0], "vless", "bob");
                        check_meta(handler.datagrams[1], "vless", "bob");
                        xudp->close();
                        single->close();
                        stream->close();
                    }
                );
            }
        }
    );
}

TEST_CASE("vless UDP bounds the wait for the first datagram and replays empty and maximum-size packets")
{
    struct first_packet_handler final : tau::edge::session_handler
    {
        std::vector<bytes> packets;

        pace::task<void> handle_stream(tau::edge::session_meta, std::unique_ptr<tau::edge::stream>) override
        {
            FAIL("unexpected TCP session");
            co_return;
        }

        pace::task<void> handle_datagram(
            tau::edge::session_meta meta,
            std::unique_ptr<tau::edge::datagram_session> client
        ) override
        {
            bytes payload(tau::proxy::vless::max_packet_size);
            const auto first = co_await client->receive(payload);
            CHECK(first.peer == meta.destination);
            payload.resize(first.size);
            packets.push_back(std::move(payload));
            client->close();
        }
    };

    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            const auto id = *tau::proxy::uuid::parse_id("alice");
            tau::edge::vless_inbound_options options;
            options.listener.tag = "vless-in";
            options.listener.handshake_timeout = 250ms;
            options.server.users = {{.name = "alice", .id = id, .flow = ""}};
            first_packet_handler handler;
            tau::edge::vless_inbound inbound(io, std::move(options), handler);
            co_await serving(
                inbound,
                [&]() -> pace::task<void>
                {
                    tau::proxy::vless::request_header header;
                    header.id = id;
                    header.command = tau::proxy::vless::command::udp;
                    header.target = tau::edge::detail::to_destination({"127.0.0.1", 53});
                    bytes request;
                    tau::proxy::vless::encode_request(request, header);
                    std::array<std::byte, 1> response{};
                    // Authentication has finished. With no packet, only the first-datagram deadline can close it.
                    auto silent = co_await pace::tcp::connect(inbound.local_endpoint());
                    co_await silent.write_all(request);
                    co_await pace::with_deadline(
                        pace::deadline::after(3s),
                        [&]() -> pace::task<void>
                        {
                            while (inbound.spawned_sessions() == 0)
                            {
                                co_await pace::yield();
                            }
                            CHECK((co_await silent.read_some(response)) == 0);
                        }
                    );
                    CHECK(handler.packets.empty());
                    for (const auto size : {std::size_t{0}, tau::proxy::vless::max_packet_size})
                    {
                        const bytes packet(size, std::byte{0x5a});
                        auto frame = request;
                        tau::proxy::vless::encode_packet(frame, packet);
                        auto client = co_await pace::tcp::connect(inbound.local_endpoint());
                        co_await client.write_all(frame);
                        CHECK(
                            (co_await pace::with_deadline(pace::deadline::after(3s), client.read_some(response))) == 0
                        );
                        REQUIRE_FALSE(handler.packets.empty());
                        CHECK(handler.packets.back() == packet);
                    }
                    CHECK(handler.packets.size() == 2);
                }
            );
        }
    );
}

TEST_CASE("hysteria2 inbound and outbound: sessions with user and source, TCP and UDP over QUIC")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            const auto tcp_echo = start_tcp_echo(io);
            const auto udp_echo = start_udp_echo(io);
            echo_handler handler;
            tau::edge::hysteria2_inbound_options options;
            options.tag = "hysteria2-in";
            options.server.certificate_pem = read_text(certificate_file());
            options.server.private_key_pem = read_text(key_file());
            options.server.users = {{.name = "carol", .password = "carol-secret"}};
            options.server.obfs_password = "obfuscated";
            tau::edge::hysteria2_inbound inbound(io, std::move(options), handler);
            co_await serving(
                inbound,
                [&]() -> pace::task<void>
                {
                    tau::edge::hysteria2_options client;
                    client.server = inbound.bound_address();
                    client.password = "carol-secret";
                    client.obfs_password = "obfuscated";
                    client.tls = trusted_tls();
                    tau::edge::hysteria2_outbound outbound("hysteria2-out", client);
                    auto stream = co_await outbound.connect(tcp_session("127.0.0.1", tcp_echo));
                    CHECK(co_await round_trip(*stream, "hello hysteria2") == "hello hysteria2");
                    auto datagrams = co_await outbound.open_datagram(udp_session("127.0.0.1", udp_echo));
                    co_await udp_echo_once(*datagrams, udp_echo, "quic datagram");
                    REQUIRE(handler.streams.size() == 1);
                    check_meta(handler.streams[0], "hysteria2", "carol");
                    REQUIRE(handler.datagrams.size() == 1);
                    check_meta(handler.datagrams[0], "hysteria2", "carol");
                    CHECK(inbound.connections() == 1);
                    CHECK(handler.streams[0].id != handler.datagrams[0].id);
                    CHECK(handler.streams[0].connection_id == handler.datagrams[0].connection_id);
                    datagrams->close();
                    stream->close();

                    // Through a detour: the QUIC packets take the direct outbound's UDP.
                    tau::edge::direct_outbound direct("direct");
                    tau::edge::hysteria2_outbound detoured("hysteria2-detour", client, &direct);
                    stream = co_await detoured.connect(tcp_session("127.0.0.1", tcp_echo));
                    CHECK(co_await round_trip(*stream, "through the detour") == "through the detour");
                    REQUIRE(handler.streams.size() == 2);
                    CHECK(handler.streams[1].connection_id != handler.streams[0].connection_id);
                    stream->close();

                    client.password = "wrong";
                    tau::edge::hysteria2_outbound stranger("stranger", client);
                    CHECK(
                        co_await failure_of(stranger.connect(tcp_session("127.0.0.1", tcp_echo)))
                        == std::errc::permission_denied
                    );
                }
            );
        }
    );
}

TEST_CASE("node: an anytls server node and a client node chained through mixed")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            const auto tcp_echo = start_tcp_echo(io);
            const auto udp_echo = start_udp_echo(io);
            auto server = make_node(parse_valid(server_config(
                "[[inbound]]\ntag = \"anytls-in\"\ntype = \"anytls\"\nlisten = \"127.0.0.1:0\"\n"
                "users = [{ name = \"alice\", password = \"alice-secret\", account_id = \"east\" }]\n"
                + server_tls() + R"(
[[account]]
id = "east"
[[outbound]]
tag = "deny"
type = "block"
[route]
final = "deny"
[[route.rules]]
account_id = ["east"]
lookup = "east-net"
[[route.rules]]
table = "east-net"
ip_cidr = ["127.0.0.0/8"]
outbound = "direct"
)"
            )));
            co_await with_node(
                *server,
                "anytls-in",
                [&]() -> pace::task<void>
                {
                    const auto initial = server->current();
                    auto invalid = std::make_shared<config::edge_config>(initial->configuration());
                    invalid->route->rules->front().lookup = "removed";
                    const auto rejected = co_await server->apply(invalid);
                    CHECK_FALSE(rejected.applied);
                    CHECK(server->current() == initial);
                    auto client = make_node(parse_valid(client_config(
                        std::format(
                            "[[outbound]]\ntag = \"proxy\"\ntype = \"anytls\"\nserver = \"127.0.0.1:{}\"\n"
                            "password = \"alice-secret\"\n{}",
                            port_of(*server, "anytls-in"),
                            client_tls()
                        )
                    )));
                    co_await with_node(
                        *client,
                        "mixed-in",
                        [&]() -> pace::task<void>
                        { co_await through_mixed(port_of(*client, "mixed-in"), tcp_echo, udp_echo); }
                    );
                }
            );
        }
    );
}

TEST_CASE("node: a vless server node (TLS) and a client node chained through mixed")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            const auto tcp_echo = start_tcp_echo(io);
            const auto udp_echo = start_udp_echo(io);
            auto server = make_node(parse_valid(server_config(
                "[[inbound]]\ntag = \"vless-in\"\ntype = \"vless\"\nlisten = \"127.0.0.1:0\"\n"
                "users = [{ name = \"bob\", uuid = \"b831381d-6324-4d53-ad4f-8cda48b30811\" }]\n"
                + server_tls()
            )));
            co_await with_node(
                *server,
                "vless-in",
                [&]() -> pace::task<void>
                {
                    auto client = make_node(parse_valid(client_config(
                        std::format(
                            "[[outbound]]\ntag = \"proxy\"\ntype = \"vless\"\nserver = \"127.0.0.1:{}\"\n"
                            "uuid = \"b831381d-6324-4d53-ad4f-8cda48b30811\"\n"
                            "tls = {{ enabled = true, server_name = \"localhost\", certificate_path = \"{}\" }}\n",
                            port_of(*server, "vless-in"),
                            ca_file()
                        )
                    )));
                    co_await with_node(
                        *client,
                        "mixed-in",
                        [&]() -> pace::task<void>
                        { co_await through_mixed(port_of(*client, "mixed-in"), tcp_echo, udp_echo); }
                    );
                }
            );
        }
    );
}

TEST_CASE("node: a hysteria2 server node and a client node chained through mixed")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            const auto tcp_echo = start_tcp_echo(io);
            const auto udp_echo = start_udp_echo(io);
            auto server = make_node(parse_valid(server_config(
                "[[inbound]]\ntag = \"hy2-in\"\ntype = \"hysteria2\"\nlisten = \"127.0.0.1:0/udp\"\n"
                "users = [{ name = \"carol\", password = \"carol-secret\" }]\n"
                "up_mbps = 1000\ndown_mbps = 1000\n"
                "obfs = { type = \"salamander\", password = \"obfuscated\" }\n"
                + server_tls()
            )));
            co_await with_node(
                *server,
                "hy2-in",
                [&]() -> pace::task<void>
                {
                    auto client = make_node(parse_valid(client_config(
                        std::format(
                            "[[outbound]]\ntag = \"proxy\"\ntype = \"hysteria2\"\nserver = \"127.0.0.1:{}\"\n"
                            "password = \"carol-secret\"\nup_mbps = 500\ndown_mbps = 500\n"
                            "obfs = {{ type = \"salamander\", password = \"obfuscated\" }}\n{}",
                            port_of(*server, "hy2-in"),
                            client_tls()
                        )
                    )));
                    co_await with_node(
                        *client,
                        "mixed-in",
                        [&]() -> pace::task<void>
                        { co_await through_mixed(port_of(*client, "mixed-in"), tcp_echo, udp_echo); }
                    );
                }
            );
        }
    );
}

TEST_CASE("generation: Hysteria2 over a direct detour retires while the loopback server stays live")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            const auto echo = start_tcp_echo(io);
            auto server = make_node(parse_valid(server_config(
                "[[inbound]]\ntag = \"hy2-in\"\ntype = \"hysteria2\"\nlisten = \"127.0.0.1:0/udp\"\n"
                "users = [{ name = \"carol\", password = \"carol-secret\" }]\n"
                + server_tls()
            )));
            co_await with_node(
                *server,
                "hy2-in",
                [&]() -> pace::task<void>
                {
                    auto config = parse_valid(client_config(
                        std::format(
                            "[[outbound]]\ntag = \"proxy\"\ntype = \"hysteria2\"\nserver = \"127.0.0.1:{}\"\n"
                            "password = \"carol-secret\"\ndetour = \"direct\"\n{}",
                            port_of(*server, "hy2-in"),
                            client_tls()
                        )
                    ));
                    auto old = std::make_unique<node::pipeline>(std::move(config));
                    REQUIRE(old->requires_shutdown());
                    {
                        auto& proxy = dynamic_cast<tau::edge::hysteria2_outbound&>(old->outbounds().at("proxy"));
                        REQUIRE(proxy.detour() == &old->direct());
                        auto stream = co_await proxy.connect(tcp_session("127.0.0.1", echo));
                        REQUIRE(co_await round_trip(*stream, "detoured") == "detoured");
                        stream->close();
                    }
                    const auto deadline = std::chrono::steady_clock::now() + 5s;
                    while (!old->try_retire())
                    {
                        REQUIRE(std::chrono::steady_clock::now() < deadline);
                        co_await pace::sleep_for(1ms);
                    }
                    old.reset();
                    co_await pace::yield();
                }
            );
        }
    );
}

TEST_CASE("node: vless over REALITY; others reach the borrowed site; the fallback")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            const auto tcp_echo = start_tcp_echo(io);
            const auto site = start_tls_site(io);
            tau::proxy::reality::x25519_key private_key{};
            pace::crypto::random_bytes(private_key);
            const auto id = *tau::proxy::uuid::parse("b831381d-6324-4d53-ad4f-8cda48b30811");
            auto server = make_node(parse_valid(server_config(
                std::format(
                    R"(
[[inbound]]
tag = "reality-in"
type = "vless"
listen = "127.0.0.1:0"
users = [{{ name = "dave", uuid = "{0}" }}]

[inbound.reality]
dest = "127.0.0.1:{1}"
server_names = ["www.example.com"]
private_key = "{2}"
short_id = ["0123456789abcdef"]
max_time_difference = "1m"

[[inbound]]
tag = "plain-in"
type = "vless"
listen = "127.0.0.1:0"
users = [{{ uuid = "{0}" }}]
fallback = "127.0.0.1:{3}"
)",
                    id.to_string(),
                    site.port,
                    tau::proxy::reality::format_key(private_key),
                    tcp_echo
                )
            )));
            co_await with_node(
                *server,
                "reality-in",
                [&]() -> pace::task<void>
                {
                    const auto port = port_of(*server, "reality-in");
                    reality_client authenticated;
                    reality_client_options settings{
                        .server_name = "www.example.com",
                        .server_public = tau::proxy::reality::public_key_of(private_key),
                        .short_id = *tau::proxy::reality::parse_short_id("0123456789abcdef"),
                    };
                    {
                        auto tcp = co_await pace::tcp::connect(pace::tcp::endpoint{"127.0.0.1", port});
                        pace::tls::stream secured(
                            std::move(tcp),
                            authenticated.config(settings),
                            pace::tls::role::client
                        );
                        co_await secured.handshake("www.example.com");
                        CHECK(authenticated.verified(secured));
                        const tau::proxy::vless::client vless({.id = id, .flow = "", .packet_encoding = {}});
                        auto echo = *tau::proxy::parse_destination(std::format("127.0.0.1:{}", tcp_echo));
                        std::unique_ptr<tau::proxy::stream> carrier = tau::proxy::make_stream(std::move(secured));
                        auto stream = co_await vless.connect(std::move(carrier), std::move(echo));
                        const auto sent = to_bytes("over REALITY");
                        co_await stream->write_all(sent);
                        const auto reply = co_await pace::read_exact(*stream, sent.size());
                        CHECK(to_text(reply) == "over REALITY");
                        stream->close();
                    }
                    CHECK(*site.handshakes == 0);

                    // A client with the wrong short id talks to the site, as a prober would.
                    settings.short_id = *tau::proxy::reality::parse_short_id("ff");
                    reality_client prober;
                    {
                        auto tcp = co_await pace::tcp::connect(pace::tcp::endpoint{"127.0.0.1", port});
                        pace::tls::stream secured(std::move(tcp), prober.config(settings), pace::tls::role::client);
                        co_await secured.handshake("www.example.com");
                        CHECK_FALSE(prober.verified(secured));
                        CHECK(co_await echo_once(secured, "to the site") == "to the site");
                    }
                    CHECK(*site.handshakes == 1);

                    // Not VLESS on the plain inbound: spliced to the fallback (an echo) with the bytes already read.
                    auto raw =
                        co_await pace::tcp::connect(pace::tcp::endpoint{"127.0.0.1", port_of(*server, "plain-in")});
                    const std::string probe = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
                    co_await raw.write_all(pace::as_bytes(probe));
                    const auto echoed = co_await pace::read_exact(raw, probe.size());
                    CHECK(to_text(echoed) == probe);
                }
            );
        }
    );
}

TEST_CASE("node: a reload that changes only the users keeps the listener and its sessions")
{
    pace::runtime workers(3);
    auto test = [&](pace::io_context& io) -> pace::task<void>
    {
        struct finish
        {
            pace::runtime& runtime;
            ~finish()
            {
                runtime.stop();
            }
        } stop{workers};
        const auto tcp_echo = start_tcp_echo(io);
        const auto inbound = [](std::string_view users)
        {
            return server_config(
                std::format(
                    "[[inbound]]\ntag = \"anytls-in\"\ntype = \"anytls\"\nlisten = \"127.0.0.1:0\"\nusers = {}\n",
                    users
                )
                + server_tls()
            );
        };
        auto server = make_node(parse_valid(inbound("[{ name = \"alice\", password = \"alice-secret\" }]")));
        co_await pace::with_task_group(
            [&](pace::task_group& group) -> pace::task<void>
            {
                auto served = group.spawn(server->run(workers));
                while (!server->listening("anytls-in"))
                {
                    co_await pace::yield();
                }
                const auto port = port_of(*server, "anytls-in");
                const auto client = [&](std::string password)
                {
                    tau::edge::anytls_options options;
                    options.server = {"127.0.0.1", port};
                    options.password = std::move(password);
                    options.tls = trusted_tls();
                    return std::make_unique<tau::edge::anytls_outbound>("client", options);
                };
                auto alice = client("alice-secret");
                auto existing = co_await alice->connect(tcp_session("127.0.0.1", tcp_echo));
                CHECK(co_await round_trip(*existing, "before") == "before");

                const auto result =
                    co_await server->apply(parse_valid(inbound("[{ name = \"bob\", password = \"bob-secret\" }]")));
                CHECK(result.applied);
                CHECK(result.updated == std::vector<std::string>{"anytls-in"});
                CHECK(result.restarted.empty());
                CHECK(port_of(*server, "anytls-in") == port);

                // The authenticated session keeps going; a new session needs a current password.
                CHECK(co_await round_trip(*existing, "after") == "after");
                // Exercise every context after the same in-place credential change.
                for (int i = 0; i < 3; ++i)
                {
                    auto client_instance = client("bob-secret");
                    auto stream = co_await client_instance->connect(tcp_session("127.0.0.1", tcp_echo));
                    CHECK(co_await round_trip(*stream, "reloaded") == "reloaded");
                }
                auto bob = client("bob-secret");
                auto fresh = co_await bob->connect(tcp_session("127.0.0.1", tcp_echo));
                CHECK(co_await round_trip(*fresh, "bob") == "bob");
                auto late = client("alice-secret");
                const auto refused = co_await failure_of(
                    [&]() -> pace::task<std::string>
                    {
                        auto attempt = co_await late->connect(tcp_session("127.0.0.1", tcp_echo));
                        co_return co_await round_trip(*attempt, "x");
                    }()
                );
                CHECK(refused);

                // Another change than the users restarts the listener.
                auto changed = parse_valid(inbound("[{ name = \"bob\", password = \"bob-secret\" }]"));
                auto edited = std::make_shared<config::edge_config>(*changed);
                edited->inbound[0].handshake_timeout = "5s";
                const auto restart = co_await server->apply(edited);
                CHECK(restart.restarted == std::vector<std::string>{"anytls-in"});
                CHECK(restart.updated.empty());
                server->stop();
                co_await std::move(served);
            }
        );
    };
    workers.context(0).spawn(test(workers.context(0)));
    workers.run_on_current_thread();
}

TEST_CASE("node: VLESS + REALITY + XTLS Vision through a server node to a TLS 1.3 destination")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            const auto site = start_tls_site(io);        // what REALITY borrows
            const auto destination = start_tls_site(io); // what the client's inner TLS talks to, through the node
            tau::proxy::reality::x25519_key private_key{};
            pace::crypto::random_bytes(private_key);
            const auto id = *tau::proxy::uuid::parse("b831381d-6324-4d53-ad4f-8cda48b30811");
            auto server = make_node(parse_valid(server_config(
                std::format(
                    R"(
[[inbound]]
tag = "vision-in"
type = "vless"
listen = "127.0.0.1:0"
users = [{{ name = "erin", uuid = "{}", flow = "xtls-rprx-vision" }}]

[inbound.reality]
dest = "127.0.0.1:{}"
server_names = ["www.example.com"]
private_key = "{}"
short_id = [""]
)",
                    id.to_string(),
                    site.port,
                    tau::proxy::reality::format_key(private_key)
                )
            )));
            co_await with_node(
                *server,
                "vision-in",
                [&]() -> pace::task<void>
                {
                    reality_client_options settings{
                        .server_name = "www.example.com",
                        .server_public = tau::proxy::reality::public_key_of(private_key),
                        .short_id = {},
                    };
                    auto outer =
                        co_await reality_vision_connect({"127.0.0.1", port_of(*server, "vision-in")}, settings);
                    REQUIRE(outer);
                    const tau::proxy::vless::client vless({
                        .id = id,
                        .flow = std::string(tau::proxy::vless::flow_vision),
                        .packet_encoding = tau::proxy::vless::packet_encoding::xudp,
                    });
                    auto to = *tau::proxy::parse_destination(std::format("127.0.0.1:{}", destination.port));
                    auto tunnel = co_await vless.connect(std::move(outer), std::move(to));

                    // TLS 1.3 inside: Vision pads its handshake, then both directions leave the outer TLS.
                    pace::tls::config inner_config;
                    inner_config.insecure_skip_verify = true;
                    pace::tls::stream inner(
                        tau::edge::detail::owned_stream(std::move(tunnel)),
                        inner_config,
                        pace::tls::role::client
                    );
                    co_await inner.handshake("www.example.net");
                    for (const std::size_t size : {5, 3000, 100000})
                    {
                        std::string payload(size, '\0');
                        for (std::size_t i = 0; i < size; ++i)
                        {
                            payload[i] = static_cast<char>('A' + (i * 7 + size) % 26);
                        }
                        std::string echoed;
                        co_await pace::with_task_group(
                            [&](pace::task_group& group) -> pace::task<void>
                            {
                                auto writer = group.spawn(inner.write_all(pace::as_bytes(payload)));
                                while (echoed.size() < payload.size())
                                {
                                    std::array<std::byte, 16384> buffer{};
                                    const auto count = co_await inner.read_some(buffer);
                                    REQUIRE(count > 0);
                                    echoed += to_text(std::span(buffer).first(count));
                                }
                                co_await std::move(writer);
                            }
                        );
                        CHECK(echoed == payload);
                    }
                    CHECK(*destination.handshakes == 1);
                    CHECK(*site.handshakes == 0);
                }
            );
        }
    );
}

TEST_CASE("node: VLESS adds and removes TLS Vision in place, keeping authenticated streams")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            const auto echo = start_tcp_echo(io);
            const auto udp = start_udp_echo(io);
            const auto destination = start_tls_site(io);
            const auto id = *tau::proxy::uuid::parse("b831381d-6324-4d53-ad4f-8cda48b30811");
            const auto settings = [&](std::string_view flow)
            {
                return parse_valid(server_config(
                    std::format(
                        R"(
[[inbound]]
tag = "vision-in"
type = "vless"
listen = "127.0.0.1:0"
users = [{{ name = "alice", uuid = "{}", flow = "{}" }}]
{}
)",
                        id.to_string(),
                        flow,
                        server_tls()
                    )
                ));
            };
            auto server = make_node(settings(""));
            co_await with_node(
                *server,
                "vision-in",
                [&]() -> pace::task<void>
                {
                    const auto port = port_of(*server, "vision-in");
                    const auto reload = [&](std::string_view flow) -> pace::task<void>
                    {
                        auto result = co_await server->apply(settings(flow));
                        REQUIRE_MESSAGE(result.applied, result.error);
                        CHECK(result.updated == std::vector<std::string>{"vision-in"});
                        CHECK(result.restarted.empty());
                        CHECK(port_of(*server, "vision-in") == port);
                    };
                    const auto tls12 = [&]() -> pace::task<std::error_code>
                    {
                        auto config = tau::edge::detail::make_client_tls_config(trusted_tls());
                        config.version = pace::tls::protocol_version::tls12;
                        co_return co_await failure_of(
                            pace::tls::connect(io, std::move(config), {"127.0.0.1", port}, "localhost")
                        );
                    };
                    tau::edge::vless_options options;
                    options.server = {"127.0.0.1", port};
                    options.id = id;
                    options.tls = trusted_tls();
                    tau::edge::vless_outbound ordinary("ordinary", options);
                    auto held = co_await ordinary.connect(tcp_session("127.0.0.1", echo));
                    CHECK(co_await round_trip(*held, "before") == "before");
                    CHECK_FALSE(co_await tls12());

                    options.flow = tau::proxy::vless::flow_vision;
                    co_await reload(options.flow);
                    CHECK(co_await tls12());
                    CHECK(co_await round_trip(*held, "after") == "after");
                    tau::edge::vless_outbound vision("vision", options);
                    auto tunnel = co_await vision.connect(tcp_session("127.0.0.1", destination.port));
                    pace::tls::config inside;
                    inside.insecure_skip_verify = true;
                    inside.version = pace::tls::protocol_version::tls13;
                    pace::tls::stream inner(
                        tau::edge::detail::owned_stream(std::move(tunnel)),
                        std::move(inside),
                        pace::tls::role::client
                    );
                    co_await inner.handshake("localhost");
                    const auto exchange = [&](const std::string& payload) -> pace::task<void>
                    {
                        co_await pace::with_task_group(
                            [&](pace::task_group& group) -> pace::task<void>
                            {
                                auto sending = group.spawn(inner.write_all(pace::as_bytes(payload)));
                                auto reply = co_await pace::read_exact(inner, payload.size());
                                CHECK(to_text(reply) == payload);
                                co_await std::move(sending);
                            }
                        );
                    };
                    co_await exchange("first");
                    co_await exchange(std::string(100000, 'x'));
                    CHECK(*destination.handshakes == 1);

                    auto xudp = co_await vision.open_datagram(udp_session("127.0.0.1", udp));
                    co_await udp_echo_once(*xudp, udp, "xudp");
                    options.packet_encoding = tau::proxy::vless::packet_encoding::none;
                    tau::edge::vless_outbound plain_udp("udp", options);
                    auto single = co_await plain_udp.open_datagram(udp_session("127.0.0.1", udp));
                    co_await udp_echo_once(*single, udp, "udp");
                    single->close();
                    xudp->close();
                    co_await reload("");
                    CHECK_FALSE(co_await tls12());
                    co_await exchange("still connected");
                }
            );
        }
    );
}

TEST_CASE("gateway: HTTP/3 and authenticated Hysteria 2 coexist on the same UDP socket")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            const auto echo = start_tcp_echo(io);
            const auto udp = start_udp_echo(io);
            auto settings = server_config(
                "[[inbound]]\ntag = \"shared\"\ntype = \"hysteria2\"\nlisten = \"127.0.0.1:0/udp\"\n"
                "users = [{name=\"carol\", password=\"carol-secret\"}]\n"
                "files = {root = \"" TAUEDGE_TEST_DATA "/../../../examples/www\"}\n"
                + server_tls()
            );
            auto valid = parse_valid(settings);
            auto invalid = *valid;
            invalid.inbound.front().obfs = config::obfs_config{"salamander", "test-secret"};
            CHECK_FALSE(config::validate(invalid).empty());
            invalid = *valid;
            invalid.inbound.front().masquerade.emplace().type = "string";
            CHECK_FALSE(config::validate(invalid).empty());
            invalid = *valid;
            invalid.node.services = std::vector<std::string>{"proxy"};
            CHECK_FALSE(config::validate(invalid).empty());

            auto server = make_node(valid);
            co_await with_node(
                *server,
                "shared",
                [&]() -> pace::task<void>
                {
                    const auto port = port_of(*server, "shared");
                    pace::tls::config tls;
                    tls.alpn = {"h3"};
                    tls.trust =
                        pace::crypto::trust_store(pace::crypto::trust_roots::none).with_roots_from_pem_file(ca_file());
                    const pace::udp::endpoint endpoint{"127.0.0.1", port};
                    auto connection = co_await pace::quic::connect(tls, endpoint, "localhost");
                    pace::http3::connection site(std::move(connection), "localhost");
                    tau::edge::hysteria2_options client;
                    client.server = {"127.0.0.1", port};
                    client.password = "carol-secret";
                    client.tls = trusted_tls();
                    tau::edge::hysteria2_outbound outbound("out", client);
                    auto stream = co_await outbound.connect(tcp_session("127.0.0.1", echo));
                    auto datagrams = co_await outbound.open_datagram(udp_session("127.0.0.1", udp));
                    for (int i = 0; i < 2; ++i)
                    {
                        pace::http::request page;
                        page.method = "GET";
                        page.target = "/";
                        const auto response = co_await site.request(std::move(page));
                        CHECK(response.status == 200);
                        CHECK(response.body.contains("<title>tauEDGE"));
                        CHECK(co_await round_trip(*stream, "shared") == "shared");
                        co_await udp_echo_once(*datagrams, udp, "shared datagram");
                    }
                    datagrams->close();
                    stream->close();
                    site.close();
                }
            );
        }
    );
}
