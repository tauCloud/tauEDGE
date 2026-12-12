#include "config_test_support.hpp"

#include <algorithm>
#include <string>
#include <string_view>
#include <vector>

#include <doctest/doctest.h>
#include <edge/config/config.hpp>
#include <edge/config/diff.hpp>

namespace
{
using namespace tau::edge::config;

constexpr std::string_view client = R"(
[node]
id = "home"
services = ["tunnel"]

[[tunnel]]
tag = "web"
role = "client"
endpoint = "192.0.2.1:7443/tcp"
local = "[::1]:8080"
token_file = "secrets/token"
server_name = "edge.example"
ca_file = "tls/ca.pem"
pool_size = 2
)";

constexpr std::string_view server = R"(
[[tunnel]]
tag = "site"
role = "server"
endpoint = "0.0.0.0:7444"
local = "127.0.0.1:9000/tcp"
token_file = "../secrets/site"
certificate_path = "tls/site.pem"
key_path = "tls/site.key"
)";

bool rejected(const edge_config& settings, std::string_view path, std::string_view reason = {})
{
    return std::ranges::any_of(
        validate(settings),
        [&](const problem& item) { return item.path == path && item.message.contains(reason); }
    );
}

void check_export(const edge_config& settings)
{
    const auto text = to_toml(settings);
    REQUIRE(text);
    const auto parsed = parse(*text);
    REQUIRE_MESSAGE(parsed, *text);
    CHECK(*parsed == settings);
    CHECK(diff(settings, *parsed).empty());
}

TEST_CASE("tunnel config: frp requires an explicit port, a dedicated listener and on-demand work")
{
    auto settings = parse(std::string(client) + std::string(server));
    REQUIRE(settings);
    auto& dialer = settings->tunnel->front();
    auto& listener = settings->tunnel->back();
    dialer.protocol = "frp";
    listener.protocol = "frp";
    CHECK(rejected(*settings, "tunnel[0].pool_size"));
    CHECK(rejected(*settings, "tunnel[0].remote_port"));
    dialer.remote_port = 0;
    CHECK(rejected(*settings, "tunnel[0].remote_port"));
    dialer.remote_port = 9000;
    dialer.pool_size.reset();
    REQUIRE(validate(*settings).empty());
    check_export(*settings);
    CHECK_FALSE(dialer.tcp_mux.has_value());
    dialer.tcp_mux = listener.tcp_mux = true;
    CHECK(validate(*settings).empty());
    check_export(*settings);
    dialer.tcp_mux = listener.tcp_mux = false;
    CHECK(validate(*settings).empty());
    check_export(*settings);
    listener.remote_port = 9000;
    CHECK(rejected(*settings, "tunnel[1].remote_port"));
    listener.remote_port.reset();
    dialer.protocol = "unexpected";
    CHECK(rejected(*settings, "tunnel[0].protocol"));
    dialer.protocol = "tauedge";
    CHECK(rejected(*settings, "tunnel[0].remote_port"));
    CHECK(rejected(*settings, "tunnel[0].tcp_mux"));
    dialer.tcp_mux.reset();
    listener.tcp_mux.reset();
    dialer.remote_port.reset();
    auto duplicate = listener;
    duplicate.protocol = "tauedge";
    duplicate.local = "127.0.0.1:9001";
    duplicate.tag = "other";
    duplicate.token_file = "another-token";
    settings->tunnel->push_back(duplicate);
    CHECK(rejected(*settings, "tunnel[2].endpoint", "frp"));
}

TEST_CASE("tunnel config: frp virtual hosts need a single DNS name and no remote port")
{
    auto settings = parse(std::string(client) + std::string(server));
    REQUIRE(settings);
    auto& dialer = settings->tunnel->front();
    auto& listener = settings->tunnel->back();
    dialer.pool_size.reset();
    for (const auto* network : {"http", "https"})
    {
        listener.protocol = dialer.protocol = "frp";
        listener.network = dialer.network = network;
        listener.domain = dialer.domain = "Web.Example.";
        REQUIRE(validate(*settings).empty());
        check_export(*settings);
        dialer.remote_port = 9000;
        CHECK(rejected(*settings, "tunnel[0].remote_port"));
        dialer.remote_port.reset();
        for (const auto* name : {"", "*.example", "example:443", "127.0.0.1", "::1", "example/path", "a,b"})
        {
            listener.domain = name;
            CHECK_MESSAGE(rejected(*settings, "tunnel[1].domain"), name);
        }
        dialer.protocol = "tauedge";
        CHECK(rejected(*settings, "tunnel[0].network"));
        CHECK(rejected(*settings, "tunnel[0].domain"));
    }
    listener.network = "tcp";
    CHECK(rejected(*settings, "tunnel[1].domain"));
}

TEST_CASE("tunnel config: standalone clients round-trip and require the selected service")
{
    auto settings = parse(client);
    REQUIRE(settings);
    REQUIRE(validate(*settings).empty());
    CHECK(settings->inbound.empty());
    REQUIRE(settings->tunnel);
    REQUIRE(settings->tunnel->size() == 1);
    CHECK(settings->tunnel->front().pool_size == 2u);
    CHECK(settings->tunnel->front().network == "tcp");
    check_export(*settings);

    auto next = *settings;
    next.tunnel->front().pool_size = 64;
    CHECK(validate(next).empty());
    const auto changes = diff(*settings, next);
    CHECK(changes.tunnels_changed);
    CHECK_FALSE(changes.empty());
    CHECK_FALSE(changes.node_changed);
    next.tunnel->clear();
    CHECK(diff(*settings, next).tunnels_changed);
    check_export(next);

    settings->node.services = std::vector<std::string>{"gateway"};
    CHECK(rejected(*settings, "tunnel", "tunnel"));
    settings->node.services.reset();
    CHECK(rejected(*settings, "node.roles"));
    settings->node.roles = {"client"};
    CHECK(validate(*settings).empty());
    CHECK(effective_services(*settings) == std::vector<std::string>{"tunnel"});
}

TEST_CASE("tunnel config: UDP is an explicit local transport and the work endpoint stays TCP")
{
    auto settings = parse(std::string(client) + "network = \"udp\"\n" + std::string(server));
    REQUIRE(settings);
    auto& dial = settings->tunnel->front();
    auto& listen = settings->tunnel->back();
    CHECK(dial.network == "udp");
    auto before = *settings;
    listen.network = "udp";
    CHECK(diff(before, *settings).tunnels_changed);
    CHECK(rejected(*settings, "tunnel[1].local"));
    listen.local = "127.0.0.1:9000/udp";
    CHECK(validate(*settings).empty());
    dial.endpoint = "[::1]:8080/tcp";
    CHECK(validate(*settings).empty());
    check_export(*settings);

    dial.endpoint = "[::1]:8080/udp";
    CHECK(rejected(*settings, "tunnel[0].endpoint"));
    dial.network = "quic";
    CHECK(rejected(*settings, "tunnel[0].network"));
    listen.local = "192.0.2.1:9000/udp";
    CHECK(rejected(*settings, "tunnel[1].local"));
}

TEST_CASE("tunnel config: numeric TCP endpoints and a distinct loopback handoff are mandatory")
{
    auto settings = parse(client);
    REQUIRE(settings);
    auto& tunnel = settings->tunnel->front();
    for (auto value :
         {"",
          "localhost:443",
          "0.0.0.0:443",
          "[::]:443",
          "127.0.0.1",
          "127.0.0.1:0",
          "[::1]:65536",
          "192.0.2.1:443/udp"})
    {
        tunnel.endpoint = value;
        CHECK_MESSAGE(rejected(*settings, "tunnel[0].endpoint"), value);
    }
    tunnel.endpoint = "[::1]:7443/tcp";
    for (auto value : {"", "localhost:80", "0.0.0.0:80", "[::]:80", "192.0.2.1:80", "127.0.0.1:0", "[::1]:80/udp"})
    {
        tunnel.local = value;
        CHECK_MESSAGE(rejected(*settings, "tunnel[0].local"), value);
    }
    tunnel.local = "[0:0:0:0:0:0:0:1]:7443";
    CHECK(rejected(*settings, "tunnel[0].local", "differ"));
    tunnel.local = "127.0.0.1:7443";
    CHECK(validate(*settings).empty());
}

TEST_CASE("tunnel config: tags, credentials and pool settings belong to the appropriate role")
{
    auto settings = parse(std::string(client) + std::string(server));
    REQUIRE(settings);
    REQUIRE(validate(*settings).empty());
    auto& dial = settings->tunnel->front();
    auto& listen = settings->tunnel->back();
    SUBCASE("required fields")
    {
        dial.tag.clear();
        dial.token_file.clear();
        dial.role = "relay";
        listen.tag.assign(256, 'a');
        listen.key_path.clear();
        CHECK(rejected(*settings, "tunnel[0].tag"));
        CHECK(rejected(*settings, "tunnel[0].token_file"));
        CHECK(rejected(*settings, "tunnel[0].role"));
        CHECK(rejected(*settings, "tunnel[1].tag"));
        CHECK(rejected(*settings, "tunnel[1]", "key_path"));
    }
    SUBCASE("client")
    {
        for (auto size : {0u, 65u})
        {
            dial.pool_size = size;
            CHECK(rejected(*settings, "tunnel[0].pool_size"));
        }
        dial.server_name = "host:443";
        dial.certificate_path = "site.pem";
        CHECK(rejected(*settings, "tunnel[0].server_name"));
        CHECK(rejected(*settings, "tunnel[0]", "server-only"));
    }
    SUBCASE("server")
    {
        listen.ca_file = "ca.pem";
        CHECK(rejected(*settings, "tunnel[1]", "client-only"));
        listen.ca_file.clear();
        listen.pool_size = 1;
        CHECK(rejected(*settings, "tunnel[1]", "client-only"));
        listen.pool_size.reset();
        listen.server_name = "localhost";
        CHECK(rejected(*settings, "tunnel[1]", "client-only"));
    }
}

TEST_CASE("tunnel config: labels on a shared endpoint require independent grants and a common TLS identity")
{
    auto settings = parse(std::string(client) + std::string(server));
    REQUIRE(settings);
    auto& labels = *settings->tunnel;
    auto other = labels.back();
    other.endpoint += "/tcp";
    other.tag = "other";
    other.local = "127.0.0.1:9001";
    other.token_file = "other.token";
    labels.push_back(other);
    REQUIRE(validate(*settings).empty());
    SUBCASE("same token file")
    {
        labels.back().token_file = labels[1].token_file;
        CHECK(rejected(*settings, "tunnel[2].token_file"));
    }
    SUBCASE("same local port unless UDP")
    {
        labels.back().local = "127.0.0.1:9000";
        CHECK(rejected(*settings, "tunnel[2].local"));
        labels.back().network = "udp";
        CHECK(validate(*settings).empty());
    }
    SUBCASE("different certificate")
    {
        labels.back().certificate_path = "other.pem";
        CHECK(rejected(*settings, "tunnel[2]", "certificate"));
    }
    SUBCASE("bounded allowlist")
    {
        for (int i = 2; i <= 32; ++i)
        {
            other.tag = "service" + std::to_string(i);
            other.token_file = other.tag + ".token";
            other.local = "127.0.0.1:" + std::to_string(9000 + i);
            labels.push_back(other);
            if (i == 31)
            {
                REQUIRE(validate(*settings).empty());
            }
        }
        CHECK(rejected(*settings, "tunnel[33].endpoint", "32"));
    }
}

TEST_CASE("tunnel config: resolve each file's credentials and locate duplicate tags in conf.d")
{
    tau::edge::testing::temp_directory dir;
    const auto main = dir.write("tauedge.toml", client);
    dir.write("conf.d/10-server.toml", server);
    const auto settings = load(main);
    REQUIRE(settings);
    REQUIRE(settings->tunnel);
    REQUIRE(settings->tunnel->size() == 2);
    const auto& dial = settings->tunnel->front();
    const auto& listen = settings->tunnel->back();
    CHECK(dial.token_file == (dir.path() / "secrets/token").lexically_normal().string());
    CHECK(dial.ca_file == (dir.path() / "tls/ca.pem").lexically_normal().string());
    CHECK(listen.token_file == (dir.path() / "secrets/site").lexically_normal().string());
    CHECK(listen.certificate_path == (dir.path() / "conf.d/tls/site.pem").lexically_normal().string());
    CHECK(listen.key_path == (dir.path() / "conf.d/tls/site.key").lexically_normal().string());
    CHECK(listen.ca_file.empty());
    check_export(*settings);

    const auto duplicate = dir.write("conf.d/20-duplicate.toml", server);
    const auto invalid = load(main);
    REQUIRE_FALSE(invalid);
    REQUIRE(invalid.error().size() == 1);
    CHECK(invalid.error().front().file == duplicate.string());
    CHECK(invalid.error().front().path == "tunnel[0].tag");
}
} // namespace
