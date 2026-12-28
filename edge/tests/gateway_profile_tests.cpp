#include <algorithm>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

#include <doctest/doctest.h>
#include <edge/config/config.hpp>
#include <edge/core/dns_message.hpp>
#include <edge/route/rule.hpp>
#include <tau/net/normalize.hpp>
#include <tau/net/prefix.hpp>

namespace
{
using namespace tau::edge::config;

bool has_problem(const std::vector<problem>& problems, std::string_view path, std::string_view message = {})
{
    return std::ranges::any_of(
        problems,
        [&](const problem& item) { return item.path == path && item.message.contains(message); }
    );
}

constexpr std::string_view published = R"(
[node]
id = "gateway"
services = ["gateway"]
[[inbound]]
type = "tcp"
tag = "web"
listen = "127.0.0.1:0"
upstream = "web"
[[upstream]]
tag = "web"
targets = ["localhost:8081", "[::1]:8082"]
[[inbound]]
type = "udp"
tag = "dns"
listen = "127.0.0.1:0/udp"
target = "127.0.0.1:53"
[[inbound]]
type = "reverse_proxy"
tag = "https"
listen = "127.0.0.1:0"
[inbound.tls]
certificate_path = "cert.pem"
key_path = "key.pem"
alpn = ["http/1.1"]
[[inbound.routes]]
host = "localhost"
path = "/api"
target = "[::1]:8000"
[[inbound]]
type = "tls_passthrough"
tag = "tls"
listen = "[::1]:0/tcp"
[[inbound.routes]]
host = "secure.example.org"
target = "127.0.0.1:443"
[[outbound]]
tag = "choose"
type = "selector"
outbounds = ["auto", "deny"]
[[outbound]]
tag = "auto"
type = "urltest"
outbounds = ["local"]
[[outbound]]
tag = "local"
type = "direct"
[[outbound]]
tag = "deny"
type = "block"
[[route.rules]]
source_ip_cidr = ["127.0.0.0/8", "::1/128"]
outbound = "choose"
)";

TEST_CASE("gateway profile: forwarding, publishing and shared outbounds work with either service syntax")
{
    auto config = parse(published);
    REQUIRE_MESSAGE(config, (config ? "" : config.error().front().message));
    CHECK(validate(*config).empty());
    config->node.services.reset();
    config->node.roles = {"server"};
    CHECK(effective_services(*config) == std::vector<std::string>{"gateway"});
    CHECK(validate(*config).empty());
}

TEST_CASE("gateway profile: QUIC connection budgets apply to unmetered Hysteria 2 only")
{
    auto config = parse(published);
    REQUIRE(config);
    auto& peer = config->outbound->at(2);
    peer.congestion_control = "cubic";
    CHECK(has_problem(validate(*config), "outbound[2].congestion_control"));
    peer.quic_connections = 2;
    CHECK(has_problem(validate(*config), "outbound[2].quic_connections"));
#ifdef TAU_GATEWAY_TIDE
    peer.type = "hysteria2";
    peer.server = "127.0.0.1:8443";
    peer.password = "test";
    CHECK_FALSE(has_problem(validate(*config), "outbound[2].congestion_control"));
    peer.congestion_control = "unknown";
    CHECK(has_problem(validate(*config), "outbound[2].congestion_control"));
    peer.congestion_control = "bbr";
    CHECK_FALSE(has_problem(validate(*config), "outbound[2].congestion_control"));
    for (auto count : {0u, 1u, 4u, 5u})
    {
        peer.quic_connections = count;
        CHECK(has_problem(validate(*config), "outbound[2].quic_connections") == (count == 0 || count > 4));
    }
    peer.quic_connections = 2;
    peer.up_mbps = 8;
    CHECK(has_problem(validate(*config), "outbound[2].quic_connections"));
    peer.up_mbps.reset();
    peer.detour = "other";
    CHECK(has_problem(validate(*config), "outbound[2].quic_connections"));
#endif
}

TEST_CASE("gateway profile: field ownership, certificate and route checks remain enabled")
{
    auto config = parse(published);
    REQUIRE(config);
    config->inbound[0].reality.emplace();
    config->inbound[1].users.emplace();
    auto& tls = *config->inbound[2].tls;
    tls.certificate_path.reset();
    tls.key = "also inline";
    tls.alpn = std::vector<std::string>{"h3", "h2"};
    config->inbound[3].tls.emplace();
    config->route->rules->front().source_ip_cidr = std::vector<std::string>{"127.0.0.1/33"};
    const auto problems = validate(*config);
    for (auto path :
         {"inbound[0].reality",
          "inbound[1].users",
          "inbound[2].tls.certificate",
          "inbound[2].tls.key_path",
          "inbound[2].tls.alpn",
          "inbound[3].tls",
          "route.rules[0].source_ip_cidr[0]"})
    {
        CHECK_MESSAGE(has_problem(problems, path), path);
    }
}

TEST_CASE("gateway profile: peer TLS uses separate trust roots and a single encrypted origin")
{
    const source site[] = {{"peers/site.toml", R"(
[node]
id = "site"
services = ["gateway"]
[[inbound]]
tag = "peer"
type = "reverse_proxy"
listen = "127.0.0.1:8443"
client_ca_file = "clients.pem"
upstream_ca_file = "origin.pem"
upstream_certificate_path = "peer.pem"
upstream_key_path = "peer.key"
[inbound.tls]
certificate_path = "server.pem"
key_path = "server.key"
[[inbound.routes]]
path = "/data"
target = "h2://origin.example:443"
)"}};
    auto config = parse_sources(site);
    REQUIRE_MESSAGE(config, (config ? "" : config.error().front().message));
    auto& listener = config->inbound.front();
    const auto pem = [](const char* file) { return (std::filesystem::path("peers") / file).string(); };
    CHECK(listener.client_ca_file == pem("clients.pem"));
    CHECK(listener.upstream_ca_file == pem("origin.pem"));
    CHECK(listener.upstream_certificate_path == pem("peer.pem"));
    CHECK(listener.upstream_key_path == pem("peer.key"));
    const auto rejected = [&](std::string_view key)
    { return has_problem(validate(*config), std::string("inbound[0].") + std::string(key)); };

    SUBCASE("a peer certificate never authenticates to plain HTTP, h2c or another transport")
    {
        for (const auto* address :
             {"localhost:443", "http://localhost:443", "h2c://localhost:443", "h3://localhost:443"})
        {
            listener.routes->front().target = address;
            CHECK_MESSAGE(rejected("upstream_certificate_path"), address);
        }
    }
    SUBCASE("a second backend or a fallback would also receive the client certificate")
    {
        listener.target = "https://backup.example:443";
        CHECK(rejected("upstream_certificate_path"));
        listener.routes.reset();
        CHECK(validate(*config).empty());
    }
    SUBCASE("only TLS on a dedicated TCP listener authenticates incoming peers")
    {
        listener.tls.reset();
        CHECK(rejected("client_ca_file"));
        listener.listen += "/udp";
        CHECK(rejected("upstream_certificate_path"));
    }
    SUBCASE("neither credentials nor trust files are implicit")
    {
        listener.upstream_key_path.reset();
        CHECK(rejected("upstream_key_path"));
        listener.upstream_key_path = "peer.key";
        listener.upstream_certificate_path.reset();
        CHECK(rejected("upstream_certificate_path"));
        listener.upstream_ca_file.reset();
        CHECK(rejected("upstream_ca_file"));
    }
}

TEST_CASE("gateway profile: HTTP tunnel origins require an embedded PORT registration")
{
    const std::string gateway = R"(
[node]
id = "edge"
roles = ["gateway"]
[[inbound]]
tag = "web"
type = "reverse_proxy"
listen = "127.0.0.1:8080"
[[inbound.routes]]
path = "/catalog"
tunnels = ["catalog"]
)";
    const std::string registration = R"(
[[tunnel]]
tag = "catalog"
role = "server"
endpoint = "127.0.0.1:7443"
local = "127.0.0.1:8081"
token_file = "token"
certificate_path = "cert.pem"
key_path = "key.pem"
)";
    const auto routes = parse(gateway);
    REQUIRE(routes);
    const auto combined = parse(gateway + registration);
    const std::vector<source> fragments{{"main.toml", gateway}, {"conf.d/origin.toml", registration}};
    const auto merged = parse_sources(fragments);
#ifdef TAU_WITH_PORT
    CHECK(has_problem(validate(*routes), "inbound[0].routes[0].tunnels", "distinct"));
    REQUIRE(combined);
    CHECK(validate(*combined).empty());
    CHECK(merged);
#else
    CHECK(has_problem(validate(*routes), "inbound[0].routes[0].tunnels", "tauPORT"));
    CHECK_FALSE(combined);
    REQUIRE_FALSE(merged);
    REQUIRE_FALSE(merged.error().empty());
    CHECK(merged.error().front().file == "conf.d/origin.toml");
#endif
}

#if defined(TAUEDGE_GATEWAY_ONLY)
TEST_CASE("gateway profile: disabled services are rejected even when no listeners request them")
{
    auto config =
        parse("[node]\nid = \"empty\"\nservices = [\"gateway\", \"tun\", \"proxy\", \"tunnel\", \"vpn\", \"vnet\"]\n");
    REQUIRE(config);
    const auto problems = validate(*config);
    CHECK(has_problem(problems, "node.services[1]", "gateway-only"));
    CHECK(has_problem(problems, "node.services[2]", "gateway-only"));
#ifndef TAU_WITH_PORT
    CHECK(has_problem(problems, "node.services[3]", "gateway-only"));
#else
    CHECK_FALSE(has_problem(problems, "node.services[3]"));
#endif
    CHECK(has_problem(problems, "node.services[4]", "gateway-only"));
    CHECK(has_problem(problems, "node.services[5]", "gateway-only"));
    config->node.services.reset();
    config->node.roles = {"gateway"};
    config->wireguard.emplace();
    CHECK(has_problem(validate(*config), "wireguard", "gateway-only"));
    config->wireguard.reset();
    config->ikev2.emplace();
    CHECK(has_problem(validate(*config), "ikev2", "gateway-only"));
}

TEST_CASE("gateway profile: legacy roles and explicit declarations cannot enable other adapters")
{
    edge_config config;
    config.node.id = "adapters";
    config.node.roles = {"client", "server"};
    auto& inbound = config.inbound.emplace_back();
    inbound.tag = "incoming";
    auto& outbound = config.outbound.emplace().emplace_back();
    outbound.tag = "outgoing";
    for (const bool explicit_services : {false, true})
    {
        if (explicit_services)
        {
            config.node.services = std::vector<std::string>{"gateway"};
        }
        inbound.target.reset();
        outbound.type = "direct";
        outbound.server.reset();
        for (auto type : {"mixed", "http", "socks", "anytls", "vless", "hysteria2", "tun", "wireguard"})
        {
            inbound.type = type;
            inbound.listen = inbound.type == "tun" ? "" : "127.0.0.1:0";
            CHECK_MESSAGE(has_problem(validate(config), "inbound[0].type", "gateway-only"), type);
        }
        inbound.type = "tcp";
        inbound.target = "127.0.0.1:8080";
        outbound.server = "127.0.0.1:1080";
        for (auto type : {"socks", "http", "anytls", "vless", "hysteria2"})
        {
            outbound.type = type;
#ifdef TAU_GATEWAY_TIDE
            if (outbound.type == "anytls" || outbound.type == "vless" || outbound.type == "hysteria2")
            {
                CHECK_FALSE(has_problem(validate(config), "outbound[0].type", "gateway-only"));
                continue;
            }
#endif
            CHECK_MESSAGE(has_problem(validate(config), "outbound[0].type", "gateway-only"), type);
        }
    }
}
#endif
} // namespace

TEST_CASE("standalone address codecs preserve port policy and host routes")
{
    using pace::net::ip_address;
    auto listen = tau::net::parse_listen("[2001:0db8::1]:0/udp");
    REQUIRE(listen);
    CHECK(listen->port == 0);
    CHECK(listen->host == "2001:db8::1");
    CHECK(listen->transport == tau::net::transport::udp);
    CHECK_FALSE(tau::net::parse_listen("example.org:80"));
    CHECK_FALSE(tau::net::parse_listen("2001:db8::1:0"));
    CHECK_FALSE(tau::net::parse_listen("[::1]:65536"));
    CHECK_FALSE(tau::net::parse_destination("192.0.2.999:80"));
    CHECK_FALSE(tau::net::parse_destination("name:"));
    auto address = tau::net::parse_destination("[::1]");
    REQUIRE(address);
    CHECK(address->to_string() == "[::1]:0");
    auto domain = tau::net::parse_destination("edge.example");
    REQUIRE(domain);
    CHECK(domain->is_domain());
    CHECK(domain->port == 0);
    CHECK(tau::net::same_host("::FFFF:c000:201", "192.0.2.1"));
    CHECK(tau::net::unmap_ipv4("0:0:0:0:0:ffff:c000:201") == "192.0.2.1");
    CHECK(tau::net::unmap_ipv4("::ffff:example.org") == "::ffff:example.org");
    CHECK(tau::net::is_unspecified_host("::ffff:0.0.0.0"));
    auto prefix = tau::net::parse_prefix("192.0.2.7/24");
    REQUIRE(prefix);
    CHECK(prefix->address().to_string() == "192.0.2.7");
    CHECK(prefix->network().to_string() == "192.0.2.0");
    tau::edge::route::ip_set routes;
    routes.add("192.0.2.7");
    routes.add("::ffff:198.51.100.123/120");
    routes.add("2001:db8::7/65");
    CHECK(routes.contains(*ip_address::parse("::ffff:192.0.2.7")));
    routes.optimize();
    CHECK_FALSE(routes.contains(*ip_address::parse("192.0.2.8")));
    CHECK(routes.contains(*ip_address::parse("198.51.100.255")));
    CHECK_FALSE(routes.contains(*ip_address::parse("198.51.101.0")));
    CHECK(routes.contains(*ip_address::parse("2001:db8::42")));
    CHECK_FALSE(routes.contains(*ip_address::parse("2001:db8:0:0:8000::")));
    CHECK_THROWS_AS((void)tau::net::format_address({}), std::invalid_argument);
    auto mapped = ip_address::parse("::ffff:192.0.2.1");
    REQUIRE(mapped);
    CHECK(tau::net::format_address(std::as_bytes(mapped->bytes())) == mapped->to_string());
    for (auto text : {"192.0.2.1", "2001:db8::7"})
    {
        auto wire = tau::edge::dns_wire::address_rdata(text);
        REQUIRE(wire);
        CHECK(tau::net::format_address(*wire) == text);
    }
}
