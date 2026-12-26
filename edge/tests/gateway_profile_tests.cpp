#include <algorithm>
#include <string>
#include <string_view>
#include <vector>

#include <doctest/doctest.h>
#include <edge/config/config.hpp>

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

#ifndef TAU_WITH_PORT
TEST_CASE("gateway profile: reverse tunnels cannot be activated through explicit or inferred services")
{
    auto config = parse(R"(
[node]
id = "host"
services = ["gateway"]
[[tunnel]]
tag = "web"
role = "client"
endpoint = "192.0.2.1:7443"
local = "127.0.0.1:8080"
token_file = "token"
)");
    REQUIRE(config);
    CHECK(has_problem(validate(*config), "tunnel", "gateway-only"));
    config->node.services.reset();
    config->node.roles = {"client"};
    CHECK(effective_services(*config) == std::vector<std::string>{"tunnel"});
    CHECK(has_problem(validate(*config), "tunnel", "gateway-only"));
}

#endif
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
            CHECK_MESSAGE(has_problem(validate(config), "outbound[0].type", "gateway-only"), type);
        }
    }
}
#endif
} // namespace
