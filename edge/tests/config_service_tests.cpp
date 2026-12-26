#include <algorithm>
#include <string>
#include <string_view>
#include <vector>

#include <doctest/doctest.h>
#include <edge/config/config.hpp>
#include <edge/config/diff.hpp>

using namespace tau::edge::config;

namespace
{
bool has_problem(const std::vector<problem>& problems, std::string_view path, std::string_view text = {})
{
    return std::ranges::any_of(
        problems,
        [&](const problem& item) { return item.path == path && item.message.contains(text); }
    );
}

constexpr std::string_view gateway = R"(
[node]
id = "forward"
services = ["gateway"]

[[inbound]]
tag = "web"
type = "tcp"
listen = "127.0.0.1:0/tcp"
target = "example.org:443"

[[inbound]]
tag = "dns"
type = "udp"
listen = "[::1]:0/udp"
target = "[::1]:53"
)";
} // namespace

TEST_CASE("services: gateway listeners round-trip and diff by tag")
{
    auto config = parse(gateway);
    REQUIRE(config);
    REQUIRE(validate(*config).empty());
    CHECK(config->node.roles.empty());
    CHECK(effective_services(*config) == std::vector<std::string>{"gateway"});
    REQUIRE(config->inbound.size() == 2);
    CHECK(is_gateway_inbound(config->inbound[0]));
    CHECK_FALSE(is_udp_listener(config->inbound[0]));
    CHECK(is_gateway_inbound(config->inbound[1]));
    CHECK(is_udp_listener(config->inbound[1]));
    CHECK(config->inbound[0].target == "example.org:443");
    CHECK(config->inbound[1].target == "[::1]:53");

    auto text = to_toml(*config);
    REQUIRE(text);
    auto next = parse(*text);
    REQUIRE_MESSAGE(next, *text);
    REQUIRE(*next == *config);
    CHECK(diff(*config, *next).empty());
    next->inbound[0].target = "127.0.0.1:8443";
    const auto changes = diff(*config, *next);
    CHECK(changes.inbounds_changed == std::vector<std::string>{"web"});
    CHECK_FALSE(changes.node_changed);
    next->node.services->push_back("proxy");
    CHECK(diff(*config, *next).node_changed);
}

TEST_CASE("services: reject empty, duplicate, unavailable and unknown entries at their TOML paths")
{
    auto empty = parse("[node]\nid = \"empty\"\nroles = [\"server\"]\nservices = []\n");
    REQUIRE(empty);
    CHECK(has_problem(validate(*empty), "node.services"));

    auto config = parse(R"(
[node]
id = "invalid"
roles = ["unknown"]
services = ["gateway", "gateway", "vpn", "vnet", "tunnel", "other", ""]
)");
    REQUIRE(config);
    const auto problems = validate(*config);
    CHECK(has_problem(problems, "node.roles[0]"));
    CHECK(has_problem(problems, "node.services[1]", "duplicate"));
    CHECK_FALSE(has_problem(problems, "node.services[2]"));
    CHECK_FALSE(has_problem(problems, "node.services[3]"));
#ifdef TAU_WITH_PORT
    CHECK_FALSE(has_problem(problems, "node.services[4]"));
#else
    CHECK(has_problem(problems, "node.services[4]", "requires tauPORT"));
#endif
    CHECK(has_problem(problems, "node.services[5]", "unknown"));
    CHECK(has_problem(problems, "node.services[6]"));
}

TEST_CASE("services: empty root arrays retain their scope on export")
{
    auto config = parse("[node]\nid = \"empty\"\nservices = [\"proxy\", \"gateway\"]\n");
    REQUIRE(config);
    SUBCASE("no listeners")
    {
        auto& outbound = config->outbound.emplace().emplace_back();
        outbound.tag = "remote";
        outbound.type = "http";
        outbound.server = "localhost:8080";
    }
    SUBCASE("explicit empty outbounds")
    {
        auto& inbound = config->inbound.emplace_back();
        inbound.tag = "web";
        inbound.type = "tcp";
        inbound.listen = "127.0.0.1:0";
        inbound.target = "example.org:443";
        config->outbound.emplace();
    }
    REQUIRE(validate(*config).empty());
    CHECK(effective_services(*config) == std::vector<std::string>{"proxy", "gateway"});
    auto text = to_toml(*config);
    REQUIRE(text);
    auto again = parse(*text);
    REQUIRE_MESSAGE(again, *text);
    CHECK(*again == *config);
}

TEST_CASE("services: explicit selection gates inbounds and proxy outbounds even with legacy roles")
{
    auto config = parse(R"(
[node]
id = "gate"
roles = ["client", "gateway"]
services = ["proxy"]
[[inbound]]
tag = "forward"
type = "udp"
listen = "127.0.0.1:0"
target = "127.0.0.1:53"
[[inbound]]
tag = "device"
type = "tun"
[[inbound]]
tag = "local"
type = "mixed"
listen = "127.0.0.1:0"
[[inbound]]
tag = "server"
type = "vless"
listen = "127.0.0.1:0"
users = [{uuid = "alice"}]
[[outbound]]
tag = "remote"
type = "socks"
server = "127.0.0.1:1080"
)");
    REQUIRE(config);
    auto problems = validate(*config);
    CHECK(has_problem(problems, "inbound[0].type", "gateway"));
    CHECK(has_problem(problems, "inbound[1].type", "tun"));
    config->node.roles.clear();
    config->node.services = std::vector<std::string>{"gateway", "tun"};
    problems = validate(*config);
    CHECK(has_problem(problems, "inbound[2].type", "proxy"));
    CHECK(has_problem(problems, "inbound[3].type", "proxy"));
    CHECK(has_problem(problems, "outbound[0].type", "proxy"));
    config->node.services->push_back("proxy");
    CHECK(validate(*config).empty());
}

TEST_CASE("services: direct, block and groups are shared by all services")
{
    auto config = parse(std::string(gateway) + R"(
[[outbound]]
tag = "choice"
type = "selector"
outbounds = ["fastest", "deny"]
[[outbound]]
tag = "fastest"
type = "urltest"
outbounds = ["local"]
[[outbound]]
tag = "local"
type = "direct"
[[outbound]]
tag = "deny"
type = "block"
)");
    REQUIRE(config);
    CHECK(validate(*config).empty());
}

TEST_CASE("services: legacy nodes infer capabilities and retain role checks")
{
    auto forward = parse(gateway);
    REQUIRE(forward);
    forward->node.services.reset();
    forward->node.roles = {"server"};
    CHECK(validate(*forward).empty());
    CHECK(effective_services(*forward) == std::vector<std::string>{"gateway"});

    auto config = parse(R"(
[node]
id = "legacy"
roles = ["server"]
[[inbound]]
tag = "device"
type = "tun"
[[outbound]]
tag = "remote"
type = "http"
server = "localhost:8080"
)");
    REQUIRE(config);
    REQUIRE_FALSE(config->node.services);
    CHECK(has_problem(validate(*config), "inbound[0].type", "client"));
    config->node.roles = {"client"};
    CHECK(validate(*config).empty());
    CHECK(effective_services(*config) == std::vector<std::string>{"tun", "proxy"});
    config->node.roles.clear();
    CHECK(has_problem(validate(*config), "node.roles"));
    config->node.services = std::vector<std::string>{"tun", "proxy"};
    CHECK(validate(*config).empty());
}

TEST_CASE("services: forwarding requires a fixed destination and matching listen transport")
{
    auto config = parse(gateway);
    REQUIRE(config);
    auto& tcp = config->inbound[0];
    auto& udp = config->inbound[1];
    tcp.listen = "127.0.0.1:0";
    udp.listen = "127.0.0.1:0";
    CHECK(validate(*config).empty());
    for (auto target :
         {"", ":80", "localhost", "localhost:0", "[::1]:65536", "bad host:80", "host:53/udp", "0.0.0.0:53", "[::]:443"})
    {
        tcp.target = target;
        CHECK_MESSAGE(has_problem(validate(*config), "inbound[0].target"), target);
    }
    tcp.listen += "/udp";
    udp.listen += "/tcp";
    tcp.target.reset();
    udp.udp = false;
    udp.users.emplace();
    udp.tls.emplace();
    udp.handshake_timeout = "2s";
    udp.auto_route = false;
    const auto problems = validate(*config);
    for (auto path :
         {"inbound[0].target",
          "inbound[0].listen",
          "inbound[1].listen",
          "inbound[1].udp",
          "inbound[1].users",
          "inbound[1].tls",
          "inbound[1].handshake_timeout",
          "inbound[1].auto_route"})
    {
        CHECK_MESSAGE(has_problem(problems, path), path);
    }
}

TEST_CASE("services: sniffing may classify traffic but cannot replace a forwarding target")
{
    auto config = parse(gateway);
    REQUIRE(config);
    config->route.emplace();
    config->route->sniff = true;
    CHECK(validate(*config).empty());
    config->route->sniff_override_destination = true;
    config->inbound[0].sniff_override_destination = true;
    const auto problems = validate(*config);
    CHECK(has_problem(problems, "inbound[0].sniff_override_destination"));
    CHECK(has_problem(problems, "inbound[1].sniff_override_destination"));
    for (auto& inbound : config->inbound)
    {
        inbound.sniff_override_destination = false;
    }
    CHECK(validate(*config).empty());
}

TEST_CASE("services: a drop-in cannot attach a gateway target to a proxy or enable another service")
{
    const source sources[] = {
        {"main.toml", std::string(gateway)},
        {"conf.d/extra.toml", R"(
[[inbound]]
tag = "local"
type = "http"
listen = "127.0.0.1:0"
target = "example.org:80"
)"},
    };
    const auto config = parse_sources(sources);
    REQUIRE_FALSE(config);
    CHECK(has_problem(config.error(), "inbound[0].type", "proxy"));
    CHECK(has_problem(config.error(), "inbound[0].target"));
    for (const auto& problem : config.error())
    {
        CHECK(problem.file == "conf.d/extra.toml");
    }
}

TEST_CASE("services: reject an obvious direct forwarding loop but allow a remote proxy's loopback")
{
    auto config = parse(gateway);
    REQUIRE(config);
    config->inbound[0].listen = "0.0.0.0:443/tcp";
    config->inbound[0].target = "127.0.0.1:443";
    config->inbound[1].listen = "[::1]:53/udp";
    const auto problems = validate(*config);
    CHECK(has_problem(problems, "inbound[0].target", "loop"));
    CHECK(has_problem(problems, "inbound[1].target", "loop"));

    config->node.services->push_back("proxy");
    auto& proxy = config->outbound.emplace().emplace_back();
    proxy.tag = "remote";
    proxy.type = "socks";
    proxy.server = "192.0.2.1:1080";
    CHECK(validate(*config).empty());
}
