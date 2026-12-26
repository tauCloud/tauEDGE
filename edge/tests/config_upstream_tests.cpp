#include "config_test_support.hpp"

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

constexpr std::string_view web = R"(
[node]
id = "gateway"
services = ["gateway"]
[[inbound]]
tag = "ingress"
type = "tcp"
listen = "127.0.0.1:8000"
upstream = "web"
[[upstream]]
tag = "web"
targets = ["127.0.0.1:8001", "[::1]:8002", "web.example.org:443"]
)";

void check_export(const edge_config& config)
{
    auto text = to_toml(config);
    REQUIRE(text);
    auto again = parse(*text);
    REQUIRE_MESSAGE(again, *text);
    CHECK(*again == config);
    CHECK(validate(*again).empty());
}
} // namespace

TEST_CASE("upstreams: defaults, export and changes independent of the listening socket")
{
    auto config = parse(web);
    REQUIRE(config);
    REQUIRE(validate(*config).empty());
    REQUIRE(config->upstream);
    REQUIRE(config->upstream->size() == 1);
    const auto& group = config->upstream->front();
    CHECK(group.tag == "web");
    CHECK(group.strategy == "round_robin");
    CHECK_FALSE(group.health_interval);
    CHECK_FALSE(group.health_timeout);
    CHECK_FALSE(group.failure_threshold);
    CHECK_FALSE(group.recovery_threshold);
    CHECK(config->inbound.front().upstream == "web");
    CHECK_FALSE(config->inbound.front().target);
    check_export(*config);

    auto next = *config;
    CHECK(diff(*config, next).empty());
    std::ranges::reverse(next.upstream->front().targets);
    const auto change = diff(*config, next);
    CHECK(change.upstream_changed);
    CHECK_FALSE(change.empty());
    CHECK(change.inbounds_changed.empty());
    CHECK_FALSE(change.node_changed);
    next = *config;
    next.upstream->front().health_interval = "10s";
    CHECK(diff(*config, next).upstream_changed);
    next.upstream.reset();
    next.inbound.front().upstream.reset();
    next.inbound.front().target = "127.0.0.1:8001";
    CHECK(diff(*config, next).upstream_changed);
    CHECK(diff(*config, next).inbounds_changed == std::vector<std::string>{"ingress"});
    next.upstream.emplace();
    check_export(next);
}

TEST_CASE("upstreams: conf.d appends groups and resolves references across files")
{
    tau::edge::testing::temp_directory dir;
    const auto main = dir.write("tauedge.toml", web);
    dir.write("conf.d/10-inbounds.toml", R"(
[[inbound]]
tag = "dns"
type = "udp"
listen = "127.0.0.1:0"
upstream = "resolvers"
[[inbound]]
tag = "api"
type = "tcp"
listen = "[::1]:0"
upstream = "servers"
)");
    dir.write("conf.d/30-servers.toml", R"(
[[upstream]]
tag = "servers"
targets = ["127.0.0.1:9001", "127.0.0.1:9002"]
strategy = "failover"
health_interval = "10s"
health_timeout = "500ms"
failure_threshold = 3
recovery_threshold = 2
)");
    dir.write("conf.d/20-resolvers.toml", R"(
[[upstream]]
tag = "resolvers"
targets = ["127.0.0.1:53"]
)");
    const auto config = load(main);
    REQUIRE(config);
    REQUIRE(config->upstream);
    REQUIRE(config->upstream->size() == 3);
    CHECK((*config->upstream)[1].tag == "resolvers");
    const auto& servers = config->upstream->back();
    CHECK(servers.tag == "servers");
    CHECK(servers.strategy == "failover");
    CHECK(servers.health_interval == "10s");
    CHECK(servers.health_timeout == "500ms");
    CHECK(servers.failure_threshold == 3u);
    CHECK(servers.recovery_threshold == 2u);
    check_export(*config);

    const auto bad = dir.write("conf.d/40-bad.toml", R"(
[[upstream]]
tag = "servers"
targets = ["localhost:80", "bad:0"]
)");
    const auto rejected = load(main);
    REQUIRE_FALSE(rejected);
    CHECK(has_problem(rejected.error(), "upstream[0].tag", "duplicate"));
    CHECK(has_problem(rejected.error(), "upstream[0].targets[1]"));
    for (const auto& item : rejected.error())
    {
        CHECK(item.file == bad.string());
    }
}

TEST_CASE("upstreams: gateway selection applies to groups even before listeners are configured")
{
    auto config = parse(R"(
[node]
id = "templates"
roles = ["server"]
[[upstream]]
tag = "local"
targets = ["localhost:80"]
)");
    REQUIRE(config);
    CHECK(validate(*config).empty());
    CHECK(effective_services(*config) == std::vector<std::string>{"gateway"});
    check_export(*config);
    config->node.services = std::vector<std::string>{"proxy"};
    CHECK(has_problem(validate(*config), "upstream[0].tag", "gateway"));
}

TEST_CASE("upstreams: a gateway listener takes exactly one valid destination source")
{
    auto config = parse(web);
    REQUIRE(config);
    auto& inbound = config->inbound.front();
    inbound.target = "example.org:443";
    CHECK(has_problem(validate(*config), "inbound[0].upstream", "target"));
    inbound.target.reset();
    inbound.upstream = "missing";
    CHECK(has_problem(validate(*config), "inbound[0].upstream", "missing"));
    inbound.upstream = "web";
    inbound.sniff_override_destination = true;
    CHECK(has_problem(validate(*config), "inbound[0].sniff_override_destination"));
    inbound.type = "mixed";
    config->node.services->push_back("proxy");
    CHECK(has_problem(validate(*config), "inbound[0].upstream", "only"));
}

TEST_CASE("upstreams: validate all group tags, strategies and distinct usable destinations")
{
    CHECK_FALSE(parse("[[upstream]]\ntag = \"web\"\nhealth_interva = \"2s\"\n"));
    const auto config = parse(std::string(web) + R"(
[[upstream]]
tag = ""
strategy = "random"
[[upstream]]
tag = "none"
targets = []
[[upstream]]
tag = "broken"
targets = ["", "0.0.0.0:80", "[::]:80", "bad host:80", "example.org", "[::1]:65536", "example.org:0"]
[[upstream]]
tag = "repeated"
targets = ["127.0.0.1:80", "[::ffff:127.0.0.1]:80", "example.org:443", "EXAMPLE.ORG:443", "[::1]:80", "[0::1]:80"]
)");
    REQUIRE(config);
    const auto problems = validate(*config);
    CHECK(has_problem(problems, "upstream[1].tag"));
    CHECK(has_problem(problems, "upstream[1].strategy"));
    CHECK(has_problem(problems, "upstream[1].targets"));
    CHECK(has_problem(problems, "upstream[2].targets"));
    for (int i = 0; i < 7; ++i)
    {
        CHECK(has_problem(problems, "upstream[3].targets[" + std::to_string(i) + "]"));
    }
    for (int i : {1, 3, 5})
    {
        CHECK(has_problem(problems, "upstream[4].targets[" + std::to_string(i) + "]", "duplicate"));
    }
}

TEST_CASE("upstreams: cap group size and reject self-forwarding")
{
    auto config = parse(web);
    REQUIRE(config);
    auto& targets = config->upstream->front().targets;
    targets.clear();
    for (int port = 1; port <= 256; ++port)
    {
        targets.push_back("127.0.0.1:" + std::to_string(port));
    }
    CHECK(validate(*config).empty());
    targets.push_back("127.0.0.1:257");
    CHECK(has_problem(validate(*config), "upstream[0].targets", "256"));
    targets = {"127.0.0.1:8001", "[::ffff:127.0.0.1]:8000"};
    CHECK(has_problem(validate(*config), "inbound[0].upstream", "loop"));
}

TEST_CASE("upstreams: probe controls require an interval and positive values")
{
    auto config = parse(web);
    REQUIRE(config);
    auto& group = config->upstream->front();
    group.health_timeout = "2s";
    group.failure_threshold = 2;
    group.recovery_threshold = 1;
    const auto disabled = validate(*config);
    for (auto field : {"health_timeout", "failure_threshold", "recovery_threshold"})
    {
        CHECK(has_problem(disabled, std::string("upstream[0].") + field, "health_interval"));
    }
    group.health_interval = "10s";
    CHECK(validate(*config).empty());
    group.health_interval = "0s";
    group.health_timeout = "bad";
    group.failure_threshold = 0;
    group.recovery_threshold = 0;
    const auto invalid = validate(*config);
    for (auto field : {"health_interval", "health_timeout", "failure_threshold", "recovery_threshold"})
    {
        CHECK(has_problem(invalid, std::string("upstream[0].") + field));
    }
}

TEST_CASE("upstreams: TCP probes require TCP listeners and no proxy egress or tun device")
{
    auto config = parse(web);
    REQUIRE(config);
    auto& group = config->upstream->front();
    group.health_interval = "10s";
    config->node.services = std::vector<std::string>{"gateway"};
    CHECK(validate(*config).empty());
    SUBCASE("UDP also references the group")
    {
        auto& inbound = config->inbound.emplace_back();
        inbound.tag = "datagrams";
        inbound.type = "udp";
        inbound.listen = "127.0.0.1:0";
        inbound.upstream = "web";
        CHECK(has_problem(validate(*config), "inbound[1].upstream", "UDP"));
    }
    SUBCASE("proxy outbound")
    {
        auto& outbound = config->outbound.emplace().emplace_back();
        outbound.tag = "remote";
        outbound.type = "http";
        outbound.server = "proxy.example.org:8080";
        CHECK(has_problem(validate(*config), "upstream[0].health_interval", "proxy"));
    }
    SUBCASE("TUN inbound")
    {
        auto& tun = config->inbound.emplace_back();
        tun.tag = "device";
        tun.type = "tun";
        CHECK(has_problem(validate(*config), "upstream[0].health_interval", "tun"));
    }
    group.health_interval.reset();
    CHECK_FALSE(has_problem(validate(*config), "upstream[0].health_interval"));
}

TEST_CASE("dual-stack wildcard detects forwarding to the other loopback family")
{
    auto config = parse(R"(
[node]
id = "gateway"
services = ["gateway"]
[[inbound]]
tag = "ingress"
type = "tcp"
listen = "[::]:8000"
target = "127.0.0.1:8000"
)");
    REQUIRE(config);
    CHECK(has_problem(validate(*config), "inbound[0].target", "loop"));
    config->node.dual_stack = false;
    CHECK(validate(*config).empty());
    config->inbound[0].dual_stack = true;
    config->inbound[0].listen = "0.0.0.0:8000";
    config->inbound[0].target = "[::1]:8000";
    CHECK(has_problem(validate(*config), "inbound[0].target", "loop"));
}
