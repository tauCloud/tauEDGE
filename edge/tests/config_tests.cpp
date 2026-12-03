#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include <doctest/doctest.h>

#include <edge/config/config.hpp>

#include <algorithm>

using namespace tau::edge::config;
using namespace std::chrono_literals;

namespace
{
bool has_problem(const std::vector<problem>& problems, std::string_view path)
{
    return std::ranges::any_of(problems, [&](const problem& p) { return p.path == path; });
}
} // namespace

TEST_CASE("the example configuration loads and validates")
{
    auto config = load(TAUEDGE_TEST_DATA "/valid.toml");
    REQUIRE_MESSAGE(config, (config ? "" : config.error().front().path + ": " + config.error().front().message));
    CHECK(config->node.id == "edge-example");
    CHECK(config->node.roles == std::vector<std::string>{"server", "gateway"});
    REQUIRE(config->backend);
    CHECK(config->backend->report_interval == "1m");
    REQUIRE(config->inbound.size() == 3);
    CHECK(config->inbound[0].type == "mixed");
    REQUIRE(config->inbound[1].reality);
    CHECK(config->inbound[1].reality->server_names == std::vector<std::string>{"www.example.com"});
    CHECK(config->inbound[1].flow == "xtls-rprx-vision");
    REQUIRE(config->inbound[2].obfs);
    CHECK(config->inbound[2].obfs->type == "salamander");
    REQUIRE(config->inbound[2].bandwidth);
    CHECK(config->inbound[2].bandwidth->down == "1gbps");
    REQUIRE(config->vnet);
    CHECK(config->vnet->per_account_prefix == 24);
}

TEST_CASE("serialized configuration parses back to the same values")
{
    auto config = load(TAUEDGE_TEST_DATA "/valid.toml");
    REQUIRE(config);
    auto text = to_toml(*config);
    REQUIRE(text);
    auto again = parse(*text);
    REQUIRE_MESSAGE(again, *text);
    CHECK(again->inbound.size() == config->inbound.size());
    CHECK(again->inbound[1].reality->private_key_file == config->inbound[1].reality->private_key_file);
    CHECK(again->backend->managed == config->backend->managed);
    CHECK(validate(*again).empty());
}

TEST_CASE("syntax errors and unknown keys are reported")
{
    CHECK_FALSE(parse("[node\nid = 1"));
    auto unknown = parse("[node]\nid = \"a\"\nrole = [\"server\"]\n");
    REQUIRE_FALSE(unknown);
    CHECK_FALSE(unknown.error().front().message.empty());
}

TEST_CASE("validation reports every problem with its path")
{
    auto config = parse(R"(
[node]
id = ""
roles = ["server", "router"]

[log]
level = "verbose"

[backend]
url = "ftp://x"
token_file = ""
managed = ["users", "everything"]
sync_interval = "soon"

[[inbound]]
tag = "a"
type = "vless"
listen = "example.com:443"

[[inbound]]
tag = "a"
type = "warp"
listen = "0.0.0.0:443/sctp"
obfs = { type = "xor", password_file = "x" }
)");
    REQUIRE(config);
    const auto problems = validate(*config);
    for (auto path : {"node.id", "node.roles[1]", "log.level", "backend.url", "backend.token_file",
                      "backend.managed[1]", "backend.sync_interval", "inbound[0].listen", "inbound[1].tag",
                      "inbound[1].type", "inbound[1].listen", "inbound[1].obfs", "inbound[1].obfs.type"})
    {
        CHECK_MESSAGE(has_problem(problems, path), path);
    }
}

TEST_CASE("durations")
{
    CHECK(parse_duration("500ms") == 500ms);
    CHECK(parse_duration("30s") == 30s);
    CHECK(parse_duration("1h30m") == 90min);
    CHECK_FALSE(parse_duration(""));
    CHECK_FALSE(parse_duration("10"));
    CHECK_FALSE(parse_duration("1d"));
    CHECK_FALSE(parse_duration("s"));
}

TEST_CASE("listen addresses")
{
    auto v6 = parse_listen("[::]:443/udp");
    REQUIRE(v6);
    CHECK(v6->host == "::");
    CHECK(v6->port == 443);
    CHECK(v6->transport == transport::udp);
    auto v4 = parse_listen("127.0.0.1:2080");
    REQUIRE(v4);
    CHECK_FALSE(v4->transport);
    CHECK_FALSE(parse_listen("localhost:80"));
    CHECK_FALSE(parse_listen("0.0.0.0"));
    CHECK_FALSE(parse_listen("0.0.0.0:53/icmp"));
}
