#include <algorithm>
#include <filesystem>

#include <doctest/doctest.h>
#include <edge/config/config.hpp>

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
    REQUIRE(config->inbound[1].users);
    CHECK((*config->inbound[1].users)[0].flow == "xtls-rprx-vision");
    // Relative paths are made absolute against the directory of the file that names them.
    const auto data = std::filesystem::path(TAUEDGE_TEST_DATA);
    CHECK(config->inbound[1].reality->private_key_file == (data / "reality.key").lexically_normal().string());
    REQUIRE(config->inbound[2].obfs);
    CHECK(config->inbound[2].obfs->type == "salamander");
    CHECK(config->inbound[2].down_mbps == 1000u);
    REQUIRE(config->inbound[2].tls);
    CHECK(config->inbound[2].tls->certificate_path == (data / "tls" / "localhost.pem").lexically_normal().string());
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
obfs = { type = "xor", password = "x" }
)");
    REQUIRE(config);
    const auto problems = validate(*config);
    for (auto path :
         {"node.id",
          "node.roles[1]",
          "log.level",
          "backend.url",
          "backend.token_file",
          "backend.managed[1]",
          "backend.sync_interval",
          "inbound[0].listen",
          "inbound[1].tag",
          "inbound[1].type",
          "inbound[1].listen",
          "inbound[1].obfs"})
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
    CHECK(parse_duration("9223372036854775s807ms") == std::chrono::milliseconds::max());
    CHECK_FALSE(parse_duration("9223372036854775s808ms"));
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
    auto any_port = parse_listen("127.0.0.1:0");
    REQUIRE(any_port);
    CHECK(any_port->port == 0);
    CHECK_FALSE(parse_listen("0.0.0.0:53/icmp"));
}

TEST_CASE("the TUN client example loads, validates and round-trips")
{
    auto config = load(TAUEDGE_TEST_DATA "/../../../examples/client-tun.toml");
    REQUIRE_MESSAGE(config, (config ? "" : config.error().front().path + ": " + config.error().front().message));
    REQUIRE(config->inbound.size() == 1);
    const auto& tun = config->inbound[0];
    CHECK(tun.type == "tun");
    CHECK(tun.listen.empty());
    CHECK(tun.mtu == 9000u);
    CHECK(tun.auto_route == true);
    REQUIRE(tun.address);
    CHECK(tun.address->size() == 2);
    REQUIRE(tun.dns_hijack);
    CHECK(*tun.dns_hijack == std::vector<std::string>{"1.1.1.1", "8.8.8.8:53"});
    CHECK(tun.dns_mode == "global");
    REQUIRE(config->outbound);
    REQUIRE(config->outbound->size() == 1);
    CHECK((*config->outbound)[0].type == "direct");
    CHECK((*config->outbound)[0].bind_interface == "auto");

    auto text = to_toml(*config);
    REQUIRE(text);
    auto again = parse(*text);
    REQUIRE_MESSAGE(again, *text);
    CHECK(validate(*again).empty());
    CHECK(again->inbound[0].address == tun.address);
    CHECK(again->inbound[0].auto_route == true);
    CHECK((*again->outbound)[0].connect_timeout == "10s");
}

TEST_CASE("a TUN inbound needs no listen address, and its nested tables parse")
{
    auto config = parse(R"(
[node]
id = "c"
roles = ["client"]

[[inbound]]
tag = "tun"
type = "tun"
address = ["10.96.0.1/30"]
route_address = ["1.1.1.1/32", "192.0.2.53"]
dns_hijack = ["8.8.8.8"]
workers = 4

[inbound.policy_routing]
table = 1000
fwmark = 51820

[inbound.stack]
max_tcp_connections = 512
tcp_receive_buffer = 65536
)");
    REQUIRE_MESSAGE(config, (config ? "" : config.error().front().message));
    const auto problems = validate(*config);
    CHECK_MESSAGE(problems.empty(), (problems.empty() ? "" : problems.front().path + ": " + problems.front().message));
    REQUIRE(config->inbound[0].policy_routing);
    CHECK(config->inbound[0].policy_routing->table == 1000u);
    CHECK(config->inbound[0].policy_routing->fwmark == 51820u);
    CHECK(config->inbound[0].policy_routing->priority == 7461u);
    REQUIRE(config->inbound[0].stack);
    CHECK(config->inbound[0].stack->max_tcp_connections == 512u);
    CHECK_FALSE(config->inbound[0].stack->tcp_send_buffer);
    CHECK(config->inbound[0].workers == 4u);
    CHECK_FALSE(config->outbound);
}

TEST_CASE("TUN inbound and outbound validation reports every problem with its path")
{
    auto config = parse(R"(
[node]
id = "c"
roles = ["server"]

[[inbound]]
tag = "tun"
type = "tun"
listen = "127.0.0.1:1"
mtu = 1000
address = ["10.96.0.1/30", "fd00::1/126", "10.1.2.3/33"]
route_address = ["nonsense"]
route_exclude_address = ["::/200"]
dns_hijack = ["dns.google", "1.1.1.1:53"]
dns_mode = "everything"
dns_server = ["x"]
dns_match_domains = ["example.com"]
workers = 0

[inbound.policy_routing]
table = 254
fwmark = 0
priority = 40000

[inbound.stack]
max_tcp_connections = 0
tcp_send_buffer = 100

[[inbound]]
tag = "tun2"
type = "tun"

[[inbound]]
tag = "socks"
type = "socks"
listen = "127.0.0.1:1080"
auto_route = true
dns_hijack = ["1.1.1.1"]

[[outbound]]
tag = "a"
type = "vmess"
bind_interface = ""
routing_mark = 0
connect_timeout = "never"

[[outbound]]
tag = "a"
type = "direct"
)");
    REQUIRE_MESSAGE(config, (config ? "" : config.error().front().message));
    const auto problems = validate(*config);
    for (auto path :
         {"inbound[0].type",
          "inbound[0].listen",
          "inbound[0].mtu",
          "inbound[0].address[2]",
          "inbound[0].route_address[0]",
          "inbound[0].route_exclude_address[0]",
          "inbound[0].dns_hijack[0]",
          "inbound[0].dns_mode",
          "inbound[0].dns_server[0]",
          "inbound[0].dns_match_domains",
          "inbound[0].workers",
          "inbound[0].policy_routing.table",
          "inbound[0].policy_routing.fwmark",
          "inbound[0].policy_routing.priority",
          "inbound[0].stack.max_tcp_connections",
          "inbound[0].stack.tcp_send_buffer",
          "inbound[1].type",
          "inbound[2].auto_route",
          "inbound[2].dns_hijack",
          "outbound[0].type",
          "outbound[0].bind_interface",
          "outbound[0].routing_mark",
          "outbound[0].connect_timeout",
          "outbound[1].tag"})
    {
        CHECK_MESSAGE(has_problem(problems, path), path);
    }
    CHECK_FALSE(has_problem(problems, "inbound[0].dns_hijack[1]"));
    CHECK_FALSE(has_problem(problems, "inbound[1].listen"));
}

TEST_CASE("DNS settings of a TUN inbound depend on each other")
{
    auto config = parse(R"(
[node]
id = "c"
roles = ["client"]

[[inbound]]
tag = "tun"
type = "tun"
address = ["10.96.0.1/30"]
dns_mode = "split"
dns_server = ["10.96.0.2"]
)");
    REQUIRE(config);
    auto problems = validate(*config);
    CHECK(has_problem(problems, "inbound[0].dns_mode"));          // no dns_hijack upstreams
    CHECK(has_problem(problems, "inbound[0].dns_match_domains")); // split without domains
    config->inbound[0].dns_hijack = std::vector<std::string>{"1.1.1.1"};
    config->inbound[0].dns_match_domains = std::vector<std::string>{"corp.example"};
    CHECK(validate(*config).empty());
    config->inbound[0].dns_mode.reset();
    config->inbound[0].dns_match_domains.reset();
    problems = validate(*config);
    CHECK(has_problem(problems, "inbound[0].dns_server")); // only with dns_mode
}
