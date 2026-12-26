// The M1 schema: mixed/socks/http inbounds, socks/http/block/selector/urltest outbounds, [route] and [dns].

#include <algorithm>
#include <string>
#include <string_view>
#include <vector>

#include <doctest/doctest.h>
#include <edge/config/config.hpp>
#include <edge/node/build.hpp>
#include <edge/config/capabilities.hpp>

static_assert(tau::edge::config::describe_service("tunnel").reverse_open);
static_assert(tau::edge::config::describe_service("frp").reverse_open);
static_assert(tau::edge::config::describe_service("vnet").ip_packet);
static_assert(!tau::transfer::describe("frp").accept);
static_assert(!tau::transfer::describe("vnet").ip_packet);
static_assert(!tau::edge::config::describe_service("anytls").reverse_open);
static_assert(tau::edge::config::describe_service("wireguard").ip_packet);
static_assert(tau::edge::config::describe_service("ipsec").dial);
static_assert(!tau::edge::config::describe_service("mixed").dial);
static_assert(!tau::edge::config::describe_service("unknown").accept);

using namespace tau::edge::config;

namespace
{
bool has_problem(const std::vector<problem>& problems, std::string_view path)
{
    return std::ranges::any_of(problems, [&](const problem& p) { return p.path == path; });
}

std::string first_problem(const std::vector<problem>& problems)
{
    return problems.empty() ? ""
                            : problems.front().file + " " + problems.front().path + ": " + problems.front().message;
}

/// Parses `body` after a minimal [node] and returns validate()'s problems.
std::vector<problem> problems_of(std::string_view body)
{
    const auto text = std::string("[node]\nid = \"t\"\nroles = [\"client\"]\n") + std::string(body);
    auto config = parse(text);
    REQUIRE_MESSAGE(config, (config ? "" : config.error().front().message));
    return validate(*config);
}

void check_paths(const std::vector<problem>& problems, std::initializer_list<std::string_view> paths)
{
    for (auto path : paths)
    {
        CHECK_MESSAGE(has_problem(problems, path), path);
    }
}

std::string listing(const std::vector<problem>& problems)
{
    std::string text;
    for (const auto& item : problems)
    {
        text += item.path + ": " + item.message + "\n";
    }
    return text;
}
} // namespace

TEST_CASE("the local proxy example loads, validates and round-trips")
{
    auto config = load(TAUEDGE_TEST_DATA "/../../../examples/client-proxy.toml");
    REQUIRE_MESSAGE(config, first_problem(config ? std::vector<problem>{} : config.error()));
    REQUIRE(config->inbound.size() == 2);
    CHECK(config->inbound[0].type == "mixed");
    CHECK(config->inbound[0].udp == true);
    CHECK(config->inbound[0].sniff == true);
    REQUIRE(config->inbound[1].users);
    CHECK((*config->inbound[1].users)[0].username == "family");
    CHECK(config->inbound[1].handshake_timeout == "5s");

    REQUIRE(config->outbound);
    const auto& outbounds = *config->outbound;
    REQUIRE(outbounds.size() == 6);
    CHECK(outbounds[0].type == "selector");
    CHECK(outbounds[0].default_ == "auto");
    CHECK(outbounds[1].tolerance == 50u);
    CHECK(outbounds[3].server_port == 443);
    REQUIRE(outbounds[3].tls);
    CHECK(outbounds[3].tls->enabled);
    CHECK(outbound_tags(*config).front() == "proxy");

    REQUIRE(config->route);
    REQUIRE(config->route->rules);
    const auto& rules = *config->route->rules;
    REQUIRE(rules.size() == 5);
    CHECK(rules[0].action == "hijack-dns");
    CHECK(rules[1].ip_is_private == true);
    CHECK(rules[4].type == "logical");
    REQUIRE(rules[4].rules);
    REQUIRE(rules[4].rules->size() == 2);
    CHECK((*rules[4].rules)[1].port == std::vector<std::uint16_t>{443});
    CHECK(config->route->final == "proxy");

    REQUIRE(config->dns);
    REQUIRE(config->dns->servers);
    CHECK(config->dns->servers->size() == 2);
    REQUIRE(config->dns->cache);
    CHECK(config->dns->cache->size == 4096u);

    auto text = to_toml(*config);
    REQUIRE(text);
    auto again = parse(*text);
    REQUIRE_MESSAGE(again, *text);
    CHECK(validate(*again).empty());
    CHECK(*again == *config);
}

TEST_CASE("route and DNS sections parse strictly")
{
    CHECK_FALSE(parse("[[route.rules]]\ndomian = [\"x\"]\noutbound = \"direct\"\n"));
    CHECK_FALSE(parse("[[dns.servers]]\ntag = \"a\"\naddress = \"local\"\nresolver = \"b\"\n"));
    CHECK_FALSE(parse("[[route.rules]]\nport = [70000]\n"));
    CHECK_FALSE(parse("[[outbound]]\ntag = \"g\"\ntype = \"selector\"\ndefault_ = \"x\"\n"));
}

TEST_CASE("account and device policies round-trip and retain nested route conditions")
{
    auto config = parse(R"(
[node]
id = "identities"
services = ["proxy"]

[[inbound]]
tag = "local"
type = "socks"
listen = "127.0.0.1:0"
[[inbound.users]]
username = "alice"
password = "secret"
account_id = "team"
device_id = "phone"
uplink_bytes_per_second = 1
downlink_bytes_per_second = 4096
expires_at = 4102444800

[[route.rules]]
type = "logical"
mode = "and"
action = "reject"
[[route.rules.rules]]
account_id = ["team", "staff"]
[[route.rules.rules]]
device_id = ["laptop"]
invert = true
)");
    REQUIRE_MESSAGE(config, first_problem(config ? std::vector<problem>{} : config.error()));
    const auto problems = validate(*config);
    REQUIRE_MESSAGE(problems.empty(), listing(problems));
    const auto text = to_toml(*config);
    REQUIRE(text);
    const auto round_trip = parse(*text);
    REQUIRE_MESSAGE(round_trip, *text);
    CHECK(*round_trip == *config);

    const auto options = tau::edge::node::make_router_options(*round_trip);
    REQUIRE(options.rules.size() == 1);
    const tau::edge::route::rule_matcher matcher(options.rules.front().condition);
    CHECK(matcher.matches({.user = "alice", .account_id = "team", .device_id = "phone"}));
    CHECK_FALSE(matcher.matches({.user = "alice", .account_id = "team", .device_id = "laptop"}));
    CHECK_FALSE(matcher.matches({.user = "alice", .account_id = "other", .device_id = "phone"}));
}

TEST_CASE("user policies need valid identifiers, positive limits and unambiguous authenticated names")
{
    const auto problems = problems_of(R"(
[[inbound]]
tag = "local"
type = "socks"
listen = "127.0.0.1:0"
users = [
  {username = "a", password = "a", account_id = "", device_id = ""},
  {username = "b", password = "b", device_id = "phone"},
  {username = "c", password = "c", uplink_bytes_per_second = 0, downlink_bytes_per_second = 0, max_sessions = 0, expires_at = 0}
]

[[inbound]]
tag = "remote"
type = "vless"
listen = "127.0.0.1:0"
users = [
  {uuid = "one", account_id = "team"},
  {uuid = "two", name = "", uplink_bytes_per_second = 1},
  {uuid = "three", name = "shared", downlink_bytes_per_second = 2},
  {uuid = "four", name = "shared"},
  {uuid = "five", name = "unique", account_id = "team", device_id = "laptop"}
]
[inbound.tls]
enabled = false
)");
    check_paths(
        problems,
        {"inbound[0].users[0].account_id",
         "inbound[0].users[0].device_id",
         "inbound[0].users[1].device_id",
         "inbound[0].users[2].uplink_bytes_per_second",
         "inbound[0].users[2].downlink_bytes_per_second",
         "inbound[0].users[2].max_sessions",
         "inbound[0].users[2].expires_at",
         "inbound[1].users[0].name",
         "inbound[1].users[1].name",
         "inbound[1].users[2].name"}
    );
    CHECK_FALSE(has_problem(problems, "inbound[1].users[4].name"));
}

TEST_CASE("a disabled private-address matcher cannot silently admit every destination")
{
    const auto problems = problems_of(R"(
[[route.rules]]
ip_is_private = false
outbound = "direct"
)");
    CHECK(has_problem(problems, "route.rules[0]"));
}

TEST_CASE("without [[outbound]] the implicit direct outbound can be referenced")
{
    const auto problems = problems_of(R"(
[route]
final = "direct"

[[route.rules]]
domain = ["example.com"]
outbound = "direct"
)");
    CHECK_MESSAGE(problems.empty(), listing(problems));
}

TEST_CASE("proxy inbound fields are validated with their paths")
{
    const auto problems = problems_of(R"(
[[inbound]]
tag = "m"
type = "mixed"
listen = "127.0.0.1:2080"
handshake_timeout = "soon"
sniff_timeout = "x"
users = [{ username = "", password = "p" }, { username = "a", password = "" }, { username = "a", password = "q" }]

[[inbound]]
tag = "h"
type = "http"
listen = "127.0.0.1:8080"
udp = true

[[inbound]]
tag = "t"
type = "tun"
address = ["10.0.0.1/30"]
users = [{ username = "u", password = "p" }]
handshake_timeout = "5s"
sniff = true
)");
    check_paths(
        problems,
        {"inbound[0].handshake_timeout",
         "inbound[0].sniff_timeout",
         "inbound[0].users[0].username",
         "inbound[0].users[1].password",
         "inbound[0].users[2].username",
         "inbound[1].udp",
         "inbound[2].users",
         "inbound[2].handshake_timeout"}
    );
    CHECK_FALSE(has_problem(problems, "inbound[2].sniff"));
    CHECK_FALSE(has_problem(problems, "inbound[1].listen"));
}

TEST_CASE("socks and http outbounds are validated with their paths")
{
    const auto problems = problems_of(R"(
[[outbound]]
tag = "s1"
type = "socks"
server = "proxy.example.net"
version = "4"
username = "u"

[[outbound]]
tag = "s2"
type = "socks"
server = "proxy.example.net:1080"
server_port = 1080
password = "p"
detour = "missing"
tls = { enabled = true }
outbounds = ["s1"]

[[outbound]]
tag = "h1"
type = "http"
detour = "h1"
bind_interface = "en0"
tls = { enabled = true, server_name = "" }

[[outbound]]
tag = "d"
type = "direct"
server = "x:1"
detour = "s1"

[[outbound]]
tag = "b"
type = "block"
connect_timeout = "1s"
)");
    check_paths(
        problems,
        {"outbound[0].server",
         "outbound[0].version",
         "outbound[0].password",
         "outbound[1].server",
         "outbound[1].username",
         "outbound[1].detour",
         "outbound[1].tls",
         "outbound[1].outbounds",
         "outbound[2].server",
         "outbound[2].detour",
         "outbound[2].bind_interface",
         "outbound[2].tls.server_name",
         "outbound[3].server",
         "outbound[3].detour",
         "outbound[4].connect_timeout"}
    );
}

TEST_CASE("well-formed proxy outbounds pass")
{
    const auto problems = problems_of(R"(
[[outbound]]
tag = "s"
type = "socks"
server = "[2001:db8::1]:1080"
version = "5"
username = "u"
password = "p"
detour = "h"

[[outbound]]
tag = "h"
type = "http"
server = "203.0.113.1"
server_port = 3128
tls = { enabled = true, insecure = true }
)");
    CHECK_MESSAGE(problems.empty(), listing(problems));
}

TEST_CASE("groups are validated, and group and detour cycles are reported")
{
    const auto problems = problems_of(R"(
[[outbound]]
tag = "sel"
type = "selector"
outbounds = ["a", "nope", "sel", "a"]
default = "b"

[[outbound]]
tag = "a"
type = "socks"
server = "a.example:1080"
detour = "b"

[[outbound]]
tag = "b"
type = "socks"
server = "b.example:1080"
detour = "a"

[[outbound]]
tag = "u"
type = "urltest"
url = "ftp://x"
interval = "0s"

[[outbound]]
tag = "g1"
type = "selector"
outbounds = ["g2"]

[[outbound]]
tag = "g2"
type = "urltest"
outbounds = ["g1"]
interval = "often"
)");
    check_paths(
        problems,
        {"outbound[0].outbounds[1]",
         "outbound[0].outbounds[2]",
         "outbound[0].outbounds[3]",
         "outbound[0].default",
         "outbound[3].outbounds",
         "outbound[3].url",
         "outbound[3].interval",
         "outbound[5].interval"}
    );
    const auto cycles = std::ranges::count_if(
        problems,
        [](const problem& p) { return p.message.starts_with("outbounds form a cycle"); }
    );
    CHECK_MESSAGE(cycles == 2, listing(problems)); // a <-> b by detour, g1 <-> g2 by membership
    CHECK(has_problem(problems, "outbound[2].detour"));
    CHECK(has_problem(problems, "outbound[5].outbounds[0]"));
}

TEST_CASE("route rules are validated with their paths")
{
    const auto problems = problems_of(R"(
[[inbound]]
tag = "in"
type = "mixed"
listen = "127.0.0.1:2080"

[[outbound]]
tag = "out"
type = "direct"

[route]
final = "elsewhere"
sniff_timeout = "1x"
resolve_strategy = "ipv5_only"

[[route.rules]]
inbound = ["in", "other"]
network = ["tcp", "sctp"]
domain = [""]
domain_regex = ["(unclosed", "^ok\\.example$"]
ip_cidr = ["10.0.0.0/8", "10.0.0.0/33"]
source_ip_cidr = ["nonsense"]
port = [0, 443]
port_range = ["1000:2000", "3000:1000", "x:y", ":"]
source_port_range = ["70000:"]
protocol = ["tls", "gopher"]
user = [""]
account_id = ["account", ""]
device_id = [""]
outbound = "out"

[[route.rules]]
domain = ["a.example"]

[[route.rules]]
domain = ["b.example"]
action = "reject"
outbound = "out"

[[route.rules]]
action = "teleport"
domain = []
account_id = []
device_id = []

[[route.rules]]
outbound = "out"

[[route.rules]]
type = "logical"
mode = "xor"
domain = ["c.example"]
account_id = ["account"]
device_id = ["device"]
outbound = "missing"
[[route.rules.rules]]
domain = ["d.example"]
action = "route"
outbound = "out"
[[route.rules.rules]]
type = "logical"

[[route.rules]]
type = "ternary"
mode = "and"
rules = []
domain = ["e.example"]
outbound = "out"
)");
    check_paths(
        problems,
        {"route.final",
         "route.sniff_timeout",
         "route.resolve_strategy",
         "route.rules[0].inbound[1]",
         "route.rules[0].network[1]",
         "route.rules[0].domain[0]",
         "route.rules[0].domain_regex[0]",
         "route.rules[0].ip_cidr[1]",
         "route.rules[0].source_ip_cidr[0]",
         "route.rules[0].port[0]",
         "route.rules[0].port_range[1]",
         "route.rules[0].port_range[2]",
         "route.rules[0].port_range[3]",
         "route.rules[0].source_port_range[0]",
         "route.rules[0].protocol[1]",
         "route.rules[0].user[0]",
         "route.rules[0].account_id[1]",
         "route.rules[0].device_id[0]",
         "route.rules[1].outbound",
         "route.rules[2].outbound",
         "route.rules[3].action",
         "route.rules[3].domain",
         "route.rules[3].account_id",
         "route.rules[3].device_id",
         "route.rules[4]",
         "route.rules[5].mode",
         "route.rules[5].domain",
         "route.rules[5].account_id",
         "route.rules[5].device_id",
         "route.rules[5].outbound",
         "route.rules[5].rules[0].action",
         "route.rules[5].rules[0].outbound",
         "route.rules[5].rules[1].mode",
         "route.rules[5].rules[1].rules",
         "route.rules[6].type"}
    );
    CHECK_FALSE(has_problem(problems, "route.rules[6].mode")); // an unknown type is reported alone
    CHECK_FALSE(has_problem(problems, "route.rules[0].domain_regex[1]"));
    CHECK_FALSE(has_problem(problems, "route.rules[0].port[1]"));
    CHECK_FALSE(has_problem(problems, "route.rules[0].port_range[0]"));
    CHECK_FALSE(has_problem(problems, "route.rules[0].outbound"));
}

TEST_CASE("DNS servers and rules are validated with their paths")
{
    const auto problems = problems_of(R"(
[[outbound]]
tag = "out"
type = "direct"

[dns]
final = "nowhere"
strategy = "both"
cache = { enabled = true, size = 0 }

[[dns.servers]]
tag = "doh"
address = "https://dns.example/dns-query"

[[dns.servers]]
tag = "doh"
address = "gopher://1.1.1.1"
detour = "missing"
strategy = "ipv4_first"

[[dns.servers]]
tag = "a"
address = "tls://dns-a.example"
address_resolver = "b"

[[dns.servers]]
tag = "b"
address = "quic://dns-b.example"
address_resolver = "a"

[[dns.servers]]
tag = "self"
address = "tcp://dns.example"
address_resolver = "self"

[[dns.servers]]
tag = "path"
address = "udp://1.1.1.1/dns-query"

[[dns.servers]]
tag = "boot"
address = "tls://dns.example"
bootstrap = ["192.0.2.1", "dns.example"]

[[dns.servers]]
tag = "numeric"
address = "tls://192.0.2.1"
bootstrap = ["192.0.2.1"]

[[dns.rules]]
domain_suffix = ["example.com"]
server = "ghost"

[[dns.rules]]
server = "a"

[[dns.rules]]
domain_regex = ["[unclosed"] # an inverted range like [z-a] is accepted by some libc++ versions
action = "reject"
server = "a"

[[dns.rules]]
domain = ["x.example"]
action = "forward"
)");
    check_paths(
        problems,
        {"dns.final",
         "dns.strategy",
         "dns.cache.size",
         "dns.servers[0].bootstrap",
         "dns.servers[1].tag",
         "dns.servers[1].address",
         "dns.servers[1].detour",
         "dns.servers[1].strategy",
         "dns.servers[4].address_resolver",
         "dns.servers[5].address",
         "dns.servers[6].bootstrap[1]",
         "dns.servers[7].bootstrap",
         "dns.rules[0].server",
         "dns.rules[1]",
         "dns.rules[2].domain_regex[0]",
         "dns.rules[2].server",
         "dns.rules[3].action"}
    );
    const auto cycles = std::ranges::count_if(
        problems,
        [](const problem& p) { return p.message.starts_with("address resolvers form a cycle"); }
    );
    CHECK_MESSAGE(cycles == 1, listing(problems));
}

TEST_CASE("DNS detours accept encrypted endpoints and reject unsupported paths")
{
    CHECK(problems_of(R"(
[[dns.servers]]
tag = "tls"
address = "tls://dns.example"
bootstrap = ["192.0.2.1"]
detour = "direct"
[[dns.servers]]
tag = "https"
address = "https://[::1]/dns-query"
detour = "direct"
[[dns.servers]]
tag = "quic"
address = "quic://127.0.0.1"
detour = "direct"
)")
              .empty());
    const auto problems = problems_of(R"(
[[dns.servers]]
tag = "local"
address = "local"
detour = "direct"
[[dns.servers]]
tag = "h3"
address = "h3://[::1]/dns-query"
detour = "direct"
[[dns.servers]]
tag = "doh"
address = "https://dns.example/dns-query"
address_resolver = "local"
detour = "direct"
)");
    check_paths(problems, {"dns.servers[0].detour", "dns.servers[1].detour", "dns.servers[2].bootstrap"});
}

TEST_CASE("DNS server addresses")
{
    auto local = parse_dns_address("local");
    REQUIRE(local);
    CHECK(local->scheme == dns_scheme::local);

    auto bare = parse_dns_address("1.1.1.1");
    REQUIRE(bare);
    CHECK(bare->scheme == dns_scheme::udp);
    CHECK(bare->host == "1.1.1.1");
    CHECK(bare->port == 53);
    CHECK_FALSE(bare->is_domain);

    auto v6 = parse_dns_address("tcp://[2606:4700::1111]:5353");
    REQUIRE(v6);
    CHECK(v6->scheme == dns_scheme::tcp);
    CHECK(v6->host == "2606:4700::1111");
    CHECK(v6->port == 5353);

    auto dot = parse_dns_address("tls://dns.google");
    REQUIRE(dot);
    CHECK(dot->scheme == dns_scheme::tls);
    CHECK(dot->port == 853);
    CHECK(dot->is_domain);

    auto doh = parse_dns_address("https://1.1.1.1");
    REQUIRE(doh);
    CHECK(doh->path == "/dns-query");
    CHECK(doh->port == 443);
    auto doh_path = parse_dns_address("h3://dns.example:8443/resolve?ct");
    REQUIRE(doh_path);
    CHECK(doh_path->scheme == dns_scheme::h3);
    CHECK(doh_path->port == 8443);
    CHECK(doh_path->path == "/resolve?ct");

    auto doq = parse_dns_address("quic://dns.adguard.com");
    REQUIRE(doq);
    CHECK(doq->port == 853);

    CHECK_FALSE(parse_dns_address(""));
    CHECK_FALSE(parse_dns_address("dhcp://auto"));
    CHECK_FALSE(parse_dns_address("udp://"));
    CHECK_FALSE(parse_dns_address("tls://1.1.1.1/path"));
}

TEST_CASE("port ranges and proxy servers")
{
    auto both = parse_port_range("1000:2000");
    REQUIRE(both);
    CHECK(both->first == 1000);
    CHECK(both->last == 2000);
    auto open_start = parse_port_range(":3000");
    REQUIRE(open_start);
    CHECK(open_start->first == 1);
    auto open_end = parse_port_range("4000:");
    REQUIRE(open_end);
    CHECK(open_end->last == 65535);
    CHECK(parse_port_range("80:80"));
    for (auto bad : {"", ":", "80", "0:10", "10:5", "1:65536", "a:b", "1:2:3", " 1:2"})
    {
        CHECK_FALSE_MESSAGE(parse_port_range(bad), bad);
    }

    auto joined = parse_server("proxy.example:1080", std::nullopt);
    REQUIRE(joined);
    CHECK(joined->host == "proxy.example");
    CHECK(joined->port == 1080);
    CHECK(joined->is_domain);
    auto split = parse_server("2001:db8::1", 8080);
    REQUIRE(split);
    CHECK(split->host == "2001:db8::1");
    CHECK(split->port == 8080);
    CHECK_FALSE(split->is_domain);
    CHECK_FALSE(parse_server("proxy.example", std::nullopt));
    CHECK_FALSE(parse_server("proxy.example:1080", 1080));
    CHECK_FALSE(parse_server("proxy.example", 0));
    CHECK_FALSE(parse_server("", 1080));
}

TEST_CASE("route tables validate references, reachability, actions and logical boundaries")
{
    const std::string root = R"(
[[route.rules]]
account_id = ["team"]
lookup = "lan"
[[route.rules]]
table = "lan"
ip_cidr = ["10.0.0.0/8"]
)";
    CHECK(problems_of(root + "action = \"reject\"\n").empty());
    check_paths(problems_of(root + "lookup = \"missing\"\n"), {"route.rules"});
    check_paths(problems_of(root + "lookup = \"lan\"\n"), {"route.rules"});
    check_paths(problems_of(root + "lookup = \"lan\"\naction = \"reject\"\n"), {"route.rules[1].lookup"});
    check_paths(problems_of(root + "lookup = \"lan\"\noutbound = \"direct\"\n"), {"route.rules[1].lookup"});
    check_paths(
        problems_of(root + R"(
lookup = "service"
[[route.rules]]
table = "service"
port = [80]
lookup = "lan"
)"),
        {"route.rules"}
    );
    check_paths(
        problems_of(root + R"(
action = "reject"
[[route.rules]]
table = "orphan"
port = [80]
action = "reject"
)"),
        {"route.rules"}
    );
    check_paths(
        problems_of(R"(
[[route.rules]]
type = "logical"
mode = "or"
action = "reject"
[[route.rules.rules]]
port = [80]
lookup = "lan"
)"),
        {"route.rules[0].rules[0]"}
    );
}

TEST_CASE("VPN outbounds require an explicit interface and reject proxy credentials")
{
    for (const auto* name : {"wireguard", "ipsec"})
    {
        const auto base = std::string("[[outbound]]\ntag = \"private\"\ntype = \"") + name + "\"\n";
        CHECK(problems_of(base + "bind_interface = \"private0\"\n").empty());
        for (const auto* extra : {"", "bind_interface = \"none\"\n", "bind_interface = \"auto\"\n"})
        {
            check_paths(problems_of(base + extra), {"outbound[0].bind_interface"});
        }
        check_paths(problems_of(base + "bind_interface = \"private0\"\npassword = \"no\"\n"), {"outbound[0].password"});
    }
}
