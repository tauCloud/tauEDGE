// edge/node as a local proxy: the configuration mapped onto the router, the DNS client and the inbounds; node::check
// locating what the constructors reject; every example configuration; and a running node over loopback (mixed
// inbound with SOCKS5 and HTTP clients, direct and block outbounds, a socks outbound to PACE's SOCKS5 server, DNS
// through the DNS client and a fake server, reloads).
#include <pace/net.hpp>
#include <pace/proxy.hpp>
#include <pace/runtime.hpp>
#include "fakes.hpp"
#include "outbound_test_support.hpp"
#include "route_fakes.hpp"

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <format>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <doctest/doctest.h>
#include <edge/config/config.hpp>
#include <edge/core/outbound/http.hpp>
#include <edge/core/outbound/selector.hpp>
#include <edge/core/outbound/socks.hpp>
#include <edge/node/build.hpp>
#include <edge/node/node.hpp>
#include <edge/node/pipeline.hpp>

using namespace std::chrono_literals;
using namespace tau::edge::testing;
namespace config = tau::edge::config;
namespace node = tau::edge::node;
namespace route = tau::edge::route;
using tau::edge::http_options;
using tau::edge::http_outbound;
using tau::edge::socks_options;
using tau::edge::socks_outbound;

namespace
{
std::shared_ptr<const config::edge_config> parse_valid(std::string_view toml)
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

bool has_problem(const std::vector<config::problem>& problems, std::string_view path)
{
    return std::ranges::any_of(problems, [&](const config::problem& p) { return p.path == path; });
}

std::vector<config::problem> problems_of(std::string_view toml)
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
    return problems;
}

route::match_context domain_context(std::string_view domain, std::uint16_t port = 80)
{
    return route::match_context{.inbound_tag = "mixed-in", .domain = domain, .destination_port = port};
}

/// Runs `node` while `body()` runs (within 30 s), then stops it. `ready` names an inbound whose listener marks the
/// start. edge_node::run() wants a runtime only for the TUN client, which these tests do not create.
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

std::unique_ptr<socks_outbound> socks_client(std::uint16_t port, std::string username = {})
{
    const auto password = username.empty() ? "" : "test";
    return std::make_unique<socks_outbound>(
        "client",
        socks_options{.server = {"127.0.0.1", port}, .username = std::move(username), .password = password}
    );
}

std::unique_ptr<http_outbound> http_client(std::uint16_t port)
{
    return std::make_unique<http_outbound>("client", http_options{.server = {"127.0.0.1", port}});
}

std::uint16_t port_of(const node::edge_node& running, std::string_view tag)
{
    const auto endpoint = running.listening(tag);
    REQUIRE(endpoint);
    return endpoint->port;
}
} // namespace

TEST_CASE("node: the configuration maps exactly onto the router, the DNS client and the inbounds")
{
    const auto configuration = parse_valid(R"(
[node]
id = "mapping"
roles = ["client"]

[[inbound]]
tag = "mixed-in"
type = "mixed"
listen = "127.0.0.1:0"
udp = false
handshake_timeout = "5s"
sniff = true

[[inbound.users]]
username = "me"
password = "secret"

[[inbound]]
tag = "socks-in"
type = "socks"
listen = "127.0.0.1:1080"

[[outbound]]
tag = "out"
type = "direct"
connect_timeout = "3s"

[[outbound]]
tag = "block"
type = "block"

[[outbound]]
tag = "auto"
type = "urltest"
outbounds = ["out", "block"]

[[outbound]]
tag = "upstream"
type = "socks"
server = "192.0.2.1:1080"

[route]
resolve_strategy = "ipv4_only"
sniff_timeout = "1s"

[[route.rules]]
domain_suffix = [".example.com", "example.net"]
network = ["tcp"]
outbound = "block"

[[route.rules]]
type = "logical"
mode = "or"
action = "reject"

[[route.rules.rules]]
port = [443]

[[route.rules.rules]]
protocol = ["quic"]

[[route.rules]]
protocol = ["dns"]
action = "hijack-dns"

[dns]
final = "plain"
strategy = "ipv6_only"

[dns.cache]
enabled = true
size = 10

[[dns.servers]]
tag = "plain"
address = "udp://127.0.0.1:5353"
strategy = "prefer_ipv6"

[[dns.servers]]
tag = "tcp"
address = "tcp://127.0.0.1:5353"
detour = "out"

[[dns.rules]]
domain_suffix = ["blocked.test"]
action = "reject"

[[dns.rules]]
domain = ["tcp.test"]
server = "tcp"
)");

    const auto routing = node::make_router_options(*configuration);
    REQUIRE(routing.rules.size() == 3);
    CHECK(routing.rules[0].condition.domain_suffix == std::vector<std::string>{".example.com", "example.net"});
    CHECK(routing.rules[0].condition.network == std::vector{tau::edge::network::tcp});
    CHECK(routing.rules[0].action.type == route::action_type::route);
    CHECK(routing.rules[0].action.outbound == "block");
    REQUIRE(routing.rules[1].condition.logical);
    CHECK(*routing.rules[1].condition.logical == route::logical_mode::any);
    REQUIRE(routing.rules[1].condition.rules.size() == 2);
    CHECK(routing.rules[1].condition.rules[0].port == std::vector<std::uint16_t>{443});
    CHECK(routing.rules[1].condition.rules[1].protocol == std::vector<std::string>{"quic"});
    CHECK(routing.rules[1].action.type == route::action_type::reject);
    CHECK(routing.rules[2].action.type == route::action_type::hijack_dns);
    CHECK(routing.final_outbound == "out"); // the first outbound
    CHECK(routing.resolve_destination);
    CHECK(routing.resolve_strategy == tau::edge::query_strategy::ipv4_only);
    CHECK_FALSE(routing.sniff.enabled);
    CHECK(routing.sniff.timeout == 1s);
    CHECK(routing.inbound_sniff.at("mixed-in").enabled);
    CHECK(routing.inbound_sniff.at("mixed-in").timeout == 1s);
    CHECK_FALSE(routing.inbound_sniff.at("socks-in").enabled);

    const auto inbound = node::make_proxy_inbound_options(configuration->inbound[0]);
    CHECK(inbound.tag == "mixed-in");
    CHECK(inbound.listen.address == "127.0.0.1");
    CHECK(inbound.listen.port == 0);
    REQUIRE(inbound.users.size() == 1);
    CHECK(inbound.users[0].username == "me");
    CHECK_FALSE(inbound.udp);
    CHECK(inbound.handshake_timeout == 5s);
    const auto defaults = node::make_proxy_inbound_options(configuration->inbound[1]);
    CHECK(defaults.udp);
    CHECK(defaults.handshake_timeout == 10s);

    const auto urltest = node::make_urltest_options((*configuration->outbound)[2]);
    CHECK(urltest.url == "https://www.gstatic.com/generate_204");
    CHECK(urltest.interval == 3min);
    CHECK(urltest.tolerance == 50ms);

    node::pipeline built(configuration);
    CHECK(built.direct().tag() == "out");
    CHECK(built.direct().options().connect_timeout == 3s);
    CHECK(built.outbounds().size() == 4);
    auto* upstream = dynamic_cast<socks_outbound*>(built.outbounds().find("upstream"));
    REQUIRE(upstream);
    CHECK(&upstream->detour() == &built.direct()); // the node's direct outbound is the default detour

    // Matching through the built router: ".example.com" covers subdomains only, "example.net" the name too.
    CHECK(built.router().match(domain_context("a.example.com")).outbound == "block");
    CHECK(built.router().match(domain_context("example.com")).outbound == "out");
    CHECK(built.router().match(domain_context("example.net")).outbound == "block");
    CHECK(built.router().match(domain_context("example.org", 443)).action == route::action_type::reject);

    const auto dns = node::make_dns_options(
        *configuration,
        [&](std::string_view tag) { return built.outbounds().find(tag); },
        &built.direct()
    );
    REQUIRE(dns);
    REQUIRE(dns->servers.size() == 2);
    CHECK(dns->servers[0].address == "udp://127.0.0.1:5353");
    CHECK(dns->servers[0].strategy == tau::edge::query_strategy::prefer_ipv6);
    CHECK(dns->servers[0].detour == nullptr);
    CHECK(dns->servers[1].detour == built.outbounds().find("out"));
    REQUIRE(dns->rules.size() == 2);
    CHECK(dns->rules[0].reject);
    CHECK(dns->rules[1].server == "tcp");
    CHECK(dns->final_server == "plain");
    CHECK(dns->strategy == tau::edge::query_strategy::ipv6_only);
    CHECK(dns->cache_capacity == 10);
    CHECK_FALSE(dns->disable_cache);
    CHECK(dns->default_detour == &built.direct());
    REQUIRE(built.dns());
    CHECK(built.dns()->server_for("a.blocked.test", 1).empty());
    CHECK(built.dns()->server_for("tcp.test", 1) == "tcp");
    CHECK(built.dns()->server_for("other.test", 1) == "plain");
    CHECK(built.direct().name_resolver() == built.dns());
}

TEST_CASE("node: SOCKS and HTTP socket overrides are local to their default detours")
{
    const auto configuration = parse_valid(R"(
[node]
id = "bindings"
roles = ["client"]
[[outbound]]
tag = "direct"
type = "socks"
server = "127.0.0.1:1080"
bind_interface = "auto"
[[outbound]]
tag = "web"
type = "http"
server = "127.0.0.1:8080"
bind_interface = "none"
)");
    node::pipeline built(configuration, {.default_interface = 17});
    auto& socks = dynamic_cast<socks_outbound&>(built.outbounds().at("direct"));
    auto& web = dynamic_cast<http_outbound&>(built.outbounds().at("web"));
    auto& dialer = dynamic_cast<tau::edge::direct_outbound&>(socks.detour());
    CHECK(&dialer != &built.direct());
    CHECK(dialer.egress()->interface_index == 17);
    built.set_default_interface(23);
    CHECK(dialer.egress()->interface_index == 23);
    CHECK_FALSE(built.direct().egress()->interface_index);
    CHECK_FALSE(dynamic_cast<tau::edge::direct_outbound&>(web.detour()).egress()->interface_index);
}

TEST_CASE("node: check locates what the pipeline would reject")
{
    const auto unavailable = problems_of(R"(
[node]
id = "planned"
roles = ["server"]
[[inbound]]
tag = "wg"
type = "wireguard"
listen = "127.0.0.1:51820/udp"
)");
    CHECK(has_problem(unavailable, "inbound[0].type"));

    auto problems = problems_of(R"(
[node]
id = "bad"
roles = ["client"]

[[inbound]]
tag = "mixed-in"
type = "mixed"
listen = "127.0.0.1:0"

[[inbound.users]]
username = "a:b"
password = "secret"

[[outbound]]
tag = "proxy"
type = "socks"
server = "192.0.2.1:1080"

[[outbound]]
tag = "pinned"
type = "direct"
bind_interface = "no-such-interface0"

[[route.rules]]
protocol = ["ssh"]
outbound = "proxy"

[[dns.servers]]
tag = "named"
address = "tls://dns.example"
address_resolver = "plain"

[[dns.servers]]
tag = "plain"
address = "udp://192.0.2.53"

[[dns.servers]]
tag = "doh-via-proxy"
address = "https://192.0.2.53/dns-query"
detour = "proxy"

[[dns.servers]]
tag = "h3"
address = "h3://192.0.2.53/dns-query"
)");
    CHECK(has_problem(problems, "inbound[0].users[0].username"));
    CHECK(has_problem(problems, "route.rules[0].protocol[0]"));
    CHECK(has_problem(problems, "dns.servers[0].address_resolver"));
    CHECK_FALSE(has_problem(problems, "dns.servers[2]")); // PACE 1.1 supports DoH over the proxy detour.
    CHECK(has_problem(problems, "dns.servers[3]"));
    CHECK_FALSE(has_problem(problems, "dns.servers[1]"));
    CHECK_FALSE(has_problem(problems, "outbound[1]")); // interfaces are the running node's business

    problems = problems_of(R"(
[node]
id = "no-dns"
roles = ["client"]

[route]
resolve_strategy = "prefer_ipv4"

[[route.rules]]
protocol = ["dns"]
action = "hijack-dns"
)");
    CHECK(has_problem(problems, "route.resolve_strategy"));
    CHECK(has_problem(problems, "route.rules[0].action"));

    // With a TUN inbound a DoH server named by domain would be resolved through the device.
    const std::string tun = R"(
[node]
id = "tun"
roles = ["client"]

[[inbound]]
tag = "tun-in"
type = "tun"
address = ["172.19.0.1/30"]

[[dns.servers]]
tag = "doh"
address = "https://dns.example/dns-query"
)";
    problems =
        problems_of(tun + "address_resolver = \"plain\"\n\n[[dns.servers]]\ntag = \"plain\"\naddress = \"1.1.1.1\"\n");
    CHECK(has_problem(problems, "dns.servers[0].bootstrap"));
    problems = problems_of(tun + "bootstrap = [\"192.0.2.1\"]\n");
    CHECK_FALSE(has_problem(problems, "dns.servers[0].bootstrap"));
    CHECK_FALSE(has_problem(problems, "dns.servers[0]"));
}

TEST_CASE("node: every example configuration is valid")
{
    const auto examples = std::filesystem::path(TAUEDGE_TEST_DATA) / ".." / ".." / ".." / "examples";
    int checked = 0;
    for (const auto& entry : std::filesystem::directory_iterator(examples))
    {
        if (entry.path().extension() != ".toml")
        {
            continue;
        }
        INFO(entry.path().string());
        const auto loaded = config::load(entry.path(), node::check);
#ifndef TAU_WITH_PORT
        const auto name = entry.path().filename().string();
        if (name.starts_with("frp-") || name.starts_with("tunnel-"))
        {
            REQUIRE_FALSE(loaded);
            CHECK(
                std::ranges::any_of(
                    loaded.error(),
                    [](const auto& error) { return error.path == "tunnel" && error.message.contains("tauPORT"); }
                )
            );
            continue;
        }
#endif
        if (!loaded)
        {
            for (const auto& problem : loaded.error())
            {
                MESSAGE(problem.file << ": " << problem.path << ": " << problem.message);
            }
        }
        CHECK(loaded);
        ++checked;
    }
    CHECK(checked >= 3);
}

TEST_CASE("node: a local proxy over loopback (SOCKS5, HTTP, block, a socks chain, DNS)")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            const auto echo = start_tcp_echo(io);
            const auto chained_echo = start_tcp_echo(io);
            socks_counter upstream_requests;
            const auto upstream = start_socks(io, upstream_requests);
            fake_dns_server names(io, {{"echo.test", dns_entry{.v4 = {"127.0.0.1"}}}});

            const auto configuration = parse_valid(
                std::format(
                    R"(
[node]
id = "proxy"
roles = ["client"]

[log]
level = "debug"

[[inbound]]
tag = "mixed-in"
type = "mixed"
listen = "127.0.0.1:0"

[[outbound]]
tag = "direct"
type = "direct"

[[outbound]]
tag = "block"
type = "block"

[[outbound]]
tag = "upstream"
type = "socks"
server = "127.0.0.1:{}"

[[route.rules]]
domain_suffix = ["blocked.test"]
outbound = "block"

[[route.rules]]
port = [{}]
outbound = "upstream"

[[dns.servers]]
tag = "fake"
address = "{}"
)",
                    upstream,
                    chained_echo,
                    names.address()
                )
            );
            auto created = node::edge_node::create(configuration, {.tun = false});
            REQUIRE_MESSAGE(created, (created ? "" : created.error()));
            auto& running = **created;

            co_await with_node(
                running,
                "mixed-in",
                [&]() -> pace::task<void>
                {
                    const auto port = port_of(running, "mixed-in");
                    auto socks = socks_client(port);
                    auto http = http_client(port);

                    // SOCKS5 to an address, then to a name the node resolves through its DNS client.
                    auto connection = co_await socks->connect(tcp_session("127.0.0.1", echo));
                    CHECK(co_await round_trip(*connection, "socks5 by address") == "socks5 by address");
                    connection = co_await socks->connect(tcp_session("echo.test", echo));
                    CHECK(co_await round_trip(*connection, "socks5h by name") == "socks5h by name");
                    CHECK(std::ranges::find(names.log().names, "echo.test") != names.log().names.end());

                    // HTTP CONNECT on the same port.
                    connection = co_await http->connect(tcp_session("echo.test", echo));
                    CHECK(co_await round_trip(*connection, "http connect") == "http connect");

                    // A rule sends the name to block: the tunnel closes without reaching anything.
                    connection = co_await socks->connect(tcp_session("www.blocked.test", echo));
                    CHECK(co_await failure_of(round_trip(*connection, "dropped")));

                    // A rule sends the port to a socks outbound: PACE's SOCKS5 server relays it.
                    connection = co_await socks->connect(tcp_session("127.0.0.1", chained_echo));
                    CHECK(co_await round_trip(*connection, "chained") == "chained");
                    CHECK(upstream_requests.requests->load() == 1);
                }
            );
        }
    );
}

namespace
{
/// A node configuration for the reload test: `inbounds` and `rules` are TOML text.
std::string reload_config(std::string_view inbounds, std::string_view rules)
{
    return std::format(
        R"(
[node]
id = "reload"
roles = ["client"]

{}

[[outbound]]
tag = "direct"
type = "direct"

[[outbound]]
tag = "block"
type = "block"

[[outbound]]
tag = "pick"
type = "selector"
outbounds = ["direct", "block"]

{}
)",
        inbounds,
        rules
    );
}

constexpr std::string_view inbound_a = R"(
[[inbound]]
tag = "a"
type = "mixed"
listen = "127.0.0.1:0"
)";
constexpr std::string_view inbound_a_sniffing = R"(
[[inbound]]
tag = "a"
type = "mixed"
listen = "127.0.0.1:0"
sniff = true
)";
constexpr std::string_view inbound_b = R"(
[[inbound]]
tag = "b"
type = "socks"
listen = "127.0.0.1:0"
)";
constexpr std::string_view inbound_c = R"(
[[inbound]]
tag = "c"
type = "http"
listen = "127.0.0.1:0"
)";
} // namespace

TEST_CASE("node: reloads start, stop and keep listeners; new sessions follow the new rules")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            const auto echo = start_tcp_echo(io);
            const auto other_echo = start_tcp_echo(io);
            auto created = node::edge_node::create(
                parse_valid(reload_config(std::string(inbound_a) + std::string(inbound_b), "")),
                {.tun = false}
            );
            REQUIRE_MESSAGE(created, (created ? "" : created.error()));
            auto& running = **created;

            co_await with_node(
                running,
                "a",
                [&]() -> pace::task<void>
                {
                    while (!running.listening("b"))
                    {
                        co_await pace::yield();
                    }
                    const auto port_a = port_of(running, "a");
                    const auto port_b = port_of(running, "b");
                    auto via_a = socks_client(port_a);
                    auto existing = co_await via_a->connect(tcp_session("127.0.0.1", echo));
                    CHECK(co_await round_trip(*existing, "before") == "before");
                    auto* pick =
                        dynamic_cast<tau::edge::selector_outbound*>(running.current()->outbounds().find("pick"));
                    REQUIRE(pick);
                    CHECK(pick->select("block"));

                    auto invalid = std::make_shared<config::edge_config>(running.current()->configuration());
                    invalid->inbound[1].listen = "localhost:1234";
                    const auto rejected = co_await running.apply(invalid);
                    CHECK_FALSE(rejected.applied);
                    CHECK(rejected.error.starts_with("inbound[1].listen"));
                    CHECK(port_of(running, "b") == port_b);

                    // An occupied replacement port must leave both the old listener and the generation intact.
                    auto conflict = std::make_shared<config::edge_config>(running.current()->configuration());
                    conflict->inbound[1].listen = std::format("127.0.0.1:{}", echo);
                    const auto failed = co_await running.apply(conflict);
                    CHECK_FALSE(failed.applied);
                    CHECK_FALSE(failed.error.empty());
                    CHECK(failed.restarted.empty());
                    CHECK(running.generation() == 1);
                    CHECK(port_of(running, "b") == port_b);

                    // Two replacements competing for b's old port fail only after b stops. Restore that port.
                    auto duplicate = std::make_shared<config::edge_config>(*conflict);
                    duplicate->inbound[1].listen = std::format("127.0.0.1:{}", port_b);
                    auto extra = duplicate->inbound[1];
                    extra.tag = "extra";
                    duplicate->inbound.push_back(extra);
                    const auto rolled_back = co_await running.apply(duplicate);
                    CHECK_FALSE(rolled_back.applied);
                    CHECK(running.generation() == 1);
                    CHECK_FALSE(running.listening("extra"));
                    CHECK(port_of(running, "b") == port_b);

                    // b goes, c comes, a stays; the echo port is now blocked.
                    const auto blocking = std::format("[[route.rules]]\nport = [{}]\noutbound = \"block\"\n", echo);
                    auto result = co_await running.apply(
                        parse_valid(reload_config(std::string(inbound_a) + std::string(inbound_c), blocking))
                    );
                    CHECK(result.applied);
                    CHECK(result.started == std::vector<std::string>{"c"});
                    CHECK(result.stopped == std::vector<std::string>{"b"});
                    CHECK(result.restarted.empty());
                    CHECK(running.generation() == 2);
                    CHECK_FALSE(running.listening("b"));
                    REQUIRE(running.listening("c"));
                    CHECK(port_of(running, "a") == port_a);

                    // The session that started before keeps its generation and keeps working.
                    CHECK(co_await round_trip(*existing, "after") == "after");
                    // New sessions follow the new rule.
                    auto fresh = co_await via_a->connect(tcp_session("127.0.0.1", echo));
                    CHECK(co_await failure_of(round_trip(*fresh, "blocked now")));
                    auto via_c = http_client(port_of(running, "c"));
                    fresh = co_await via_c->connect(tcp_session("127.0.0.1", other_echo));
                    CHECK(co_await round_trip(*fresh, "through c") == "through c");
                    // b's port is closed.
                    CHECK(co_await failure_of(socks_client(port_b)->connect(tcp_session("127.0.0.1", other_echo))));
                    // The unchanged selector kept its choice.
                    pick = dynamic_cast<tau::edge::selector_outbound*>(running.current()->outbounds().find("pick"));
                    REQUIRE(pick);
                    CHECK(pick->selected_tag() == "block");

                    // Only sniffing changes on a: the listener stays.
                    result = co_await running.apply(
                        parse_valid(reload_config(std::string(inbound_a_sniffing) + std::string(inbound_c), blocking))
                    );
                    CHECK(result.applied);
                    CHECK(result.restarted.empty());
                    CHECK(port_of(running, "a") == port_a);

                    // A generation that cannot be built changes nothing.
                    auto broken = parse_valid(reload_config(std::string(inbound_a_sniffing), blocking));
                    auto edited = std::make_shared<config::edge_config>(*broken);
                    (*edited->outbound)[0].bind_interface = "no-such-interface0";
                    result = co_await running.apply(edited);
                    CHECK_FALSE(result.applied);
                    CHECK(running.generation() == 3);
                    CHECK(running.listening("c"));
                }
            );
        }
    );
}

TEST_CASE("node: a named user shares a live session cap across reloads and blocking interrupts only that user")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            const auto echo = start_tcp_echo(io);
            auto initial = parse_valid(R"(
[node]
id = "account-test"
services = ["proxy"]
[[inbound]]
tag = "local"
type = "socks"
listen = "127.0.0.1:0"
users = [
  {username = "alice", password = "test", max_sessions = 1},
  {username = "bob", password = "test"}
]
)");
            auto created = node::edge_node::create(initial, {.tun = false});
            REQUIRE(created);
            auto& running = **created;
            co_await with_node(
                running,
                "local",
                [&]() -> pace::task<void>
                {
                    const auto port = port_of(running, "local");
                    auto alice = socks_client(port, "alice");
                    auto bob = socks_client(port, "bob");
                    auto first = co_await alice->connect(tcp_session("127.0.0.1", echo));
                    CHECK(co_await round_trip(*first, "hello") == "hello");
                    auto other = co_await bob->connect(tcp_session("127.0.0.1", echo));
                    CHECK(co_await round_trip(*other, "other") == "other");
                    auto extra = co_await alice->connect(tcp_session("127.0.0.1", echo));
                    CHECK(co_await failure_of(round_trip(*extra, "blocked by cap")));
                    const auto totals = running.sessions().totals("local", "alice");
                    CHECK(totals.active == 1);
                    CHECK(totals.sessions == 1);
                    CHECK(totals.uplink_bytes == 5);
                    CHECK(totals.downlink_bytes == 5);

                    auto blocked = std::make_shared<config::edge_config>(*initial);
                    blocked->inbound.front().users->front().blocked = true;
                    const auto result = co_await running.apply(blocked);
                    REQUIRE_MESSAGE(result.applied, result.error);
                    CHECK(result.restarted.empty());
                    CHECK(port_of(running, "local") == port);
                    CHECK(co_await failure_of(round_trip(*first, "cancelled")));
                    extra = co_await alice->connect(tcp_session("127.0.0.1", echo));
                    CHECK(co_await failure_of(round_trip(*extra, "blocked")));
                    CHECK(co_await round_trip(*other, "still open") == "still open");

                    const auto unblocked = co_await running.apply(initial);
                    REQUIRE(unblocked.applied);
                    extra = co_await alice->connect(tcp_session("127.0.0.1", echo));
                    CHECK(co_await round_trip(*extra, "back") == "back");
                    CHECK(running.sessions().totals("local", "alice").sessions == 2);
                }
            );
        }
    );
}

TEST_CASE("node: SOCKS routes use server-mapped accounts and devices across rate and identity changes")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            const auto echo = start_tcp_echo(io);
            const auto initial = parse_valid(R"(
[node]
id = "identity-test"
services = ["proxy"]
[[inbound]]
tag = "local"
type = "socks"
listen = "127.0.0.1:0"
users = [
  {username = "alice", password = "test", account_id = "team", device_id = "laptop"},
  {username = "bob", password = "test", account_id = "other", device_id = "laptop"},
  {username = "carol", password = "test", account_id = "team", device_id = "phone"},
  {username = "team", password = "test"}
]
[[outbound]]
tag = "allow"
type = "direct"
[[outbound]]
tag = "deny"
type = "block"
[route]
final = "deny"
[[route.rules]]
account_id = ["team"]
device_id = ["laptop"]
outbound = "allow"
)");
            auto created = node::edge_node::create(initial, {.tun = false});
            REQUIRE(created);
            auto& running = **created;
            co_await with_node(
                running,
                "local",
                [&]() -> pace::task<void>
                {
                    const auto port = port_of(running, "local");
                    const auto destination = tcp_session("127.0.0.1", echo);
                    auto existing = co_await socks_client(port, "alice")->connect(destination);
                    CHECK(co_await round_trip(*existing, "allowed") == "allowed");
                    const auto active = running.sessions().active();
                    REQUIRE(active.size() == 1);
                    CHECK(active.front().meta.user == "alice");
                    CHECK(active.front().meta.account_id == "team");
                    CHECK(active.front().meta.device_id == "laptop");
                    for (const auto* name : {"bob", "carol", "team"})
                    {
                        CAPTURE(name);
                        auto denied = co_await socks_client(port, name)->connect(destination);
                        CHECK(co_await failure_of(round_trip(*denied, "denied")));
                    }

                    auto limited = std::make_shared<config::edge_config>(*initial);
                    auto& alice = limited->inbound.front().users->front();
                    alice.uplink_bytes_per_second = 65536;
                    alice.downlink_bytes_per_second = 65536;
                    const auto rates = co_await running.apply(limited);
                    REQUIRE_MESSAGE(rates.applied, rates.error);
                    CHECK(rates.restarted.empty());
                    CHECK(port_of(running, "local") == port);
                    CHECK(co_await round_trip(*existing, "still open") == "still open");

                    auto remapped = std::make_shared<config::edge_config>(*limited);
                    auto& users = *remapped->inbound.front().users;
                    std::swap(users[0].account_id, users[1].account_id);
                    const auto identities = co_await running.apply(remapped);
                    REQUIRE_MESSAGE(identities.applied, identities.error);
                    CHECK(identities.restarted == std::vector<std::string>{"local"});
                    CHECK(co_await failure_of(round_trip(*existing, "revoked")));
                    const auto current = port_of(running, "local");
                    auto denied = co_await socks_client(current, "alice")->connect(destination);
                    CHECK(co_await failure_of(round_trip(*denied, "denied")));
                    auto allowed = co_await socks_client(current, "bob")->connect(destination);
                    CHECK(co_await round_trip(*allowed, "allowed") == "allowed");
                }
            );
        }
    );
}
