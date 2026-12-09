// edge/node: plans from configurations, and the session pipeline end to end without privileges. A memory link
// stands in for the device: a second engine (or raw packets) plays the kernel, the engine under test runs the
// pipeline, and the direct outbound reaches real sockets on 127.0.0.1.
#include <pace/net.hpp>
#include <pace/runtime.hpp>

#include <algorithm>
#include <string>

#include <doctest/doctest.h>
#include <edge/config/config.hpp>
#include <edge/node/node.hpp>
#include <edge/node/pipeline.hpp>
#include <edge/node/tun_client.hpp>
#include <edge/tests/tun_test_support.hpp>
#include <tau/tun/packet.hpp>

using namespace tun_test;
namespace config = tau::edge::config;
namespace node = tau::edge::node;
using tau::tun::ip_prefix;

namespace
{
config::edge_config parse_valid(std::string_view toml)
{
    auto parsed = config::parse(toml);
    REQUIRE_MESSAGE(parsed, (parsed ? "" : parsed.error().front().message));
    const auto problems = config::validate(*parsed);
    for (const auto& problem : problems)
    {
        MESSAGE(problem.path << ": " << problem.message);
    }
    REQUIRE(problems.empty());
    return std::move(*parsed);
}

bool has_route(const std::vector<ip_prefix>& routes, std::string_view text)
{
    const auto wanted = ip_prefix::parse(text);
    REQUIRE(wanted);
    return std::ranges::find(routes, *wanted) != routes.end();
}

bool has_problem(const std::vector<config::problem>& problems, std::string_view path)
{
    return std::ranges::any_of(problems, [&](const config::problem& p) { return p.path == path; });
}

constexpr std::string_view tun_header = R"(
[node]
id = "client"
roles = ["client"]
)";
} // namespace

TEST_CASE("node: plan of a global-mode TUN inbound")
{
    const auto configuration = parse_valid(std::string(tun_header) + R"(
[[inbound]]
tag = "tun-in"
type = "tun"
address = ["172.19.0.1/30", "fdfe:dcba:9876::1/126"]
auto_route = true
route_address = ["198.51.100.0/24"]
route_exclude_address = ["192.168.0.0/16"]
dns_hijack = ["1.1.1.1"]
dns_mode = "global"

[inbound.stack]
max_tcp_connections = 1000
tcp_send_buffer = 65536
)");
    auto plan = node::plan_tun(configuration, 0);
    REQUIRE(plan);
    CHECK(plan->tag == "tun-in");
    CHECK(plan->device.mtu == 9000);
    CHECK(plan->device.addresses.size() == 2);
    CHECK(has_route(plan->device.routes, "0.0.0.0/0"));
    CHECK(has_route(plan->device.routes, "::/0"));
    CHECK(has_route(plan->device.routes, "198.51.100.0/24"));
    CHECK(has_route(plan->device.excluded_routes, "192.168.0.0/16"));
    CHECK(plan->stack.tcp.max_connections == 1000);
    CHECK(plan->stack.tcp.send_buffer == 65536);
    CHECK(plan->stack.mtu == 9000);
    CHECK(plan->workers == 1);
#if defined(__APPLE__)
    CHECK_FALSE(plan->device.dns); // macOS: global DNS by routes and hijack only (PLAN §6.2)
    CHECK_FALSE(plan->notes.empty());
#else
    REQUIRE(plan->device.dns);
    CHECK(plan->device.dns->match_domains.empty());
    REQUIRE(plan->device.dns->servers.size() == 2);
    CHECK(plan->device.dns->servers[0].to_string() == "172.19.0.2");
    CHECK(plan->device.dns->servers[1].to_string() == "fdfe:dcba:9876::2");
#endif
    // The implicit direct outbound follows the default interface.
    CHECK(plan->direct.tag == "direct");
    CHECK(plan->direct.egress == node::egress_mode::follow_default);
    CHECK_FALSE(plan->direct.options.egress.mark);
}

TEST_CASE("node: plan of a TUN inbound with narrow routes and split DNS")
{
    const auto configuration = parse_valid(std::string(tun_header) + R"(
[[inbound]]
tag = "tun-in"
type = "tun"
mtu = 1500
address = ["10.96.0.1/30"]
route_address = ["1.1.1.1/32"]
dns_hijack = ["8.8.8.8"]
dns_mode = "split"
dns_server = ["192.0.2.53"]
dns_match_domains = ["example.com"]
)");
    auto plan = node::plan_tun(configuration, 0);
#if defined(__FreeBSD__)
    REQUIRE_FALSE(plan);
    CHECK(has_problem(plan.error(), "inbound[0].dns_mode"));
#else
    REQUIRE(plan);
    CHECK(plan->device.mtu == 1500);
    CHECK(has_route(plan->device.routes, "1.1.1.1/32"));
    // The resolver address the system is given is routed into the device.
    CHECK(has_route(plan->device.routes, "192.0.2.53/32"));
    CHECK_FALSE(has_route(plan->device.routes, "0.0.0.0/0"));
    REQUIRE(plan->device.dns);
    CHECK(plan->device.dns->match_domains == std::vector<std::string>{"example.com"});
    CHECK(plan->device.dns->servers.front().to_string() == "192.0.2.53");
#endif
}

TEST_CASE("node: desktop checks report what the platform cannot do")
{
    auto configuration = parse_valid(std::string(tun_header) + R"(
[[inbound]]
tag = "tun-in"
type = "tun"
auto_route = true
dns_hijack = ["1.1.1.1"]
dns_mode = "global"
route_exclude_address = ["172.19.0.0/16"]

[inbound.policy_routing]
table = 1000

[[outbound]]
tag = "out"
type = "direct"
routing_mark = 7
)");
    auto problems = node::check(configuration);
    CHECK(has_problem(problems, "inbound[0].address"));
#if defined(__linux__)
    CHECK_FALSE(has_problem(problems, "inbound[0].policy_routing"));
    CHECK_FALSE(has_problem(problems, "outbound[0].routing_mark"));
#else
    CHECK(has_problem(problems, "inbound[0].policy_routing"));
    CHECK(has_problem(problems, "outbound[0].routing_mark"));
#endif

    configuration.inbound[0].address = std::vector<std::string>{"172.19.0.1/30"};
    problems = node::check(configuration);
    CHECK_FALSE(has_problem(problems, "inbound[0].address"));
#if !defined(__APPLE__)
    // The derived resolver 172.19.0.2 would be excluded from the device.
    CHECK(has_problem(problems, "inbound[0].route_exclude_address"));
#endif

    configuration.inbound[0].address = std::vector<std::string>{"172.19.0.1/32"};
    configuration.inbound[0].route_exclude_address.reset();
    problems = node::check(configuration);
#if !defined(__APPLE__)
    CHECK(has_problem(problems, "inbound[0].dns_server")); // nothing after a /32 address
#endif
}

TEST_CASE("node: direct outbound settings")
{
    auto configuration = parse_valid(std::string(tun_header) + R"(
[[inbound]]
tag = "tun-in"
type = "tun"
address = ["172.19.0.1/30"]

[[outbound]]
tag = "out"
type = "direct"
connect_timeout = "3s"
)");
    auto settings = node::make_direct_settings(configuration, node::primary_direct(configuration));
    CHECK(settings.tag == "out");
    CHECK(settings.options.connect_timeout == std::chrono::seconds(3));
    CHECK(settings.egress == node::egress_mode::follow_default);

    // The system's VPN framework keeps sockets out of the tunnel on mobile.
    settings = node::make_direct_settings(configuration, node::primary_direct(configuration), true);
    CHECK(settings.egress == node::egress_mode::none);

    (*configuration.outbound)[0].bind_interface = "none";
    CHECK(node::make_direct_settings(configuration, (*configuration.outbound)[0]).egress == node::egress_mode::none);
    (*configuration.outbound)[0].bind_interface = "en7";
    settings = node::make_direct_settings(configuration, (*configuration.outbound)[0]);
    CHECK(settings.egress == node::egress_mode::fixed);
    CHECK(settings.interface_name == "en7");

    // Policy routing: the fwmark keeps sockets out, so nothing is bound unless asked.
    (*configuration.outbound)[0].bind_interface.reset();
    configuration.inbound[0].policy_routing = config::policy_routing_config{};
    settings = node::make_direct_settings(configuration, (*configuration.outbound)[0]);
    CHECK(settings.options.egress.mark == 0x7461u);
    CHECK(settings.egress == node::egress_mode::none);
    (*configuration.outbound)[0].bind_interface = "auto";
    CHECK(
        node::make_direct_settings(configuration, (*configuration.outbound)[0]).egress
        == node::egress_mode::follow_default
    );
    (*configuration.outbound)[0].routing_mark = 5;
    CHECK(node::make_direct_settings(configuration, (*configuration.outbound)[0]).options.egress.mark == 5u);

    // Without a TUN inbound nothing is bound by default.
    configuration.inbound.clear();
    configuration.outbound.reset();
    settings = node::make_direct_settings(configuration, node::primary_direct(configuration));
    CHECK(settings.tag == "direct");
    CHECK(settings.egress == node::egress_mode::none);
    CHECK(node::check(configuration).empty());
}

namespace
{
/// Echoes TCP connections on 127.0.0.1 and answers UDP DNS queries with the query flagged as a response.
struct local_servers
{
    pace::tcp::listener listener;
    pace::udp::socket dns;

    explicit local_servers(pace::io_context& io)
        : listener(pace::tcp::listen(io, {"127.0.0.1", 0}))
        , dns(pace::udp::bind(io, {"127.0.0.1", 0}))
    {
    }

    pace::task<void> serve_tcp()
    {
        for (;;)
        {
            auto client = co_await listener.accept();
            std::vector<std::byte> buffer(64 * 1024);
            while (const auto count = co_await client.read_some(buffer))
            {
                co_await client.write_all(std::span(buffer).first(count));
            }
            co_await client.shutdown_write();
        }
    }

    pace::task<void> serve_dns()
    {
        for (;;)
        {
            auto packet = co_await dns.receive();
            auto reply = packet.data;
            if (reply.size() >= 4)
            {
                reply[2] |= std::byte{0x80}; // QR
            }
            (void)co_await dns.send(reply, packet.sender);
        }
    }
};

std::vector<std::byte> dns_query(std::uint16_t id)
{
    // Header (ID, RD, one question) and "example.com. IN A".
    std::vector<std::byte> query = {
        static_cast<std::byte>(id >> 8),
        static_cast<std::byte>(id & 0xff),
        std::byte{0x01},
        std::byte{0x00},
        std::byte{0},
        std::byte{1},
        std::byte{0},
        std::byte{0},
        std::byte{0},
        std::byte{0},
        std::byte{0},
        std::byte{0}
    };
    for (std::string_view label : {"example", "com"})
    {
        query.push_back(static_cast<std::byte>(label.size()));
        for (char c : label)
        {
            query.push_back(static_cast<std::byte>(c));
        }
    }
    for (int b : {0, 0, 1, 0, 1})
    {
        query.push_back(static_cast<std::byte>(b));
    }
    return query;
}

struct packet_collector final : tau::edge::tun::packet_sink
{
    std::vector<std::vector<std::byte>> packets;

    void on_packet(std::span<const std::byte> packet) override
    {
        packets.emplace_back(packet.begin(), packet.end());
    }
};
} // namespace

TEST_CASE("node: the pipeline answers DNS sent into the device through the hijack and its upstream")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            local_servers servers(io);
            const auto dns_port = servers.dns.local_endpoint().port;

            config::inbound_config inbound;
            inbound.tag = "tun-in";
            inbound.type = "tun";
            inbound.dns_hijack = std::vector<std::string>{std::format("127.0.0.1:{}", dns_port)};
            config::edge_config configuration;
            configuration.inbound.push_back(inbound);
            node::pipeline sessions(std::make_shared<const config::edge_config>(configuration));
            CHECK(sessions.hijacks_dns());

            tau::edge::tun::memory_link link(io);
            auto stack = tau::edge::tun::default_stack_config();
            stack.seed = 7;
            tau::edge::tun::tun_inbound engine(link.first(), "tun-in", stack, sessions.tun_handler());
            co_await pace::with_task_group(
                [&](pace::task_group& group) -> pace::task<void>
                {
                    (void)group.spawn(servers.serve_dns());
                    (void)group.spawn(engine.run());
                    while (!engine.running())
                    {
                        co_await pace::yield();
                    }
                    co_await pace::with_deadline(
                        pace::deadline::after(30s),
                        [&]() -> pace::task<void>
                        {
                            // DNS to an address that exists nowhere (TEST-NET-1) is answered by the upstream.
                            auto& device = link.second();
                            std::vector<std::byte> packet;
                            tau::tun::build_udp(packet, ep("10.0.0.2", 5300), ep("192.0.2.53", 53), dns_query(0x4242));
                            const std::span<const std::byte> views[] = {packet};
                            REQUIRE(device.write_batch(views) == 1);
                            packet_collector collector;
                            std::optional<std::vector<std::byte>> answer;
                            while (!answer)
                            {
                                co_await device.wait_readable();
                                (void)device.read_batch(collector, 64);
                                for (const auto& raw : collector.packets)
                                {
                                    const auto ip = tau::tun::parse_ip(raw);
                                    if (!ip || ip->protocol != tau::tun::ip_protocol::udp)
                                    {
                                        continue;
                                    }
                                    const auto udp = tau::tun::parse_udp(*ip);
                                    REQUIRE(udp);
                                    CHECK(ip->source.to_string() == "192.0.2.53");
                                    CHECK(udp->source_port == 53);
                                    answer.emplace(udp->payload.begin(), udp->payload.end());
                                }
                                collector.packets.clear();
                            }
                            REQUIRE(answer->size() >= 4);
                            CHECK((*answer)[0] == std::byte{0x42});
                            CHECK((*answer)[1] == std::byte{0x42});
                            CHECK(((*answer)[2] & std::byte{0x80}) == std::byte{0x80});
                        }
                    );
                    engine.stop();
                    group.cancel();
                }
            );
            CHECK(engine.statistics().udp_sessions == 1);
        }
    );
}

TEST_CASE("node: TCP through the engine and the pipeline reaches a real socket")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            local_servers servers(io);
            const auto echo_port = servers.listener.local_endpoint().port;
            node::pipeline sessions(std::make_shared<const config::edge_config>());
            CHECK_FALSE(sessions.hijacks_dns());

            tau::edge::tun::memory_link link(io);
            auto stack = tau::edge::tun::default_stack_config();
            stack.seed = 8;
            tau::edge::tun::tun_inbound engine(link.first(), "tun-in", stack, sessions.tun_handler());
            tau::tun::stack_config kernel_stack;
            kernel_stack.mtu = 9000;
            kernel_stack.seed = 9;
            refusing_handler refuse;
            tau::edge::tun::tun_inbound kernel(link.second(), "kernel", kernel_stack, refuse);
            co_await pace::with_task_group(
                [&](pace::task_group& group) -> pace::task<void>
                {
                    (void)group.spawn(servers.serve_tcp());
                    (void)group.spawn(engine.run());
                    (void)group.spawn(kernel.run());
                    while (!engine.running() || !kernel.running())
                    {
                        co_await pace::yield();
                    }
                    co_await pace::with_deadline(
                        pace::deadline::after(30s),
                        [&]() -> pace::task<void>
                        {
                            auto client = co_await kernel.connect(ep("10.0.0.2", 40001), ep("127.0.0.1", echo_port));
                            bool ok = false;
                            co_await echo_transfer(*client, 4 << 20, 64 * 1024, ok);
                            CHECK(ok);
                        }
                    );
                    engine.stop();
                    kernel.stop();
                    group.cancel();
                }
            );
            CHECK(engine.statistics().tcp_sessions == 1);
            CHECK(refuse.calls == 0);
        }
    );
}
