#include <pace/net.hpp>
#include <pace/runtime.hpp>
#include "fakes.hpp"
#include "route_fakes.hpp"

#include <chrono>
#include <map>
#include <memory>
#include <string>
#include <string_view>

#include <doctest/doctest.h>
#include <edge/core/dns_hijack.hpp>
#include <edge/core/dns_message.hpp>
#include <edge/route/router.hpp>

using namespace std::chrono_literals;
using tau::edge::network;
using tau::edge::session_meta;
using tau::edge::target;
using tau::edge::route::action_type;
using tau::edge::route::route_rule;
using tau::edge::route::router;
using tau::edge::route::router_options;
using tau::edge::testing::bytes;
using tau::edge::testing::recording_outbound;
using tau::edge::testing::to_bytes;

namespace
{
/// Looks outbounds up in a map; the empty tag finds "direct".
struct outbound_table
{
    std::map<std::string, tau::edge::outbound*, std::less<>> entries;

    tau::edge::route::outbound_lookup lookup()
    {
        return [this](std::string_view tag) -> tau::edge::outbound*
        {
            const auto found = entries.find(tag.empty() ? std::string_view("direct") : tag);
            return found == entries.end() ? nullptr : found->second;
        };
    }
};

session_meta tcp_session(std::string host, std::uint16_t port, std::string inbound = "mixed-in")
{
    return {
        .id = tau::edge::next_session_id(),
        .inbound_tag = std::move(inbound),
        .transport = network::tcp,
        .source = {"192.168.1.20", 51000},
        .destination = {std::move(host), port},
    };
}

session_meta udp_session(std::string host, std::uint16_t port)
{
    auto session = tcp_session(std::move(host), port, "tun-in");
    session.transport = network::udp;
    return session;
}

/// A ClientHello for `sni` in one TLS record (see route_sniff_tests.cpp for the layout).
bytes tls_client_hello(std::string_view sni)
{
    bytes body;
    const auto u16 = [&body](std::size_t value)
    {
        body.push_back(static_cast<std::byte>((value >> 8) & 0xff));
        body.push_back(static_cast<std::byte>(value & 0xff));
    };
    u16(0x0303);
    body.insert(body.end(), 32, std::byte{0x22});
    body.push_back(std::byte{0});
    u16(2);
    u16(0x1301);
    body.push_back(std::byte{1});
    body.push_back(std::byte{0});
    u16(sni.size() + 9);
    u16(0);
    u16(sni.size() + 5);
    u16(sni.size() + 3);
    body.push_back(std::byte{0});
    u16(sni.size());
    const auto name = to_bytes(sni);
    body.insert(body.end(), name.begin(), name.end());
    bytes record{std::byte{22}, std::byte{3}, std::byte{1}};
    const auto length = body.size() + 4;
    record.push_back(static_cast<std::byte>(length >> 8));
    record.push_back(static_cast<std::byte>(length & 0xff));
    record.push_back(std::byte{1});
    record.push_back(std::byte{0});
    record.push_back(static_cast<std::byte>(body.size() >> 8));
    record.push_back(static_cast<std::byte>(body.size() & 0xff));
    record.insert(record.end(), body.begin(), body.end());
    return record;
}

/// A datagram session that only reports being closed, through a flag that outlives it.
class watched_datagram_session final : public tau::edge::datagram_session
{
public:
    watched_datagram_session(pace::io_context& io, std::shared_ptr<bool> closed)
        : io_(io)
        , closed_(std::move(closed))
    {
    }

    pace::task<received> receive(std::span<std::byte>) override
    {
        throw std::system_error(std::make_error_code(std::errc::operation_canceled));
        co_return received{};
    }

    pace::task<void> send(const target&, std::span<const std::byte>) override
    {
        co_return;
    }

    void close() noexcept override
    {
        *closed_ = true;
    }

    [[nodiscard]] pace::io_context& context() const noexcept override
    {
        return io_;
    }

private:
    pace::io_context& io_;
    std::shared_ptr<bool> closed_;
};

router_options sample_rules()
{
    router_options options;
    options.rules = {
        {.condition = {.domain_suffix = {"blocked.example"}}, .action = {.type = action_type::reject}},
        {.condition = {.protocol = {"dns"}}, .action = {.type = action_type::hijack_dns}},
        {.condition = {.domain_suffix = {"example.com"}}, .action = {.outbound = "proxy"}},
        {.condition = {.ip_cidr = {"10.0.0.0/8"}}, .action = {.outbound = "lan"}},
    };
    options.final_outbound = "direct";
    return options;
}
} // namespace

TEST_CASE("router: match() takes the first matching rule, else the final outbound")
{
    outbound_table table;
    const router routing(sample_rules(), table.lookup());
    const auto ten = *tau::tun::ip_address::parse("10.1.2.3");
    const auto eight = *tau::tun::ip_address::parse("8.8.8.8");

    const auto proxied = routing.match({.domain = "www.example.com"});
    CHECK(proxied.action == action_type::route);
    CHECK(proxied.outbound == "proxy");
    CHECK(proxied.rule == 2u);

    CHECK(routing.match({.domain = "ads.blocked.example"}).action == action_type::reject);
    CHECK(routing.match({.protocol = "dns"}).action == action_type::hijack_dns);
    CHECK(routing.match({.destination_addresses = std::span(&ten, 1)}).outbound == "lan");
    const auto fallback = routing.match({.destination_addresses = std::span(&eight, 1)});
    CHECK(fallback.outbound == "direct");
    CHECK_FALSE(fallback.rule);

    const auto tags = routing.outbound_tags();
    CHECK(tags == std::vector<std::string>{"proxy", "lan", "direct"});

    CHECK_THROWS_AS(router(router_options{.rules = {route_rule{}}}, table.lookup()), std::invalid_argument);
    CHECK_THROWS_AS(
        router(
            router_options{.rules = {{.condition = {.ip_cidr = {"bad"}}, .action = {.outbound = "x"}}}},
            table.lookup()
        ),
        std::invalid_argument
    );
}

TEST_CASE("router: identical credentials on different inbounds can have different account and device mappings")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            recording_outbound direct(io, "direct");
            recording_outbound proxy(io, "proxy");
            outbound_table table{{{"direct", &direct}, {"proxy", &proxy}}};
            router_options options;
            options.rules = {{
                .condition = {.account_id = {"staff"}, .device_id = {"phone"}},
                .action = {.outbound = "proxy"},
            }};
            options.final_outbound = "direct";
            router routing(std::move(options), table.lookup());

            auto session = tcp_session("example.test", 443, "one");
            session.user = "alice";
            session.account_id = "staff";
            session.device_id = "phone";
            (co_await routing.connect_stream(session, "example.test"))->close();
            session.inbound_tag = "two";
            session.account_id = "other";
            (co_await routing.connect_stream(session, "example.test"))->close();
            session.account_id = "staff";
            session.device_id = "tablet";
            (co_await routing.connect_stream(session, "example.test"))->close();
            session.account_id.clear();
            session.device_id.clear();
            (co_await routing.connect_stream(session, "example.test"))->close();

            REQUIRE(proxy.sessions.size() == 1);
            CHECK(proxy.sessions.front().inbound_tag == "one");
            CHECK(proxy.sessions.front().account_id == "staff");
            CHECK(proxy.sessions.front().device_id == "phone");
            REQUIRE(direct.sessions.size() == 3);
            CHECK(direct.sessions[0].account_id == "other");
            CHECK(direct.sessions[1].device_id == "tablet");
            CHECK(direct.sessions[2].account_id.empty());
        }
    );
}

TEST_CASE("router: TLS sniffing routes by SNI and replays the peeked bytes")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            recording_outbound direct(io, "direct");
            recording_outbound proxy(io, "proxy");
            outbound_table table{{{"direct", &direct}, {"proxy", &proxy}}};
            auto options = sample_rules();
            options.sniff = {.enabled = true, .timeout = 2s};
            options.inbound_sniff["override-in"] = {.enabled = true, .timeout = 2s, .override_destination = true};
            options.inbound_sniff["fixed-in"] = options.inbound_sniff.at("override-in");
            router routing(std::move(options), table.lookup());

            for (const std::string inbound : {"mixed-in", "override-in", "fixed-in"})
            {
                CAPTURE(inbound);
                auto [app, inbound_end] = tau::edge::testing::make_stream_pair(io);
                const auto hello = tls_client_hello("www.example.com");
                co_await pace::with_task_group(
                    [&](pace::task_group& group) -> pace::task<void>
                    {
                        auto session = tcp_session("93.184.216.34", 443, inbound);
                        session.fixed_destination = inbound == "fixed-in";
                        auto done = group.spawn(routing.handle_stream(std::move(session), std::move(inbound_end)));
                        // The ClientHello in two writes: the sniffer reads until it is complete.
                        co_await app->write_all(std::span(hello).first(20));
                        co_await app->write_all(std::span(hello).subspan(20));
                        const auto echoed = co_await pace::read_exact(*app, hello.size());
                        CHECK(echoed == hello);
                        co_await app->write_all(to_bytes("after"));
                        CHECK(tau::edge::testing::to_text(co_await pace::read_exact(*app, 5)) == "after");
                        co_await app->shutdown_write();
                        co_await std::move(done);
                    }
                );
            }
            REQUIRE(proxy.sessions.size() == 3);
            CHECK(direct.sessions.empty());
            CHECK(proxy.sessions[0].destination == target{"93.184.216.34", 443});
            CHECK(proxy.sessions[2].destination == target{"93.184.216.34", 443});   // fixed despite SNI
            CHECK(proxy.sessions[1].destination == target{"www.example.com", 443}); // override_destination
        }
    );
}

TEST_CASE("router: without client bytes the sniffer gives up after its timeout")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            recording_outbound direct(io, "direct");
            outbound_table table{{{"direct", &direct}}};
            auto options = sample_rules();
            options.sniff = {.enabled = true, .timeout = 100ms};
            router routing(std::move(options), table.lookup());

            auto [app, inbound_end] = tau::edge::testing::make_stream_pair(io);
            const auto start = std::chrono::steady_clock::now();
            co_await pace::with_task_group(
                [&](pace::task_group& group) -> pace::task<void>
                {
                    auto done =
                        group.spawn(routing.handle_stream(tcp_session("198.51.100.1", 22), std::move(inbound_end)));
                    while (direct.sessions.empty())
                    {
                        co_await pace::sleep_for(5ms);
                    }
                    CHECK(std::chrono::steady_clock::now() - start >= 100ms);
                    co_await app->write_all(to_bytes("SSH-2.0-client\r\n"));
                    CHECK(tau::edge::testing::to_text(co_await pace::read_exact(*app, 16)) == "SSH-2.0-client\r\n");
                    co_await app->shutdown_write();
                    co_await std::move(done);
                }
            );
            CHECK(direct.sessions.size() == 1);
        }
    );
}

TEST_CASE("router: domain destinations meet IP rules through the resolver when asked to")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            recording_outbound direct(io, "direct");
            recording_outbound lan(io, "lan");
            outbound_table table{{{"direct", &direct}, {"lan", &lan}}};
            tau::edge::testing::table_resolver names;
            names.names["nas.home.arpa"] = {"10.0.0.5"};

            for (const bool resolve : {false, true})
            {
                CAPTURE(resolve);
                auto options = sample_rules();
                options.resolve_destination = resolve;
                options.resolve_strategy = tau::edge::query_strategy::ipv4_only;
                router routing(std::move(options), table.lookup(), &names);
                auto [app, inbound_end] = tau::edge::testing::make_stream_pair(io);
                co_await pace::with_task_group(
                    [&](pace::task_group& group) -> pace::task<void>
                    {
                        auto done = group.spawn(
                            routing.handle_stream(tcp_session("NAS.home.arpa", 445), std::move(inbound_end))
                        );
                        co_await app->write_all(to_bytes("x"));
                        (void)co_await pace::read_exact(*app, 1);
                        co_await app->shutdown_write();
                        co_await std::move(done);
                    }
                );
            }
            CHECK(direct.sessions.size() == 1);                         // without resolution: the final outbound
            REQUIRE(lan.sessions.size() == 1);                          // with it: 10.0.0.0/8
            CHECK(lan.sessions[0].destination.host == "NAS.home.arpa"); // the outbound still gets the name
            CHECK(names.calls == 1);
            CHECK(names.last_strategy == tau::edge::query_strategy::ipv4_only);

            // A domain rule before the first address rule decides without resolving.
            auto options = sample_rules();
            options.resolve_destination = true;
            router routing(std::move(options), table.lookup(), &names);
            auto [app, inbound_end] = tau::edge::testing::make_stream_pair(io);
            recording_outbound proxy(io, "proxy");
            table.entries["proxy"] = &proxy;
            co_await pace::with_task_group(
                [&](pace::task_group& group) -> pace::task<void>
                {
                    auto done =
                        group.spawn(routing.handle_stream(tcp_session("api.example.com", 443), std::move(inbound_end)));
                    co_await app->write_all(to_bytes("y"));
                    (void)co_await pace::read_exact(*app, 1);
                    co_await app->shutdown_write();
                    co_await std::move(done);
                }
            );
            CHECK(proxy.sessions.size() == 1);
            CHECK(names.calls == 1);
        }
    );
}

TEST_CASE("router: reject and unknown outbounds close the client")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            outbound_table table; // no outbounds at all
            router routing(sample_rules(), table.lookup());
            for (const std::string host : {"x.blocked.example", "unrouted.example.org"})
            {
                CAPTURE(host);
                auto [app, inbound_end] = tau::edge::testing::make_stream_pair(io);
                co_await routing.handle_stream(tcp_session(host, 443), std::move(inbound_end));
                std::array<std::byte, 8> buffer{};
                CHECK(co_await app->read_some(buffer) == 0);
            }
            auto closed = std::make_shared<bool>(false);
            co_await routing.handle_datagram(
                udp_session("x.blocked.example", 443),
                std::make_unique<watched_datagram_session>(io, closed)
            );
            CHECK(*closed);
        }
    );
}

TEST_CASE("router: hijack-dns answers sniffed DNS from the resolver; other datagrams are replayed to the outbound")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            recording_outbound direct(io, "direct");
            outbound_table table{{{"direct", &direct}}};
            tau::edge::testing::table_resolver names;
            names.names["printer.lan"] = {"192.168.1.9"};
            tau::edge::resolver_query_handler answers(names);
            auto options = sample_rules();
            options.sniff = {.enabled = true, .timeout = 1s};
            router routing(std::move(options), table.lookup(), nullptr, &answers);

            // A DNS query: sniffed as dns, hijacked, answered.
            {
                auto client = std::make_unique<tau::edge::testing::fake_datagram_session>(io);
                auto& fake = *client;
                fake.inject({"8.8.8.8", 53}, tau::edge::dns_wire::make_query(0x4242, "printer.lan", 1));
                co_await pace::with_task_group(
                    [&](pace::task_group& group) -> pace::task<void>
                    {
                        auto done = group.spawn(routing.handle_datagram(udp_session("8.8.8.8", 53), std::move(client)));
                        const auto reply = co_await fake.next_sent();
                        REQUIRE(reply);
                        CHECK(reply->peer == target{"8.8.8.8", 53});
                        const auto parsed = tau::edge::dns_wire::parse_address_response(reply->payload);
                        REQUIRE(parsed);
                        CHECK(parsed->id == 0x4242);
                        CHECK(parsed->addresses == std::vector<std::string>{"192.168.1.9"});
                        CHECK(parsed->ttl == 42u);
                        fake.close();
                        co_await std::move(done);
                    }
                );
            }
            CHECK(direct.sessions.empty());

            // Anything else: routed, and the datagram the sniffer took reaches the outbound first.
            {
                auto client = std::make_unique<tau::edge::testing::fake_datagram_session>(io);
                auto& fake = *client;
                fake.inject({"203.0.113.7", 4000}, to_bytes("first"));
                fake.inject({"203.0.113.7", 4000}, to_bytes("second"));
                co_await pace::with_task_group(
                    [&](pace::task_group& group) -> pace::task<void>
                    {
                        auto done =
                            group.spawn(routing.handle_datagram(udp_session("203.0.113.7", 4000), std::move(client)));
                        for (const std::string_view expected : {"first", "second"})
                        {
                            const auto echoed = co_await fake.next_sent();
                            REQUIRE(echoed);
                            CHECK(tau::edge::testing::to_text(echoed->payload) == expected);
                            CHECK(echoed->peer == target{"203.0.113.7", 4000});
                        }
                        fake.close();
                        co_await std::move(done);
                    }
                );
            }
            CHECK(direct.sessions.size() == 1);
        }
    );
}

TEST_CASE("router: a UDP association cannot reuse the first peer's route for rejected or differently routed peers")
{
    for (const bool named : {false, true})
    {
        CAPTURE(named);
        pace::run(
            [named](pace::io_context& io) -> pace::task<void>
            {
                recording_outbound direct(io, "direct");
                outbound_table table{{{"direct", &direct}}};
                auto options = sample_rules();
                options.sniff.enabled = true;
                if (named)
                {
                    for (auto& rule : options.rules)
                    {
                        rule.table = "udp";
                    }
                    options.rules.push_back(
                        {.condition = {.ip_cidr = {"203.0.113.0/24"}}, .action = {.outbound = "direct"}, .table = "udp"}
                    );
                    options.rules.push_back({.condition = {.network = {network::udp}}, .lookup = "udp"});
                }
                router routing(std::move(options), table.lookup());
                auto client = std::make_unique<tau::edge::testing::fake_datagram_session>(io);
                auto& fake = *client;
                fake.inject({"203.0.113.7", 4000}, to_bytes("first"));
                fake.inject({"blocked.example", 4000}, to_bytes("reject"));
                fake.inject({"10.1.1.1", 4000}, to_bytes("different outbound"));
                if (named)
                {
                    fake.inject({"192.0.2.2", 4000}, to_bytes("no match in udp table"));
                }
                fake.inject({"203.0.113.8", 5000}, to_bytes("allowed"));
                fake.inject({"203.0.113.7", 4000}, to_bytes("original"));
                co_await pace::with_task_group(
                    {.deadline = pace::deadline::after(3s)},
                    [&](pace::task_group& group) -> pace::task<void>
                    {
                        auto done =
                            group.spawn(routing.handle_datagram(udp_session("203.0.113.7", 4000), std::move(client)));
                        for (const std::string_view expected : {"first", "allowed", "original"})
                        {
                            const auto echoed = co_await fake.next_sent();
                            REQUIRE(echoed);
                            CHECK(tau::edge::testing::to_text(echoed->payload) == expected);
                        }
                        fake.close();
                        co_await std::move(done);
                    }
                );
                CHECK(direct.sessions.size() == 1);
            }
        );
    }
}

TEST_CASE("router: account-scoped tables use the selected path only and reject a miss")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            recording_outbound direct(io, "direct");
            recording_outbound east(io, "east");
            recording_outbound west(io, "west");
            outbound_table table{{{"direct", &direct}, {"east", &east}, {"west", &west}}};
            tau::edge::testing::table_resolver names;
            names.names["nas.home.arpa"] = {"10.77.1.11"};
            router_options options;
            options.resolve_destination = true;
            options.final_outbound = "direct";
            options.rules = {
                {.condition = {.ip_cidr = {"10.77.1.0/24"}}, .action = {.outbound = "east"}, .table = "a-lan"},
                {.condition = {.account_id = {"alice"}}, .lookup = "alice-services"},
                {.condition = {.account_id = {"bob"}}, .lookup = "b-lan"},
                {.condition = {.port = {443}}, .table = "alice-services", .lookup = "a-lan"},
                {.condition = {.ip_cidr = {"10.77.1.0/24"}}, .action = {.outbound = "west"}, .table = "b-lan"},
            };
            router routing(std::move(options), table.lookup(), &names);
            CHECK(routing.outbound_tags() == std::vector<std::string>{"east", "west", "direct"});
            auto session = tcp_session("nas.home.arpa", 443);
            session.account_id = "alice"; // An untrusted account string alone must not select a private table.
            (co_await routing.connect_stream(session, "nas.home.arpa"))->close();
            CHECK(names.calls == 0);
            session.user = "authenticated";
            (co_await routing.connect_stream(session, "nas.home.arpa"))->close();
            session.account_id = "bob";
            (co_await routing.connect_stream(session, "nas.home.arpa"))->close();
            CHECK(names.calls == 2);
            CHECK(east.sessions.size() == 1);
            CHECK(west.sessions.size() == 1);
            CHECK(direct.sessions.size() == 1);
            CHECK(
                routing.match({.destination_port = 80, .user = "u", .account_id = "alice"}).action
                == action_type::reject
            );
            CHECK(
                routing.match({.destination_port = 443, .user = "u", .account_id = "alice"}).action
                == action_type::reject
            );
            co_return;
        }
    );
}
