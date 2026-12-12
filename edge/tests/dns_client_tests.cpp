#include <pace/dns/resolver.hpp>
#include <pace/http/router.hpp>
#include <pace/http2.hpp>
#include <pace/net.hpp>
#include <pace/quic.hpp>
#include <pace/runtime.hpp>
#include <pace/tls.hpp>
#include "fakes.hpp"
#include "route_fakes.hpp"

#include <array>
#include <chrono>
#include <memory>
#include <span>
#include <string>
#include <system_error>
#include <vector>

#include <doctest/doctest.h>
#include <edge/core/dns_hijack.hpp>
#include <edge/core/dns_message.hpp>
#include <edge/core/outbound/block.hpp>
#include <edge/core/outbound/direct.hpp>
#include <edge/node/pipeline.hpp>
#include <edge/route/dns_client.hpp>

using namespace std::chrono_literals;
using tau::edge::query_strategy;
using tau::edge::session_meta;
using tau::edge::route::dns_client;
using tau::edge::route::dns_client_options;
using tau::edge::testing::dns_entry;
using tau::edge::testing::fake_dns_server;
namespace wire = tau::edge::dns_wire;

namespace
{
std::map<std::string, dns_entry> sample_zone()
{
    return {
        {"dual.test", {.v4 = {"192.0.2.1", "192.0.2.2"}, .v6 = {"2001:db8::1"}, .ttl = 300}},
        {"v4only.test", {.v4 = {"192.0.2.4"}, .ttl = 300}},
        {"short.test", {.v4 = {"192.0.2.9"}, .ttl = 1}},
        {"big.test", {.v4 = {"192.0.2.10"}, .ttl = 300}},
        {"service.test", {.v4 = {"127.0.0.1"}, .ttl = 300}},
    };
}

dns_client_options one_server(const fake_dns_server& server)
{
    dns_client_options options;
    options.servers = {{.tag = "main", .address = server.address()}};
    return options;
}

/// Wraps an outbound and counts what goes through it: a DNS detour.
class counting_outbound final : public tau::edge::outbound
{
public:
    explicit counting_outbound(tau::edge::outbound& inner)
        : inner_(inner)
    {
    }

    [[nodiscard]] std::string_view tag() const noexcept override
    {
        return "counting";
    }

    pace::task<std::unique_ptr<tau::edge::stream>> connect(const session_meta& session) override
    {
        ++streams;
        destination = session.destination;
        co_return co_await inner_.connect(session);
    }

    pace::task<std::unique_ptr<tau::edge::datagram_session>> open_datagram(const session_meta& session) override
    {
        ++datagrams;
        destination = session.destination;
        co_return co_await inner_.open_datagram(session);
    }

    int streams = 0;
    int datagrams = 0;
    tau::edge::target destination;

private:
    tau::edge::outbound& inner_;
};

session_meta hijacked(tau::edge::network transport = tau::edge::network::udp)
{
    return {.id = 99, .inbound_tag = "tun-in", .transport = transport, .destination = {"8.8.8.8", 53}};
}
} // namespace

TEST_CASE("dns wire: queries and responses round-trip")
{
    const auto query = wire::make_query(0x1234, "Mixed.Case.Example.", wire::type::aaaa);
    const auto question = wire::parse_query(query);
    REQUIRE(question);
    CHECK(question->id == 0x1234);
    CHECK(question->name == "Mixed.Case.Example");
    CHECK(question->type == wire::type::aaaa);
    CHECK(question->recursion_desired);

    const std::vector<wire::answer_record> answers{
        {.type = wire::type::aaaa, .ttl = 77, .data = *wire::address_rdata("2001:db8::5")},
    };
    const auto response = wire::make_response(query, wire::rcode::no_error, answers);
    REQUIRE(response);
    const auto parsed = wire::parse_address_response(*response);
    REQUIRE(parsed);
    CHECK(parsed->id == 0x1234);
    CHECK(parsed->addresses == std::vector<std::string>{"2001:db8::5"});
    CHECK(parsed->ttl == 77u);
    CHECK_FALSE(wire::parse_query(*response)); // a response is no query
    CHECK_THROWS_AS((void)wire::make_query(1, std::string(64, 'a') + ".test", 1), std::invalid_argument);

    // A CNAME chain: the addresses belong to the chain's end; the TTL is the chain's minimum.
    const auto a_query = wire::make_query(9, "alias.test", wire::type::a);
    const std::vector<wire::answer_record> chain{
        {.type = wire::type::cname, .ttl = 30, .data = wire::encode_name("target.test")},
        {.owner = "target.test", .type = wire::type::a, .ttl = 600, .data = *wire::address_rdata("192.0.2.77")},
        {.owner = "elsewhere.test", .type = wire::type::a, .ttl = 600, .data = *wire::address_rdata("192.0.2.78")},
    };
    const auto chained = wire::parse_address_response(*wire::make_response(a_query, wire::rcode::no_error, chain));
    REQUIRE(chained);
    CHECK(chained->addresses == std::vector<std::string>{"192.0.2.77"});
    CHECK(chained->ttl == 30u);
}

TEST_CASE("dns client: strategies decide the families and their order")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            fake_dns_server server(io, sample_zone());
            dns_client client(one_server(server));

            const auto both = co_await client.resolve("Dual.Test.", std::nullopt);
            CHECK(both.addresses == std::vector<std::string>{"192.0.2.1", "192.0.2.2", "2001:db8::1"});
            CHECK(both.ttl > 290s);
            const auto v6_first = co_await client.resolve("dual.test", query_strategy::prefer_ipv6);
            CHECK(v6_first.addresses == std::vector<std::string>{"2001:db8::1", "192.0.2.1", "192.0.2.2"});
            const auto v4 = co_await client.resolve("dual.test", query_strategy::ipv4_only);
            CHECK(v4.addresses == std::vector<std::string>{"192.0.2.1", "192.0.2.2"});
            const auto v6 = co_await client.resolve("dual.test", query_strategy::ipv6_only);
            CHECK(v6.addresses == std::vector<std::string>{"2001:db8::1"});

            // prefer_ipv4 with no AAAA: the A records alone.
            CHECK((co_await client.resolve("v4only.test", std::nullopt)).addresses.size() == 1);

            std::error_code nodata;
            try
            {
                (void)co_await client.resolve("v4only.test", query_strategy::ipv6_only);
            }
            catch (const std::system_error& error)
            {
                nodata = error.code();
            }
            CHECK(nodata == pace::dns::errc::no_data);

            std::error_code missing;
            try
            {
                (void)co_await client.resolve("nowhere.test", std::nullopt);
            }
            catch (const std::system_error& error)
            {
                missing = error.code();
            }
            CHECK(missing == pace::dns::errc::not_found);

            // Numeric hosts come back as they are.
            CHECK(
                (co_await client.resolve("2001:db8::9", std::nullopt)).addresses
                == std::vector<std::string>{"2001:db8::9"}
            );
        }
    );
}

TEST_CASE("dns client: the cache answers until the TTL runs out, NXDOMAIN included")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            fake_dns_server server(io, sample_zone());
            dns_client client(one_server(server));

            (void)co_await client.resolve("dual.test", query_strategy::ipv4_only);
            (void)co_await client.resolve("dual.test", query_strategy::ipv4_only);
            CHECK(server.log().udp == 1);
            CHECK(client.upstream_queries() == 1);

            (void)co_await client.resolve("short.test", query_strategy::ipv4_only);
            const auto cached = co_await client.resolve("short.test", query_strategy::ipv4_only);
            CHECK(cached.ttl <= 1s);
            CHECK(server.log().udp == 2);
            co_await pace::sleep_for(1100ms);
            (void)co_await client.resolve("short.test", query_strategy::ipv4_only);
            CHECK(server.log().udp == 3);

            for (int i = 0; i < 2; ++i)
            {
                try
                {
                    (void)co_await client.resolve("missing.test", query_strategy::ipv4_only);
                }
                catch (const std::system_error&)
                {
                }
            }
            CHECK(server.log().udp == 4);

            client.clear_cache();
            CHECK(client.cache_size() == 0);
            (void)co_await client.resolve("dual.test", query_strategy::ipv4_only);
            CHECK(server.log().udp == 5);
        }
    );
}

TEST_CASE("dns client: the cache is bounded, least recently used first")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            fake_dns_server server(io, sample_zone());
            auto options = one_server(server);
            options.cache_capacity = 2;
            dns_client client(std::move(options));
            for (const auto* name : {"dual.test", "v4only.test", "dual.test", "service.test"})
            {
                (void)co_await client.resolve(name, query_strategy::ipv4_only);
            }
            CHECK(client.cache_size() == 2);
            CHECK(server.log().udp == 3);
            (void)co_await client.resolve("dual.test", query_strategy::ipv4_only); // kept: used recently
            CHECK(server.log().udp == 3);
            (void)co_await client.resolve("v4only.test", query_strategy::ipv4_only); // evicted
            CHECK(server.log().udp == 4);
        }
    );
}

TEST_CASE("dns client: identical concurrent queries share one upstream query")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            fake_dns_server server(io, sample_zone(), 100ms);
            dns_client client(one_server(server));
            std::vector<std::vector<std::string>> results(6);
            co_await pace::with_task_group(
                [&](pace::task_group& group) -> pace::task<void>
                {
                    for (std::size_t i = 0; i < results.size(); ++i)
                    {
                        (void)group.spawn(
                            [&, i]() -> pace::task<void>
                            { results[i] = (co_await client.resolve("dual.test", std::nullopt)).addresses; }
                        );
                    }
                    co_return;
                }
            );
            for (const auto& result : results)
            {
                CHECK(result.size() == 3);
            }
            CHECK(server.log().udp == 2); // one A, one AAAA
            CHECK(client.upstream_queries() == 2);

            // A waiter that gives up does not disturb the others.
            client.clear_cache();
            std::vector<std::string> survivor;
            co_await pace::with_task_group(
                [&](pace::task_group& group) -> pace::task<void>
                {
                    (void)group.spawn(
                        [&]() -> pace::task<void>
                        {
                            try
                            {
                                (void)co_await pace::with_deadline(
                                    pace::deadline::after(20ms),
                                    client.resolve("dual.test", query_strategy::ipv4_only)
                                );
                            }
                            catch (const std::system_error&)
                            {
                            }
                        }
                    );
                    (void)group.spawn(
                        [&]() -> pace::task<void>
                        { survivor = (co_await client.resolve("dual.test", query_strategy::ipv4_only)).addresses; }
                    );
                    co_return;
                }
            );
            CHECK(survivor.size() == 2);
            CHECK(server.log().udp == 3);
        }
    );
}

TEST_CASE("dns client: rules choose the server; detours carry plain queries; TCP and truncation")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            fake_dns_server main(io, sample_zone());
            fake_dns_server corp(io, {{"intranet.corp", {.v4 = {"10.1.1.1"}, .ttl = 60}}});
            tau::edge::direct_outbound direct;
            counting_outbound detour(direct);

            dns_client_options options;
            options.servers = {
                {.tag = "main", .address = "udp://" + main.address()},
                {.tag = "corp", .address = "tcp://" + corp.address(), .detour = &detour},
            };
            options.rules = {
                {.condition = {.domain_suffix = {"corp"}}, .server = "corp"},
                {.condition = {.domain = {"forced.test"}}, .server = "main", .strategy = query_strategy::ipv6_only},
            };
            options.final_server = "main";
            dns_client client(std::move(options));

            CHECK(client.server_for("WWW.intranet.corp", wire::type::a) == "corp");
            CHECK(client.server_for("dual.test", wire::type::a) == "main");

            const auto inside = co_await client.resolve("intranet.corp", query_strategy::ipv4_only);
            CHECK(inside.addresses == std::vector<std::string>{"10.1.1.1"});
            CHECK(corp.log().tcp == 1);
            CHECK(corp.log().udp == 0);
            CHECK(detour.streams == 1);
            CHECK(main.log().udp == 0);

            // big.test is truncated over UDP: retried over TCP.
            const auto big = co_await client.resolve("big.test", query_strategy::ipv4_only);
            CHECK(big.addresses == std::vector<std::string>{"192.0.2.10"});
            CHECK(main.log().udp == 1);
            CHECK(main.log().tcp == 1);

            // A rule's ipv6_only beats the request for IPv4.
            std::error_code code;
            try
            {
                (void)co_await client.resolve("forced.test", query_strategy::ipv4_only);
            }
            catch (const std::system_error& error)
            {
                code = error.code();
            }
            CHECK(code == pace::dns::errc::no_data);

            CHECK_THROWS_AS(
                dns_client(dns_client_options{.servers = {{.tag = "a", .address = "1.1.1.1"}}, .final_server = "b"}),
                std::invalid_argument
            );
            CHECK_THROWS_AS(
                dns_client(dns_client_options{.servers = {{.tag = "a", .address = "udp://dns.google"}}}),
                std::invalid_argument
            );
            CHECK_THROWS_AS(
                dns_client(dns_client_options{.servers = {{.tag = "a", .address = "tls://dns.google"}}}),
                std::invalid_argument
            );
            CHECK_THROWS_AS(
                dns_client(dns_client_options{.servers = {{.tag = "a", .address = "local", .detour = &detour}}}),
                std::invalid_argument
            );
            CHECK_THROWS_AS(
                dns_client(
                    dns_client_options{
                        .servers = {{.tag = "a", .address = "https://dns.example/dns-query", .detour = &detour}}
                    }
                ),
                std::invalid_argument
            );
            CHECK_THROWS_AS(
                dns_client(dns_client_options{.servers = {{.tag = "a", .address = "ftp://1.1.1.1"}}}),
                std::invalid_argument
            );
            // Encrypted and local servers construct (they are not queried here: no network in tests).
            dns_client encrypted(
                dns_client_options{
                    .servers = {
                        {.tag = "dot", .address = "tls://1.1.1.1"},
                        {.tag = "dot-name", .address = "tls://dns.example:853", .bootstrap = {"192.0.2.53"}},
                        {.tag = "doh", .address = "https://1.1.1.1/dns-query"},
                        {.tag = "doq", .address = "quic://[2606:4700::1111]"},
                        {.tag = "system", .address = "local"},
                    },
                }
            );
            CHECK(encrypted.server_for("x.test", 1) == "dot");
        }
    );
}

namespace
{
pace::tls::config dns_identity()
{
    pace::tls::config tls;
    tls.identity = pace::crypto::credentials::from_pem_files(
        TAUEDGE_TEST_DATA "/tls/localhost.pem",
        TAUEDGE_TEST_DATA "/tls/localhost.key"
    );
    return tls;
}

constexpr std::uint16_t caa = 257;

// An opaque record and the AD flag prove that the client returned the wire response.
std::vector<std::byte> dns_reply(std::span<const std::byte> query)
{
    auto question = wire::parse_query(query);
    REQUIRE(question);
    wire::answer_record answer{.type = question->type, .ttl = 60};
    if (question->type == wire::type::a)
    {
        answer.data = *wire::address_rdata("192.0.2.9");
    }
    else
    {
        REQUIRE(question->type == caa);
        answer.data = tau::edge::testing::to_bytes(std::string_view("\0\x05issueca.test", 14));
        if (question->name == "big.test")
        {
            answer.data.resize(800, std::byte{'x'});
        }
    }
    auto reply = wire::make_response(query, wire::rcode::no_error, std::span(&answer, 1));
    REQUIRE(reply);
    (*reply)[3] |= std::byte{0x20};
    return std::move(*reply);
}

template <class Stream>
pace::task<void> answer_frame(Stream& stream)
{
    const auto length = co_await pace::read_exact(stream, 2);
    const auto size = std::to_integer<unsigned>(length[0]) * 256 + std::to_integer<unsigned>(length[1]);
    auto reply = dns_reply(co_await pace::read_exact(stream, size));
    const std::array frame{static_cast<std::byte>(reply.size() >> 8), static_cast<std::byte>(reply.size() & 255)};
    co_await stream.write_all(frame);
    co_await stream.write_all(reply);
}

pace::task<void> exercise_encrypted(std::string scheme, std::uint16_t port)
{
    tau::edge::direct_outbound direct;
    counting_outbound detour(direct);
    const auto address = scheme + "://localhost:" + std::to_string(port) + (scheme == "https" ? "/dns-query" : "");
    auto trust = pace::crypto::trust_store(pace::crypto::trust_roots::none)
                     .with_roots_from_pem_file(TAUEDGE_TEST_DATA "/tls/ca.pem");
    dns_client_options options;
    options.servers = {
        {.tag = "dns", .address = address, .detour = &detour, .bootstrap = {"127.0.0.1"}, .trust = std::move(trust)}
    };
    dns_client client(std::move(options));
    direct.set_name_resolver(&client);
    const auto found = co_await client.resolve("address.test", query_strategy::ipv4_only);
    CHECK(found.addresses == std::vector<std::string>{"192.0.2.9"});

    const auto query = wire::make_query(0x3010, "Mixed.Case.test", caa);
    const auto raw = co_await client.answer(hijacked(), query);
    REQUIRE(raw);
    CHECK(*raw == dns_reply(query));

    // EDNS allows this answer. A client without EDNS gets TC and can retry the same query over TCP.
    auto large = wire::make_query(0x3011, "big.test", caa);
    const auto extended = co_await client.answer(hijacked(), large);
    REQUIRE(extended);
    CHECK(*extended == dns_reply(large));
    large.resize(large.size() - 11);
    large[11] = std::byte{};
    auto truncated = co_await client.answer(hijacked(), large);
    REQUIRE(truncated);
    auto partial = wire::parse_address_response(*truncated);
    REQUIRE(partial);
    CHECK(partial->truncated);
    CHECK(partial->id == 0x3011);
    CHECK(truncated->size() <= 512);
    auto complete = co_await client.answer(hijacked(tau::edge::network::tcp), large);
    REQUIRE(complete);
    CHECK(*complete == dns_reply(large));

    CHECK(client.upstream_queries() == 5);
    CHECK(detour.destination == tau::edge::target{"127.0.0.1", port});
    CHECK(detour.streams == (scheme == "quic" ? 0 : 1));
    CHECK(detour.datagrams == (scheme == "quic" ? 1 : 0));
    while (!client.try_retire())
    {
        co_await pace::sleep_for(1ms);
    }
}
} // namespace

TEST_CASE("dns detour: DoT keeps TLS and forwards opaque records over the selected outbound")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto listener = pace::tcp::listen(io, {"127.0.0.1", 0});
            co_await pace::with_task_group(
                {.deadline = pace::deadline::after(8s)},
                [&](pace::task_group& group) -> pace::task<void>
                {
                    (void)group.spawn(
                        [&]() -> pace::task<void>
                        {
                            pace::tls::stream server(
                                co_await listener.accept(),
                                dns_identity(),
                                pace::tls::role::server
                            );
                            co_await server.handshake();
                            for (int i = 0; i < 5; ++i)
                            {
                                co_await answer_frame(server);
                            }
                        }
                    );
                    co_await exercise_encrypted("tls", listener.local_endpoint().port);
                }
            );
        }
    );
}

TEST_CASE("dns detour: DoH routes HTTP/2 through the selected stream")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto listener = pace::tcp::listen(io, {"127.0.0.1", 0});
            unsigned requests = 0;
            const auto handler = pace::http::make_handler(
                [&](const pace::http::request& request)
                {
                    ++requests;
                    CHECK(request.target == "/dns-query");
                    auto reply = dns_reply(pace::as_bytes(request.body));
                    return pace::http::response{
                        .body = std::string(pace::as_string_view(reply)),
                        .content_type = "application/dns-message"
                    };
                }
            );
            co_await pace::with_task_group(
                {.deadline = pace::deadline::after(8s)},
                [&](pace::task_group& group) -> pace::task<void>
                {
                    (void)group.spawn(
                        [&]() -> pace::task<void>
                        {
                            auto tls = dns_identity();
                            tls.alpn = {"h2"};
                            pace::tls::stream server(
                                co_await listener.accept(),
                                std::move(tls),
                                pace::tls::role::server
                            );
                            co_await server.handshake();
                            try
                            {
                                co_await pace::http2::serve_connection(std::move(server), handler);
                            }
                            catch (const std::system_error& error)
                            {
                                // Releasing the resolver closes the pooled stream without a TLS close_notify.
                                if (requests != 5 || error.code() != std::errc::protocol_error)
                                {
                                    throw;
                                }
                            }
                        }
                    );
                    co_await exercise_encrypted("https", listener.local_endpoint().port);
                    CHECK(requests == 5);
                    group.cancel();
                }
            );
        }
    );
}

TEST_CASE("dns detour: DoQ uses one selected datagram path and drains it before retirement")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto tls = dns_identity();
            tls.alpn = {"doq"};
            auto listener = pace::quic::listen(io, {"127.0.0.1", 0}, tls);
            co_await pace::with_task_group(
                {.deadline = pace::deadline::after(8s)},
                [&](pace::task_group& group) -> pace::task<void>
                {
                    (void)group.spawn(
                        [&]() -> pace::task<void>
                        {
                            auto connection = co_await listener.accept();
                            for (int i = 0; i < 5; ++i)
                            {
                                auto stream = co_await connection.accept_stream();
                                co_await answer_frame(stream);
                                stream.finish_write();
                            }
                            // Keep the connection alive until the client has received the last stream's FIN.
                            try
                            {
                                (void)co_await connection.accept_stream();
                                FAIL("unexpected extra query");
                            }
                            catch (const std::system_error&)
                            {
                                // The resolver retired the QUIC path.
                            }
                        }
                    );
                    co_await exercise_encrypted("quic", listener.local_endpoint().port);
                    group.cancel();
                }
            );
        }
    );
}

TEST_CASE("dns detour: a denied encrypted query never falls back to an unprotected socket")
{
    pace::run(
        []() -> pace::task<void>
        {
            tau::edge::block_outbound block("deny");
            for (const auto* address : {"tls://127.0.0.1:1", "https://127.0.0.1:1/dns-query", "quic://127.0.0.1:1"})
            {
                counting_outbound deny(block);
                dns_client client(
                    dns_client_options{.servers = {{.tag = "deny", .address = address, .detour = &deny}}}
                );
                std::error_code failure;
                try
                {
                    (void)co_await client.answer(hijacked(), wire::make_query(0x2100, "blocked.test", caa));
                }
                catch (const std::system_error& error)
                {
                    failure = error.code();
                }
                CHECK_MESSAGE(failure == std::errc::operation_not_permitted, address);
                CHECK(deny.streams + deny.datagrams > 0);
                CHECK(client.try_retire());
            }
        }
    );
}

TEST_CASE("dns detour: late plaintext lookups cannot reopen an outbound during retirement")
{
    pace::run(
        []() -> pace::task<void>
        {
            tau::edge::block_outbound block("retired");
            for (const auto* address : {"udp://127.0.0.1:53", "tcp://127.0.0.1:53"})
            {
                counting_outbound detour(block);
                dns_client client(
                    dns_client_options{.servers = {{.tag = "dns", .address = address, .detour = &detour}}}
                );
                const auto session = hijacked();
                // A draining transport can resume on its owner after the collector has closed the DNS pool.
                auto lookup = client.resolve("late.test", query_strategy::ipv4_only);
                auto raw = client.answer(session, wire::make_query(1, "late.test", caa));
                REQUIRE(client.drain_detours());
                const auto cancelled = [](auto task) -> pace::task<bool>
                {
                    try
                    {
                        (void)co_await std::move(task);
                    }
                    catch (const std::system_error& error)
                    {
                        co_return error.code() == std::errc::operation_canceled;
                    }
                    co_return false;
                };
                CHECK(co_await cancelled(std::move(lookup)));
                CHECK(co_await cancelled(std::move(raw)));
                CHECK(detour.streams == 0);
                CHECK(detour.datagrams == 0);
                CHECK(client.upstream_queries() == 0);
                CHECK(client.try_retire());
            }
        }
    );
}

TEST_CASE("dns detour: protected pipelines route all encrypted sockets through the protection callback")
{
    pace::run(
        []() -> pace::task<void>
        {
            auto settings = std::make_shared<tau::edge::config::edge_config>();
            auto& server = settings->dns.emplace().servers.emplace().emplace_back();
            server.tag = "dns";
            unsigned calls = 0;
            tau::edge::node::pipeline_options options;
            options.system_vpn = true;
            options.protect = [&](pace::native_socket_type)
            {
                ++calls;
                throw std::system_error(std::make_error_code(std::errc::operation_not_permitted));
            };
            for (const auto* address : {"tls://127.0.0.1:1", "https://127.0.0.1:1/dns-query", "quic://127.0.0.1:1"})
            {
                calls = 0;
                server.address = address;
                tau::edge::node::pipeline built(settings, options);
                REQUIRE(built.dns());
                std::error_code failure;
                try
                {
                    (void)co_await built.dns()->answer(hijacked(), wire::make_query(0x3100, "protected.test", caa));
                }
                catch (const std::system_error& error)
                {
                    failure = error.code();
                }
                CHECK_MESSAGE(failure == std::errc::operation_not_permitted, address);
                CHECK(calls > 0);
                CHECK(built.try_retire());
            }
            server.address = "local";
            CHECK_THROWS_AS(tau::edge::node::pipeline(settings, options), std::invalid_argument);
        }
    );
}

TEST_CASE("dns detour: cancellation closes the transport while waiting for a TLS handshake")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto listener = pace::tcp::listen(io, {"127.0.0.1", 0});
            tau::edge::direct_outbound direct;
            counting_outbound detour(direct);
            const auto address = "tls://127.0.0.1:" + std::to_string(listener.local_endpoint().port);
            dns_client client(dns_client_options{.servers = {{.tag = "tls", .address = address, .detour = &detour}}});
            co_await pace::with_task_group(
                {.deadline = pace::deadline::after(3s)},
                [&](pace::task_group& group) -> pace::task<void>
                {
                    pace::cancellation_source cancel;
                    auto task = group.spawn(
                        [&]() -> pace::task<void>
                        {
                            try
                            {
                                const auto session = hijacked();
                                (void)co_await pace::with_cancellation(
                                    cancel.token(),
                                    client.answer(session, wire::make_query(1, "cancel.test", caa))
                                );
                                FAIL("query succeeded without a handshake");
                            }
                            catch (const std::system_error& error)
                            {
                                CHECK(error.code() == std::errc::operation_canceled);
                            }
                        }
                    );
                    auto pending = co_await listener.accept();
                    (void)co_await pace::read_exact(pending, 5);
                    CHECK_FALSE(client.try_retire());
                    cancel.request_cancellation();
                    co_await std::move(task);
                    while (!client.try_retire())
                    {
                        co_await pace::sleep_for(1ms);
                    }
                    CHECK(detour.streams == 1);
                }
            );
        }
    );
}

TEST_CASE("dns client: answers hijacked queries from the cache and forwards other types")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            fake_dns_server server(io, sample_zone());
            dns_client client(one_server(server));
            tau::edge::dns_query_handler& handler = client;

            const auto reply =
                co_await handler.answer(hijacked(), wire::make_query(0x0101, "dual.test", wire::type::a));
            REQUIRE(reply);
            const auto parsed = wire::parse_address_response(*reply);
            REQUIRE(parsed);
            CHECK(parsed->id == 0x0101);
            CHECK(parsed->addresses == std::vector<std::string>{"192.0.2.1", "192.0.2.2"});
            // resolve() now hits the cache.
            (void)co_await client.resolve("dual.test", query_strategy::ipv4_only);
            CHECK(server.log().udp == 1);

            const auto missing =
                co_await handler.answer(hijacked(), wire::make_query(0x0202, "gone.test", wire::type::a));
            REQUIRE(missing);
            CHECK(wire::parse_address_response(*missing)->code == wire::rcode::name_error);

            // TXT: forwarded as is.
            const auto txt = co_await handler.answer(
                hijacked(tau::edge::network::tcp),
                wire::make_query(0x0303, "dual.test", wire::type::txt)
            );
            REQUIRE(txt);
            CHECK(std::to_integer<unsigned>((*txt)[7]) == 1); // one answer
            CHECK(server.log().tcp == 1);                     // the client asked over TCP
        }
    );
}

TEST_CASE("resolver seams: direct outbound and resolver_query_handler use any resolver")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            fake_dns_server server(io, sample_zone());
            // The node's wiring: the client sends through the direct outbound, which resolves through the client.
            tau::edge::direct_outbound direct("direct", {.domain_strategy = query_strategy::ipv4_only});
            auto options = one_server(server);
            options.default_detour = &direct;
            dns_client client(std::move(options));
            CHECK(direct.name_resolver() == nullptr);
            direct.set_name_resolver(&client);

            auto listener = pace::tcp::listen(io, {"127.0.0.1", 0});
            const auto port = listener.local_endpoint().port;
            io.spawn(tau::edge::testing::tcp_echo_server(std::move(listener)));
            pace::udp::socket udp_echo(io, {"127.0.0.1", 0});
            const auto udp_port = udp_echo.local_endpoint().port;
            io.spawn(tau::edge::testing::udp_echo_server(std::move(udp_echo)));

            auto connection = co_await direct.connect(
                {.id = 1, .transport = tau::edge::network::tcp, .destination = {"service.test", port}}
            );
            co_await connection->write_all(tau::edge::testing::to_bytes("hi"));
            CHECK(tau::edge::testing::to_text(co_await pace::read_exact(*connection, 2)) == "hi");
            CHECK(server.log().names == std::vector<std::string>{"service.test"});

            auto datagrams = co_await direct.open_datagram(
                {.id = 2, .transport = tau::edge::network::udp, .destination = {"service.test", udp_port}}
            );
            co_await datagrams->send({"service.test", udp_port}, tau::edge::testing::to_bytes("udp"));
            std::array<std::byte, 16> buffer{};
            const auto echoed = co_await pace::with_deadline(pace::deadline::after(5s), datagrams->receive(buffer));
            CHECK(echoed.size == 3);
            CHECK(echoed.peer.port == udp_port);
            CHECK(server.log().udp == 1); // the UDP session's lookup came from the client's cache

            // The session must not retain a stale answer after the resolver invalidates it.
            client.clear_cache();
            co_await datagrams->send({"service.test", udp_port}, tau::edge::testing::to_bytes("new"));
            CHECK(server.log().udp == 2);

            // A name the resolver does not know fails the connection with its error.
            std::error_code failure;
            try
            {
                (void)co_await direct.connect(
                    {.id = 3, .transport = tau::edge::network::tcp, .destination = {"nowhere.test", port}}
                );
            }
            catch (const std::system_error& error)
            {
                failure = error.code();
            }
            CHECK(failure == pace::dns::errc::not_found);

            // resolver_query_handler: A/AAAA from the resolver; other types to `others` or empty.
            tau::edge::testing::table_resolver names;
            names.names["host.lan"] = {"192.168.7.7", "fd00::7"};
            tau::edge::resolver_query_handler plain(names);
            const auto a = co_await plain.answer(hijacked(), wire::make_query(5, "host.lan", wire::type::a));
            REQUIRE(a);
            CHECK(wire::parse_address_response(*a)->addresses == std::vector<std::string>{"192.168.7.7"});
            const auto aaaa = co_await plain.answer(hijacked(), wire::make_query(6, "host.lan", wire::type::aaaa));
            CHECK(wire::parse_address_response(*aaaa)->addresses == std::vector<std::string>{"fd00::7"});
            const auto nx = co_await plain.answer(hijacked(), wire::make_query(7, "other.lan", wire::type::a));
            CHECK(wire::parse_address_response(*nx)->code == wire::rcode::name_error);
            const auto mx = co_await plain.answer(hijacked(), wire::make_query(8, "host.lan", wire::type::mx));
            CHECK(wire::parse_address_response(*mx)->code == wire::rcode::no_error);
            CHECK(std::to_integer<unsigned>((*mx)[7]) == 0);

            tau::edge::resolver_query_handler chained(names, &client);
            const auto txt = co_await chained.answer(hijacked(), wire::make_query(9, "dual.test", wire::type::txt));
            CHECK(std::to_integer<unsigned>((*txt)[7]) == 1);
        }
    );
}

TEST_CASE("dns client: a reject rule refuses names without asking a server")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            fake_dns_server server(io, sample_zone());
            auto options = one_server(server);
            tau::edge::route::dns_rule refuse;
            refuse.condition.domain_suffix = {"dual.test"};
            refuse.reject = true;
            options.rules.push_back(std::move(refuse));
            dns_client client(std::move(options));
            CHECK(client.server_for("dual.test", wire::type::a).empty());
            CHECK(client.server_for("v4only.test", wire::type::a) == "main");

            std::error_code failure;
            try
            {
                (void)co_await client.resolve("www.dual.test", std::nullopt);
            }
            catch (const std::system_error& error)
            {
                failure = error.code();
            }
            CHECK(failure == pace::dns::errc::refused);

            const auto reply = co_await client.answer(hijacked(), wire::make_query(0x0404, "dual.test", wire::type::a));
            REQUIRE(reply);
            CHECK(wire::parse_address_response(*reply)->code == wire::rcode::refused);
            CHECK(server.log().udp == 0);

            // Other names still resolve.
            const auto found = co_await client.resolve("v4only.test", query_strategy::ipv4_only);
            CHECK(found.addresses == std::vector<std::string>{"192.0.2.4"});
        }
    );
}
