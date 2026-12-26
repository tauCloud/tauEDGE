// Published HTTP services through the node, including requests that share a downstream connection.
#include <pace/http1/protocol.hpp>
#include <pace/runtime.hpp>
#include <pace/tls.hpp>
#include "outbound_test_support.hpp"

#include <chrono>
#include <format>
#include <memory>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include <doctest/doctest.h>
#include <edge/config/config.hpp>
#include <edge/node/node.hpp>
#include <edge/services/gateway/asset_cache.hpp>
#include <edge/services/gateway/publisher.hpp>

using namespace std::chrono_literals;
namespace config = tau::edge::config;
namespace node = tau::edge::node;
using tau::edge::testing::failure_of;
using tau::edge::testing::read_request_head;

namespace
{
std::shared_ptr<const config::edge_config> site_config(const std::string& settings)
{
    auto parsed = config::parse(R"(
[node]
id = "site"
services = ["gateway"]

[[inbound]]
type = "reverse_proxy"
tag = "web"
listen = "127.0.0.1:0"
)" + settings);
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

template <class Body>
pace::task<void> with_site(std::string settings, Body body)
{
    pace::runtime workers(1);
    auto created = node::edge_node::create(site_config(settings), {.tun = false});
    REQUIRE_MESSAGE(created, (created ? "" : created.error()));
    auto& site = **created;
    co_await pace::with_task_group(
        {.deadline = pace::deadline::after(15s)},
        [&](pace::task_group& group) -> pace::task<void>
        {
            auto running = group.spawn(site.run(workers));
            while (!site.listening("web"))
            {
                co_await pace::yield();
            }
            const auto endpoint = *site.listening("web");
            co_await body(group, site, endpoint);
            site.stop();
            co_await std::move(running);
            group.cancel();
        }
    );
}

pace::http::request get(std::string host, std::string path)
{
    return {.method = "GET", .target = std::move(path), .headers = {{"Host", std::move(host)}}};
}

pace::task<std::string> raw_head(const pace::tcp::endpoint& site, std::string request)
{
    auto client = co_await pace::tcp::connect(site);
    co_await client.write_all(pace::as_bytes(request));
    co_return co_await read_request_head(client);
}
} // namespace

TEST_CASE("gateway: reverse proxy chooses a fixed HTTP backend per request and respects the node router")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto home = pace::tcp::listen(io, {"127.0.0.1", 0});
            auto api = pace::tcp::listen(io, {"127.0.0.1", 0});
            std::vector<pace::http::request> requests;
            const auto settings = std::format(
                R"(
target = "127.0.0.1:{0}"

[[inbound.routes]]
host = "Example.test"
path = "/api"
target = "127.0.0.1:{1}"

[[inbound.routes]]
host = "example.test"
path = "/api/private"
target = "127.0.0.1:{0}"

[[inbound.routes]]
path = "/api/private/deep"
target = "127.0.0.1:{1}"

[[inbound.routes]]
host = "::1"
path = "/ip"
target = "127.0.0.1:{1}"

[[outbound]]
tag = "direct"
type = "direct"
[[outbound]]
tag = "deny"
type = "block"

[[route.rules]]
inbound = ["web"]
protocol = ["http"]
domain = ["blocked.test"]
outbound = "deny"
)",
                home.local_endpoint().port,
                api.local_endpoint().port
            );
            co_await with_site(
                settings,
                [&](pace::task_group& group, node::edge_node&, const pace::tcp::endpoint& site) -> pace::task<void>
                {
                    (void)group.spawn(pace::http1::serve(home, [] { return pace::http::text("home"); }));
                    (void)group.spawn(
                        pace::http1::serve(
                            api,
                            [&](pace::http::request request)
                            {
                                requests.push_back(std::move(request));
                                return pace::http::text("api");
                            }
                        )
                    );
                    pace::http1::connection client(co_await pace::tcp::connect(site));
                    auto post = get("EXAMPLE.TEST.:8080", "/api/item?q=1");
                    post.method = "POST";
                    post.chunked = true;
                    post.body = "hello";
                    post.headers.push_back({"Authorization", "Bearer app"});
                    const auto reply = co_await client.request(std::move(post));
                    CHECK(reply.body == "api");
                    REQUIRE(requests.size() == 1);
                    CHECK(requests.front().method == "POST");
                    CHECK(requests.front().target == "/api/item?q=1");
                    CHECK(requests.front().body == "hello");
                    CHECK(requests.front().header("Host") == std::format("127.0.0.1:{}", api.local_endpoint().port));
                    CHECK(requests.front().header("Authorization") == "Bearer app");

                    // A path prefix ends at a segment boundary. Exact hosts win over longer generic routes.
                    CHECK((co_await client.request(get("example.test", "/apix"))).body == "home");
                    CHECK((co_await client.request(get("example.test", "/api/private/deep"))).body == "home");
                    CHECK((co_await client.request(get("other.test", "/api/private/deep/"))).body == "api");
                    CHECK((co_await client.request(get("BLOCKED.TEST:1234", "/api/private/deep"))).status == 403);
                    CHECK(requests.size() == 2);
                    CHECK((co_await client.request(get("[::1]:8080", "/ip"))).body == "api");
                    const auto future = co_await raw_head(site, "GET / HTTP/1.1\r\nHost: [v1.example]:443\r\n\r\n");
                    CHECK(future.starts_with("HTTP/1.1 400 "));
                }
            );
        }
    );
}

TEST_CASE("gateway: reverse proxy strips connection and identity fields and rejects non-origin requests")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto backend = pace::tcp::listen(io, {"127.0.0.1", 0});
            co_await with_site(
                std::format(
                    "target = \"127.0.0.1:{}\"\nmax_request_bytes = 1048576\nmax_response_bytes = 8388608\n",
                    backend.local_endpoint().port
                ),
                [&](pace::task_group& group, node::edge_node&, const pace::tcp::endpoint& site) -> pace::task<void>
                {
                    (void)group.spawn(
                        [&]() -> pace::task<void>
                        {
                            auto peer = co_await backend.accept();
                            const auto head = co_await read_request_head(peer);
                            CHECK(head.find("private-value") == std::string::npos);
                            CHECK(head.find("end-to-end") != std::string::npos);
                            co_await peer.write_all(
                                pace::as_bytes(
                                    "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close, X-Local\r\n"
                                    "X-Local: private-value\r\nProxy-Authenticate: private-value\r\nX-App: "
                                    "end-to-end\r\n\r\n"
                                )
                            );
                            auto oversized = co_await backend.accept();
                            (void)co_await read_request_head(oversized);
                            co_await oversized.write_all(
                                pace::as_bytes("HTTP/1.1 200 OK\r\nContent-Length: 8388609\r\n\r\n")
                            );
                        }
                    );
                    const auto response = co_await raw_head(
                        site,
                        "GET / HTTP/1.1\r\nHost: site.test\r\nX-Hop: private-value\r\nConnection: X-Hop, close\r\n"
                        "X-Forwarded-Host: private-value\r\nForwarded: private-value\r\nX-Real-IP: private-value\r\n"
                        "X_Forwarded_For: private-value\r\nProxy-Authorization: private-value\r\nX-App: "
                        "end-to-end\r\n\r\n"
                    );
                    CHECK(response.starts_with("HTTP/1.1 200 "));
                    CHECK(response.find("private-value") == std::string::npos);
                    CHECK(response.find("end-to-end") != std::string::npos);
                    const auto large = co_await raw_head(site, "GET / HTTP/1.1\r\nHost: site.test\r\n\r\n");
                    CHECK(large.starts_with("HTTP/1.1 502 "));

                    for (const auto* request :
                         {"GET http://site.test/ HTTP/1.1\r\nHost: site.test\r\n\r\n",
                          "GET / HTTP/1.1\r\nHost: site.test\r\nHost: other.test\r\n\r\n",
                          "GET /api/%2e%2e/private HTTP/1.1\r\nHost: site.test\r\n\r\n",
                          "GET / HTTP/1.1\r\nHost: site.test\r\nConnection: Upgrade\r\nUpgrade: other\r\n\r\n",
                          "GET / HTTP/1.1\r\nHost: site.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                          "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: bogus\r\n\r\n",
                          "GET / HTTP/1.1\r\nHost: site.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                          "Upgrade: other\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: "
                          "dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
                          "GET / HTTP/1.1\r\nHost: site.test\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n"
                          "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
                          "GET / HTTP/1.1\r\nHost: site.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"})
                    {
                        INFO(request);
                        const auto bad = co_await raw_head(site, request);
                        CHECK(bad.starts_with("HTTP/1.1 400 "));
                    }
                    const auto tunnel =
                        co_await raw_head(site, "CONNECT site.test:443 HTTP/1.1\r\nHost: site.test:443\r\n\r\n");
                    CHECK(tunnel.starts_with("HTTP/1.1 405 "));
                    const auto too_big = co_await raw_head(
                        site,
                        "POST / HTTP/1.1\r\nHost: site.test\r\nContent-Length: 1048577\r\n\r\n"
                    );
                    CHECK(too_big.starts_with("HTTP/1.1 413 "));
                    std::string fields = "GET / HTTP/1.1\r\nHost: site.test\r\n";
                    for (int index = 0; index < 100; ++index)
                    {
                        fields += "X-App: 1\r\n";
                    }
                    CHECK((co_await raw_head(site, fields + "\r\n")).starts_with("HTTP/1.1 431 "));
                }
            );
        }
    );
}

TEST_CASE("gateway: HTTPS rotates credentials and routes in place, preserving in-flight requests")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto first = pace::tcp::listen(io, {"127.0.0.1", 0});
            auto second = pace::tcp::listen(io, {"127.0.0.1", 0});
            constexpr auto original = TAUEDGE_TEST_DATA "/tls";
            // Reuse the other loopback identity and its independent CA to prove new handshakes change certificate.
            constexpr auto rotated = TAUEDGE_TEST_DATA "/../../../deps/src/tau_tide/tau_proxy/tests/hysteria2/data";
            const auto settings = [](std::string_view identity, const pace::tcp::listener& listener)
            {
                return std::format(
                    R"(
[inbound.tls]
enabled = true
certificate_path = "{0}/localhost.pem"
key_path = "{0}/localhost.key"

[[inbound.routes]]
host = "localhost"
path = "/health"
target = "127.0.0.1:{1}"
)",
                    identity,
                    listener.local_endpoint().port
                );
            };
            co_await with_site(
                settings(original, first),
                [&](pace::task_group& group,
                    node::edge_node& running,
                    const pace::tcp::endpoint& site) -> pace::task<void>
                {
                    (void)group.spawn(pace::http1::serve(second, [] { return pace::http::text("second"); }));
                    const auto connect = [&](std::string_view identity) -> pace::task<pace::http1::secure_connection>
                    {
                        pace::tls::config tls;
                        tls.alpn = {"http/1.1"};
                        tls.trust = pace::crypto::trust_store(pace::crypto::trust_roots::none)
                                        .with_roots_from_pem_file(std::format("{}/ca.pem", identity));
                        auto connection = co_await pace::tls::connect(io, tls, site, "localhost");
                        CHECK(connection.peer_verified());
                        CHECK(connection.selected_protocol() == "http/1.1");
                        co_return pace::http1::secure_connection(std::move(connection));
                    };
                    auto client = co_await connect(original);
                    CHECK((co_await client.request(get("localhost", "/unknown"))).status == 404);
                    auto pending = group.spawn(
                        [held = std::move(client)]() mutable -> pace::task<pace::http1::secure_connection>
                        {
                            CHECK((co_await held.request(get("localhost", "/health"))).body == "first");
                            co_return std::move(held);
                        }
                    );
                    auto upstream = co_await first.accept();
                    (void)co_await read_request_head(upstream);
                    const auto result = co_await running.apply(site_config(settings(rotated, second)));
                    REQUIRE_MESSAGE(result.applied, result.error);
                    CHECK(result.updated == std::vector<std::string>{"web"});
                    CHECK(result.restarted.empty());
                    REQUIRE(running.listening("web"));
                    CHECK(running.listening("web")->port == site.port);

                    co_await upstream.write_all(pace::as_bytes("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst"));
                    auto resumed = co_await std::move(pending);
                    CHECK((co_await resumed.request(get("localhost", "/health"))).body == "second");
                    auto fresh = co_await connect(rotated);
                    CHECK((co_await fresh.request(get("localhost", "/health"))).body == "second");
                }
            );
        }
    );
}

TEST_CASE("gateway: stopping the reverse proxy cancels a pending upstream response")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto backend = pace::tcp::listen(io, {"127.0.0.1", 0});
            pace::tcp::stream peer(io);
            pace::tcp::stream client(io);
            co_await with_site(
                std::format("target = \"127.0.0.1:{}\"\n", backend.local_endpoint().port),
                [&](pace::task_group&, node::edge_node&, const pace::tcp::endpoint& site) -> pace::task<void>
                {
                    client = co_await pace::tcp::connect(site);
                    co_await client.write_all(pace::as_bytes("GET / HTTP/1.1\r\nHost: site.test\r\n\r\n"));
                    peer = co_await backend.accept();
                    (void)co_await read_request_head(peer);
                }
            );
            CHECK(
                co_await pace::with_deadline(pace::deadline::after(5s), failure_of(peer.read_exact(1)))
                == std::errc::connection_reset
            );
        }
    );
}

TEST_CASE("gateway: PACE isolates origin connections by client, Host and routing generation")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto backend = pace::tcp::listen(io, {"127.0.0.1", 0});
            auto settings = std::format("target = \"127.0.0.1:{}\"\n", backend.local_endpoint().port);
            settings += R"(
[[route.rules]]
domain = ["blocked.test"]
action = "reject"
)";
            co_await with_site(
                settings,
                [&](pace::task_group& group,
                    node::edge_node& running,
                    const pace::tcp::endpoint& site) -> pace::task<void>
                {
                    (void)group.spawn(
                        [&]() -> pace::task<void>
                        {
                            for (unsigned id = 1;; ++id)
                            {
                                auto peer = co_await backend.accept();
                                (void)group.spawn(
                                    pace::http1::serve_connection(
                                        std::move(peer),
                                        [id] { return pace::http::text(std::to_string(id)); }
                                    )
                                );
                            }
                        }
                    );
                    pace::http1::connection a(co_await pace::tcp::connect(site));
                    pace::http1::connection b(co_await pace::tcp::connect(site));
                    CHECK((co_await a.request(get("one.test", "/"))).body == "1");
                    CHECK((co_await a.request(get("two.test", "/"))).body == "2");
                    CHECK((co_await b.request(get("one.test", "/"))).body == "3");
                    CHECK((co_await a.request(get("blocked.test", "/"))).status == 403);
                    CHECK((co_await a.request(get("ONE.test.:80", "/again"))).body == "1");

                    auto updated = co_await running.apply(site_config(settings + R"(
[[route.rules]]
domain = ["other.test"]
action = "reject"
)"));
                    REQUIRE_MESSAGE(updated.applied, updated.error);
                    CHECK((co_await a.request(get("one.test", "/"))).body == "4");
                    CHECK((co_await a.request(get("one.test", "/again"))).body == "4");

                    // Dynamic routes must re-enter admission for every request, even on one client.
                    auto dynamic = co_await running.apply(site_config(settings + R"(
[route]
resolve_strategy = "ipv4_only"

[[dns.servers]]
tag = "local"
address = "udp://127.0.0.1:5353"
)"));
                    REQUIRE_MESSAGE(dynamic.applied, dynamic.error);
                    CHECK((co_await a.request(get("one.test", "/"))).body == "5");
                    CHECK((co_await a.request(get("blocked.test", "/"))).status == 403);
                    CHECK((co_await a.request(get("one.test", "/again"))).body == "6");
                }
            );
        }
    );
}

TEST_CASE("gateway: bounded fills cannot repopulate an invalidated site or object")
{
    using namespace tau::edge;
    using namespace services::gateway;
    pace::run(
        [](pace::io_context&) -> pace::task<void>
        {
            asset_cache cache(8192, 4096, 60s);
            site_statistics counters;
            const http_scope scope{1, "direct"};
            const session_meta session{.destination = {"127.0.0.1", 1234}, .registered_origin = "primary"};
            http_origin origin{session.destination, session.registered_origin, 3, 4};
            const auto file = get("cdn.test", "/download");
            std::string streamed;
            auto output = pace::http::detail::body_access::writer(
                [](pace::http::response, std::optional<std::size_t>) -> pace::task<void> { co_return; },
                [&streamed](std::string_view bytes) -> pace::task<void>
                {
                    streamed.append(bytes);
                    co_return;
                },
                nullptr,
                [](pace::http::header_map) -> pace::task<void> { co_return; }
            );
            auto fill = [&](asset_exchange& exchange, std::string_view bytes) -> pace::task<void>
            {
                auto writer = exchange.observe(output);
                pace::http::response head;
                head.headers.push_back({"Cache-Control", "public, max-age=60"});
                co_await writer.start(std::move(head), bytes.size());
                co_await writer.write(bytes);
                co_await writer.finish();
            };
            {
                asset_exchange slow(cache, counters);
                REQUIRE_FALSE(slow.lookup(scope, session, origin, file));
                asset_exchange duplicate(cache, counters);
                REQUIRE_FALSE(duplicate.lookup(scope, session, origin, file));
                co_await fill(duplicate, "duplicate");
                duplicate.commit(true);
                CHECK(cache.storage().entries == 0);

                ++origin.object_version;
                asset_exchange newer(cache, counters);
                REQUIRE_FALSE(newer.lookup(scope, session, origin, file));
                asset_exchange extra(cache, counters);
                REQUIRE_FALSE(extra.lookup(scope, session, origin, get("cdn.test", "/other")));
                co_await fill(extra, "over-budget");
                extra.commit(true);
                CHECK(counters.fill_skips == 2);
                co_await fill(newer, "current");
                newer.commit(true);
                co_await fill(slow, "late");
                slow.commit(false);
                CHECK(counters.stale_fills == 1);
                CHECK(streamed == "duplicateover-budgetcurrentlate");
                CHECK(cache.storage().entries == 1);
                CHECK(cache.storage().bytes <= 8192);
            }

            asset_exchange hit(cache, counters);
            auto result = hit.lookup(scope, session, origin, file);
            REQUIRE(result);
            CHECK(result->body == "current");
            ++origin.site_version;
            asset_exchange restamped(cache, counters);
            REQUIRE_FALSE(restamped.lookup(scope, session, origin, file));
            co_await fill(restamped, "updated");
            restamped.commit(true);
            CHECK(cache.storage().entries == 2);
            CHECK(counters.cache_hits == 1);
            CHECK(counters.cache_misses == 5);
        }
    );
}

TEST_CASE("gateway: origin changes during a fill fence stale writes and preserve request counters")
{
    using namespace tau::edge;
    using namespace services::gateway;

    struct directory final : session_handler
    {
        http_origin current;
        bool busy = false;

        std::optional<http_origin> select_origin(std::span<const std::string>, std::string_view) const override
        {
            return current;
        }

        bool origin_current(const http_origin& selected, std::string_view path) const override
        {
            return selected.object_version == current.object_version && selected.site_version == current.site_version
                   && path == "/asset";
        }

        bool origin_started(const http_origin&) noexcept override
        {
            return !busy;
        }

        pace::task<std::optional<http_scope>> authorize_http(session_meta, std::string) override
        {
            co_return http_scope{1, "direct"};
        }

        pace::task<std::unique_ptr<stream>> connect_stream(session_meta session, std::string) override
        {
            pace::tcp::endpoint endpoint{session.destination.host, session.destination.port};
            co_return make_stream(co_await pace::tcp::connect(endpoint));
        }

        pace::task<void> handle_stream(session_meta, std::unique_ptr<stream>) override
        {
            co_return;
        }

        pace::task<void> handle_datagram(session_meta, std::unique_ptr<datagram_session>) override
        {
            co_return;
        }
    };

    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto backend = pace::tcp::listen(io, {"127.0.0.1", 0});
            directory handler;
            handler.current = {{"127.0.0.1", backend.local_endpoint().port}, "primary", 2, 5};
            reverse_proxy_options options;
            auto& destination = options.routes.emplace_back().destination;
            destination.tunnels.push_back({"primary"});
            destination.cache = std::make_shared<asset_cache>(8192, 4096, 60s);
            auto listener = make_reverse_proxy(io, "web", {"127.0.0.1", 0}, std::move(options), handler);
            auto& site = dynamic_cast<http_publisher&>(*listener);
            pace::tcp::endpoint endpoint{"127.0.0.1", listener->bound_address().port};
            co_await pace::with_task_group(
                {.deadline = pace::deadline::after(10s)},
                [&](pace::task_group& group) -> pace::task<void>
                {
                    auto running = group.spawn(listener->run());
                    (void)group.spawn(
                        [&]() -> pace::task<void>
                        {
                            for (int i = 0; i < 3; ++i)
                            {
                                auto peer = co_await backend.accept();
                                (void)co_await read_request_head(peer);
                                CHECK(site.statistics().pending == 1);
                                if (i == 0)
                                {
                                    ++handler.current.object_version;
                                }
                                const auto response = std::format(
                                    "HTTP/1.1 {}\r\nContent-Length: 2\r\nCache-Control: public, "
                                    "max-age=60\r\nConnection: close\r\n\r\nv{}",
                                    i == 2 ? "500 Error" : "200 OK",
                                    i
                                );
                                co_await peer.write_all(pace::as_bytes(response));
                            }
                        }
                    );
                    pace::http1::connection client(co_await pace::tcp::connect(endpoint));
                    CHECK((co_await client.request(get("site.test", "/asset"))).body == "v0");
                    CHECK((co_await client.request(get("site.test", "/asset"))).body == "v1");
                    handler.busy = true;
                    CHECK((co_await client.request(get("site.test", "/asset"))).body == "v1");
                    ++handler.current.site_version;
                    CHECK((co_await client.request(get("site.test", "/asset"))).status == 503);
                    handler.busy = false;
                    CHECK((co_await client.request(get("site.test", "/asset"))).status == 500);
                    listener->stop();
                    co_await std::move(running);
                }
            );
            const auto stats = site.statistics();
            CHECK(stats.pending == 0);
            CHECK(stats.upstream_requests == 3);
            CHECK(stats.upstream_errors == 1);
            CHECK(stats.cache_hits == 1);
            CHECK(stats.cache_entries == 1);
            CHECK(stats.stale_fills == 1);
        }
    );
}

TEST_CASE("gateway: a warm public asset is reauthorized and generation scoped on a live connection")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto backend = pace::tcp::listen(io, {"127.0.0.1", 0});
            auto settings = std::format(
                R"(
[[inbound.routes]]
path = "/"
target = "127.0.0.1:{}"
cache = {{ max_bytes = 1048576 }}
)",
                backend.local_endpoint().port
            );
            co_await with_site(
                settings,
                [&](pace::task_group& group,
                    node::edge_node& running,
                    const pace::tcp::endpoint& site) -> pace::task<void>
                {
                    (void)group.spawn(
                        [&]() -> pace::task<void>
                        {
                            for (auto body : {"v1", "v2"})
                            {
                                auto peer = co_await backend.accept();
                                (void)co_await read_request_head(peer);
                                auto response = std::format(
                                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n"
                                    "Cache-Control: public, max-age=60\r\nConnection: close\r\n\r\n{}",
                                    body
                                );
                                co_await peer.write_all(pace::as_bytes(response));
                            }
                        }
                    );
                    pace::http1::connection client(co_await pace::tcp::connect(site));
                    CHECK((co_await client.request(get("site.test", "/asset"))).body == "v1");
                    auto hit = co_await client.request(get("site.test", "/asset"));
                    REQUIRE(hit.body == "v1");
                    CHECK_FALSE(hit.header("age").empty());
                    auto denied = co_await running.apply(site_config(settings + R"(
[[route.rules]]
domain = ["site.test"]
action = "reject"
)"));
                    REQUIRE_MESSAGE(denied.applied, denied.error);
                    CHECK((co_await client.request(get("site.test", "/asset"))).status == 403);
                    auto restored = co_await running.apply(site_config(settings));
                    REQUIRE_MESSAGE(restored.applied, restored.error);
                    CHECK((co_await client.request(get("site.test", "/asset"))).body == "v2");
                }
            );
        }
    );
}

TEST_CASE("gateway: pooled HTTP/1 recovers from an idle FIN and honors policy changes on a live client")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto backend = pace::tcp::listen(io, {"127.0.0.1", 0});
            auto settings = std::format("target = \"127.0.0.1:{}\"\n", backend.local_endpoint().port);
            co_await with_site(
                settings,
                [&](pace::task_group& group,
                    node::edge_node& running,
                    const pace::tcp::endpoint& site) -> pace::task<void>
                {
                    (void)group.spawn(
                        [&]() -> pace::task<void>
                        {
                            for (int i = 0; i < 2; ++i)
                            {
                                auto peer = co_await backend.accept();
                                (void)co_await read_request_head(peer);
                                co_await peer.write_all(
                                    pace::as_bytes("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                                );
                                if (i == 0)
                                {
                                    peer.close();
                                }
                                else
                                {
                                    co_await pace::sleep_for(10s);
                                }
                            }
                        }
                    );
                    pace::http1::connection client(co_await pace::tcp::connect(site));
                    CHECK((co_await client.request(get("site.test", "/a"))).body == "ok");
                    CHECK((co_await client.request(get("site.test", "/b"))).body == "ok");
                    auto result = co_await running.apply(site_config(settings + R"(
[[route.rules]]
domain = ["site.test"]
action = "reject"
)"));
                    REQUIRE_MESSAGE(result.applied, result.error);
                    CHECK((co_await client.request(get("site.test", "/c"))).status == 403);
                }
            );
        }
    );
}

TEST_CASE("gateway: WebSocket validates selected protocol and relays buffered bytes on both legs")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto backend = pace::tcp::listen(io, {"127.0.0.1", 0});
            co_await with_site(
                std::format(
                    "target = \"http://127.0.0.1:{}\"\nmax_response_bytes = 2\n",
                    backend.local_endpoint().port
                ),
                [&](pace::task_group& group, node::edge_node&, const pace::tcp::endpoint& site) -> pace::task<void>
                {
                    constexpr auto request =
                        "GET /ws HTTP/1.1\r\nHost: site.test\r\nConnection: keep-alive, Upgrade\r\nUpgrade: "
                        "websocket\r\n"
                        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n"
                        "Sec-WebSocket-Protocol: echo\r\n\r\n";
                    auto origin = group.spawn(
                        [&]() -> pace::task<void>
                        {
                            const std::string head =
                                "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade, X-Hop\r\n"
                                "Upgrade: websocket\r\nX-Hop: discard\r\nSec-WebSocket-Accept: "
                                "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"
                                "Sec-WebSocket-Protocol: ";
                            auto oversized = co_await backend.accept();
                            (void)co_await read_request_head(oversized);
                            co_await oversized.write_all(
                                pace::as_bytes("HTTP/1.1 403 Forbidden\r\nContent-Length: 3\r\n\r\nbad")
                            );
                            auto rejected = co_await backend.accept();
                            (void)co_await read_request_head(rejected);
                            auto wrong = head + "Echo\r\n\r\n";
                            co_await rejected.write_all(pace::as_bytes(wrong));
                            auto peer = co_await backend.accept();
                            (void)co_await read_request_head(peer);
                            auto accepted = head + "echo\r\n\r\n\x81\x02hi";
                            co_await peer.write_all(pace::as_bytes(accepted));
                            CHECK(tau::edge::testing::to_text(co_await peer.read_exact(6)) == "\x81\x80mask");
                        }
                    );
                    // The refusal body is bounded, a bad subprotocol fails, and upgraded frames bypass HTTP limits.
                    CHECK((co_await raw_head(site, request)).starts_with("HTTP/1.1 502 "));
                    CHECK((co_await raw_head(site, request)).starts_with("HTTP/1.1 502 "));
                    auto client = co_await pace::tcp::connect(site);
                    auto early = std::string(request) + "\x81\x80mask";
                    co_await client.write_all(pace::as_bytes(early));
                    auto head = co_await read_request_head(client);
                    CHECK(head.starts_with("HTTP/1.1 101 "));
                    CHECK(head.find("discard") == std::string::npos);
                    CHECK(tau::edge::testing::to_text(co_await client.read_exact(4)) == "\x81\x02hi");
                    co_await std::move(origin);
                }
            );
        }
    );
}

TEST_CASE("gateway: a partial HTTP/1 response on a reused socket is never replayed")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto backend = pace::tcp::listen(io, {"127.0.0.1", 0});
            co_await with_site(
                std::format("target = \"127.0.0.1:{}\"\n", backend.local_endpoint().port),
                [&](pace::task_group& group, node::edge_node&, const pace::tcp::endpoint& site) -> pace::task<void>
                {
                    (void)group.spawn(
                        [&]() -> pace::task<void>
                        {
                            auto peer = co_await backend.accept();
                            (void)co_await read_request_head(peer);
                            co_await peer.write_all(pace::as_bytes("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"));
                            (void)co_await read_request_head(peer);
                            co_await peer.write_all(pace::as_bytes("HTTP/1.1 200 OK\r\nX-Partial: "));
                            co_await peer.shutdown_write();
                            auto replay = co_await backend.accept();
                            (void)co_await read_request_head(replay);
                            co_await replay.write_all(pace::as_bytes("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"));
                        }
                    );
                    pace::http1::connection client(co_await pace::tcp::connect(site));
                    CHECK((co_await client.request(get("site.test", "/a"))).status == 200);
                    CHECK((co_await client.request(get("site.test", "/b"))).status == 502);
                }
            );
        }
    );
}
