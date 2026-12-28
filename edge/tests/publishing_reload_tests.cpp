// Exercise publication changes through a live node. A bind to port zero makes an unintended rebind visible.
#include <pace/http1/protocol.hpp>
#include <pace/net.hpp>
#include <pace/runtime.hpp>
#include <pace/tls.hpp>
#include "config_test_support.hpp"
#include "inbound_test_support.hpp"
#include "tls_test_support.hpp"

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
#include <edge/core/detail/local_file.hpp>
#include <edge/node/node.hpp>

using namespace std::chrono_literals;

namespace
{
namespace config = tau::edge::config;
namespace node = tau::edge::node;
namespace fs = std::filesystem;
using namespace tau::edge::testing;

const fs::path identity = TAUEDGE_TEST_DATA "/tls";
const fs::path replacement = TAUEDGE_TEST_DATA "/rotated";

std::shared_ptr<config::edge_config> publisher(std::string type)
{
    auto settings = std::make_shared<config::edge_config>();
    settings->node.id = "publishing";
    settings->node.services = std::vector<std::string>{"gateway"};
    auto& inbound = settings->inbound.emplace_back();
    inbound.type = std::move(type);
    inbound.tag = "site";
    inbound.listen = "127.0.0.1:0";
    return settings;
}

std::string address(const pace::tcp::listener& listener)
{
    return std::format("127.0.0.1:{}", listener.local_endpoint().port);
}

template <class Body>
pace::task<void> with_publisher(std::shared_ptr<const config::edge_config> settings, Body body)
{
    pace::runtime workers(1);
    auto created = node::edge_node::create(std::move(settings), {.tun = false});
    REQUIRE_MESSAGE(created, (created ? "" : created.error()));
    auto& running = **created;
    co_await pace::with_task_group(
        {.deadline = pace::deadline::after(15s)},
        [&](pace::task_group& group) -> pace::task<void>
        {
            auto service = group.spawn(running.run(workers));
            while (!running.listening("site"))
            {
                co_await pace::yield();
            }
            const auto endpoint = *running.listening("site");
            REQUIRE(endpoint.port != 0);
            co_await body(group, running, endpoint);
            running.stop();
            co_await std::move(service);
            group.cancel();
        }
    );
}

void check_in_place(
    const node::apply_result& result,
    const node::edge_node& running,
    const pace::tcp::endpoint& endpoint
)
{
    REQUIRE_MESSAGE(result.applied, result.error);
    CHECK(result.started.empty());
    CHECK(result.stopped.empty());
    CHECK(result.restarted.empty());
    CHECK(result.updated == std::vector<std::string>{"site"});
    REQUIRE(running.listening("site"));
    CHECK(running.listening("site")->port == endpoint.port);
}

pace::http::request get(std::string path)
{
    return {.method = "GET", .target = std::move(path), .headers = {{"Host", "localhost"}}};
}

pace::task<pace::tls::stream> connect_tls(const pace::tcp::endpoint& site, const fs::path& trusted, std::string sni)
{
    pace::tls::config tls;
    tls.server_name = std::move(sni);
    tls.alpn = {"http/1.1"};
    tls.trust = pace::crypto::trust_store(pace::crypto::trust_roots::none)
                    .with_roots_from_pem_file((trusted / "ca.pem").string());
    auto secured = co_await pace::tls::connect(pace::this_context(), std::move(tls), site, "localhost");
    REQUIRE(secured.peer_verified());
    co_return std::move(secured);
}
} // namespace

TEST_CASE("publishing reload: HTTP route and default backend changes reach a keep-alive connection")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto home = pace::tcp::listen(io, {"127.0.0.1", 0});
            auto api = pace::tcp::listen(io, {"127.0.0.1", 0});
            auto original = publisher("reverse_proxy");
            auto& inbound = original->inbound.front();
            inbound.target = address(home);
            inbound.routes.emplace().push_back({"localhost", "/api", address(api)});
            co_await with_publisher(
                original,
                [&](pace::task_group& group,
                    node::edge_node& running,
                    const pace::tcp::endpoint& site) -> pace::task<void>
                {
                    (void)group.spawn(pace::http1::serve(home, [] { return pace::http::text("home"); }));
                    (void)group.spawn(pace::http1::serve(api, [] { return pace::http::text("api"); }));
                    pace::http1::connection client(co_await pace::tcp::connect(site));
                    CHECK((co_await client.request(get("/api/items"))).body == "api");
                    CHECK((co_await client.request(get("/"))).body == "home");
                    auto next = std::make_shared<config::edge_config>(*original);
                    auto& updated = next->inbound.front();
                    std::swap(*updated.target, updated.routes->front().target);
                    check_in_place(co_await running.apply(next), running, site);
                    CHECK((co_await client.request(get("/api/items"))).body == "home");
                    CHECK((co_await client.request(get("/"))).body == "api");
                }
            );
        }
    );
}

#ifndef _WIN32
TEST_CASE("publishing: replacement detaches an old snapshot but multiple links remain invalid")
{
    namespace files = tau::edge::detail::files;
    temp_directory dir;
    const auto path = dir.write("current", "original");
    const files::local_file reader(path, files::local_file::mode::reader, "test");
    fs::rename(dir.write("next", "updated"), path);
    CHECK_THROWS_AS((void)reader.read(16), files::unlinked_snapshot);
    const files::local_file fresh(path, files::local_file::mode::reader, "test");
    CHECK(fresh.read(16) == "updated");
    fs::create_hard_link(path, dir.path() / "other");
    CHECK_THROWS_WITH((void)fresh.read(16), "test: invalid lock file");
}
#endif

TEST_CASE("publishing reload: invalid same-path certificate rolls back and the same configuration can rotate keys")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            temp_directory files;
            const auto install = [&](const fs::path& source)
            {
                for (const auto* name : {"localhost.pem", "localhost.key"})
                {
                    fs::copy_file(source / name, files.path() / name, fs::copy_options::overwrite_existing);
                }
            };
            install(identity);
            auto backend = pace::tcp::listen(io, {"127.0.0.1", 0});
            auto original = publisher("reverse_proxy");
            auto& inbound = original->inbound.front();
            inbound.target = address(backend);
            auto& tls = inbound.tls.emplace();
            tls.certificate_path = (files.path() / "localhost.pem").string();
            tls.key_path = (files.path() / "localhost.key").string();
            co_await with_publisher(
                original,
                [&](pace::task_group& group,
                    node::edge_node& running,
                    const pace::tcp::endpoint& site) -> pace::task<void>
                {
                    (void)group.spawn(pace::http1::serve(backend, [] { return pace::http::text("ready"); }));
                    pace::http1::secure_connection existing(co_await connect_tls(site, identity, "localhost"));
                    CHECK((co_await existing.request(get("/"))).body == "ready");
                    const auto generation = running.generation();
                    files.write("localhost.pem", "not a certificate\n");
                    const auto failed = co_await running.apply(original);
                    REQUIRE_FALSE(failed.applied);
                    CHECK_FALSE(failed.error.empty());
                    CHECK(failed.updated.empty());
                    CHECK(failed.restarted.empty());
                    CHECK(running.generation() == generation);
                    CHECK((co_await existing.request(get("/"))).body == "ready");
                    // A new handshake still uses the last successfully loaded credentials.
                    pace::http1::secure_connection retained(co_await connect_tls(site, identity, "localhost"));
                    CHECK((co_await retained.request(get("/"))).body == "ready");

                    install(identity);
                    const auto restored = co_await running.apply(original);
                    REQUIRE_MESSAGE(restored.applied, restored.error);
                    CHECK(restored.restarted.empty());
                    install(replacement);
                    check_in_place(co_await running.apply(original), running, site);
                    // Only the new CA is trusted here. A stale in-memory certificate cannot pass.
                    pace::http1::secure_connection fresh(co_await connect_tls(site, replacement, "localhost"));
                    CHECK((co_await fresh.request(get("/"))).body == "ready");
                    CHECK((co_await existing.request(get("/"))).body == "ready");
                }
            );
        }
    );
}

TEST_CASE("publishing reload: an SNI route update affects only new TLS handshakes")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto first = pace::tcp::listen(io, {"127.0.0.1", 0});
            auto second = pace::tcp::listen(io, {"127.0.0.1", 0});
            const auto first_count = std::make_shared<int>(0);
            const auto second_count = std::make_shared<int>(0);
            auto original = publisher("tls_passthrough");
            original->inbound.front().routes.emplace().push_back({"site.test", "/", address(first)});
            auto next = std::make_shared<config::edge_config>(*original);
            next->inbound.front().routes->front().target = address(second);
            co_await with_publisher(
                original,
                [&](pace::task_group& group,
                    node::edge_node& running,
                    const pace::tcp::endpoint& site) -> pace::task<void>
                {
                    pace::tls::config tls;
                    tls.identity = pace::crypto::credentials::from_pem_files(certificate_file(), key_file());
                    tls.alpn = {"http/1.1"};
                    (void)group.spawn(serve_site(std::move(first), tls, first_count));
                    (void)group.spawn(serve_site(std::move(second), tls, second_count));
                    auto existing = co_await connect_tls(site, identity, "site.test");
                    CHECK(co_await echo_once(existing, "before") == "before");
                    CHECK(*first_count == 1);
                    CHECK(*second_count == 0);
                    check_in_place(co_await running.apply(next), running, site);
                    auto fresh = co_await connect_tls(site, identity, "site.test");
                    CHECK(co_await echo_once(fresh, "after") == "after");
                    CHECK(co_await echo_once(existing, "still connected") == "still connected");
                    CHECK(*first_count == 1);
                    CHECK(*second_count == 1);
                }
            );
        }
    );
}

TEST_CASE("publishing reload: changing a document root is atomic on a keep-alive connection")
{
    pace::run(
        [](pace::io_context&) -> pace::task<void>
        {
            temp_directory first, second;
            first.write("index.html", "original");
            second.write("index.html", "replacement");
            auto original = publisher("reverse_proxy");
            original->inbound.front().files.emplace().root = first.path().string();
            co_await with_publisher(
                original,
                [&](pace::task_group&, node::edge_node& running, const pace::tcp::endpoint& site) -> pace::task<void>
                {
                    pace::http1::connection client(co_await pace::tcp::connect(site));
                    CHECK((co_await client.request(get("/"))).body == "original");
                    const auto generation = running.generation();
                    auto invalid = std::make_shared<config::edge_config>(*original);
                    invalid->inbound.front().files->root = (first.path() / "missing").string();
                    const auto rejected = co_await running.apply(invalid);
                    CHECK_FALSE(rejected.applied);
                    CHECK(running.generation() == generation);
                    CHECK((co_await client.request(get("/"))).body == "original");
                    auto next = std::make_shared<config::edge_config>(*original);
                    next->inbound.front().files->root = second.path().string();
                    check_in_place(co_await running.apply(next), running, site);
                    CHECK((co_await client.request(get("/"))).body == "replacement");
                }
            );
        }
    );
}
