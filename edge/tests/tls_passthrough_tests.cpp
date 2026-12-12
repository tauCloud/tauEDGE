// End-to-end TLS, with only the backend holding a server identity.
#include <pace/crypto/certificates.hpp>
#include <pace/net.hpp>
#include <pace/runtime.hpp>
#include <pace/tls.hpp>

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

using namespace std::chrono_literals;

namespace
{
namespace config = tau::edge::config;
namespace node = tau::edge::node;

struct backend
{
    pace::tcp::listener listener;
    std::string label;
    std::vector<std::string> names;
    int accepted = 0;

    pace::task<void> serve()
    {
        pace::tls::config tls;
        tls.identity = pace::crypto::credentials::from_pem_files(
            TAUEDGE_TEST_DATA "/tls/localhost.pem",
            TAUEDGE_TEST_DATA "/tls/localhost.key"
        );
        tls.alpn = {"tau-test"};
        for (;;)
        {
            auto peer = co_await listener.accept();
            ++accepted;
            pace::tls::stream secured(std::move(peer), tls, pace::tls::role::server);
            co_await secured.handshake();
            names.push_back(secured.server_name());
            const auto data = co_await pace::read_exact(secured, 4);
            CHECK(pace::as_string_view(data) == "ping");
            co_await secured.write_all(pace::as_bytes(label));
        }
    }
};

pace::task<pace::tls::stream> handshake(const pace::tcp::endpoint& gateway, std::string name)
{
    pace::tls::config tls;
    tls.alpn = {"tau-test"};
    tls.trust = pace::crypto::trust_store(pace::crypto::trust_roots::none)
                    .with_roots_from_pem_file(TAUEDGE_TEST_DATA "/tls/ca.pem");
    // Verify the backend certificate for localhost independently of the SNI used to select its route.
    tls.server_name = std::move(name);
    co_return co_await pace::tls::connect(pace::this_context(), std::move(tls), gateway, "localhost");
}

pace::task<void> expect_backend(const pace::tcp::endpoint& gateway, std::string name, const backend& expected)
{
    auto secure = co_await handshake(gateway, name);
    CHECK(secure.peer_verified());
    CHECK(secure.selected_protocol() == "tau-test");
    co_await secure.write_all(pace::as_bytes("ping"));
    const auto response = co_await pace::read_exact(secure, expected.label.size());
    CHECK(pace::as_string_view(response) == expected.label);
    REQUIRE_FALSE(expected.names.empty());
    CHECK(expected.names.back() == name);
}

pace::task<void> expect_rejected(const pace::tcp::endpoint& gateway, std::string name)
{
    std::error_code failure;
    try
    {
        (void)co_await pace::with_deadline(pace::deadline::after(3s), handshake(gateway, std::move(name)));
    }
    catch (const std::system_error& error)
    {
        failure = error.code();
    }
    REQUIRE(failure);
    CHECK(failure != std::errc::timed_out);
    CHECK(failure != std::errc::operation_canceled);
}

pace::task<void> exercise(pace::io_context& io, bool fallback)
{
    backend api{pace::tcp::listen(io, {"127.0.0.1", 0}), "api", {}};
    backend home{pace::tcp::listen(io, {"127.0.0.1", 0}), "home", {}};
    const auto settings = std::format(
        R"(
[node]
id = "sni"
services = ["gateway"]

[[inbound]]
tag = "edge"
type = "tls_passthrough"
listen = "127.0.0.1:0"
{0}

[[inbound.routes]]
host = "Api.Test"
target = "127.0.0.1:{1}"

[[inbound.routes]]
host = "blocked.test"
target = "127.0.0.1:{1}"

[[outbound]]
tag = "direct"
type = "direct"

[[route.rules]]
inbound = ["edge"]
protocol = ["tls"]
domain = ["blocked.test"]
action = "reject"
)",
        fallback ? std::format("target = \"127.0.0.1:{}\"", home.listener.local_endpoint().port) : "",
        api.listener.local_endpoint().port
    );
    auto parsed = config::parse(settings);
    REQUIRE_MESSAGE(parsed, (parsed ? "" : parsed.error().front().message));
    const auto problems = config::validate(*parsed);
    REQUIRE_MESSAGE(problems.empty(), (problems.empty() ? "" : problems.front().message));
    pace::runtime workers(1);
    auto created = node::edge_node::create(std::make_shared<const config::edge_config>(std::move(*parsed)));
    REQUIRE_MESSAGE(created, (created ? "" : created.error()));
    auto& running = **created;
    co_await pace::with_task_group(
        {.deadline = pace::deadline::after(15s)},
        [&](pace::task_group& group) -> pace::task<void>
        {
            (void)group.spawn(api.serve());
            (void)group.spawn(home.serve());
            auto serving = group.spawn(running.run(workers));
            while (!running.listening("edge"))
            {
                co_await pace::yield();
            }
            const auto gateway = *running.listening("edge");
            co_await expect_rejected(gateway, "blocked.test");
            if (fallback)
            {
                co_await expect_backend(gateway, "unknown.test", home);
                co_await expect_backend(gateway, "", home);
            }
            else
            {
                co_await expect_rejected(gateway, "unknown.test");
                co_await expect_rejected(gateway, "");
            }
            co_await expect_backend(gateway, "api.test", api);
            CHECK(api.accepted == 1);
            CHECK(home.accepted == (fallback ? 2 : 0));
            running.stop();
            co_await std::move(serving);
            group.cancel();
        }
    );
}
} // namespace

TEST_CASE("gateway: TLS passthrough routes by SNI and rejects denied, unknown and absent names")
{
    pace::run([](pace::io_context& io) { return exercise(io, false); });
}

TEST_CASE("gateway: TLS passthrough uses the fallback for unmatched names and still enforces routing policy")
{
    pace::run([](pace::io_context& io) { return exercise(io, true); });
}
