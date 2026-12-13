#include <pace/runtime.hpp>
#include "config_test_support.hpp"

#include <algorithm>
#include <chrono>
#include <fstream>
#include <iterator>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include <doctest/doctest.h>
#include <edge/backend/client.hpp>
#include <edge/config/diff.hpp>
#include <edge/node/node.hpp>

namespace
{
using namespace tau::edge;
using namespace std::chrono_literals;

constexpr auto base = R"(
[node]
id = "office"
services = ["gateway"]
[[inbound]]
tag = "site"
type = "tcp"
listen = "127.0.0.1:0"
target = "127.0.0.1:8000"
)";

bool diagnosed(const std::vector<config::problem>& errors, std::string_view path)
{
    return std::ranges::any_of(errors, [path](const auto& problem) { return problem.path == path; });
}
} // namespace

TEST_CASE("backend configuration: relative paths, account merging and safe opt-in across reloads")
{
    testing::temp_directory dir;
    auto file = dir.write("edge.toml", std::string(base) + R"(
[[account]]
id = "team"
quota_bytes = 100
)");
    dir.write("conf.d/access.toml", R"(
[accounting]
state_file = "counts.json"
checkpoint_interval = "500ms"
[backend]
url = "https://panel.invalid/api/v1"
token_file = "token"
ca_file = "trust.pem"
managed = ["limits"]
[[account]]
id = "other"
blocked = true
)");
    auto loaded = config::load(file, node::check);
    REQUIRE(loaded);
    const auto& before = *loaded;
    REQUIRE(before.accounting);
    REQUIRE(before.backend);
    CHECK_FALSE(before.backend->enabled);
    CHECK(before.backend->token_file == (dir.path() / "conf.d" / "token").string());
    CHECK(before.backend->ca_file == (dir.path() / "conf.d" / "trust.pem").string());
    CHECK(before.accounting->state_file == (dir.path() / "conf.d" / "counts.json").string());
    CHECK_FALSE(std::filesystem::exists(before.accounting->state_file));
    REQUIRE(before.account);
    REQUIRE(before.account->size() == 2);
    auto after = before;
    after.account->front().quota_bytes = 25;
    const auto change = config::diff(before, after);
    CHECK(change.accounts_changed);
    CHECK_FALSE(change.empty());
    auto exported = config::to_toml(before);
    REQUIRE(exported);
    REQUIRE(config::parse(*exported) == before);

    after.backend->enabled = true;
    CHECK(diagnosed(node::check(after), "backend"));
    after.account->back().id = "team";
    after.account->front().quota_bytes = 0;
    after.account->front().max_sessions = 0;
    after.accounting.reset();
    after.node.id = "..";
    after.backend->report_interval = "0s";
    after.backend->managed.push_back("limits");
    const auto errors = config::validate(after);
    for (const auto path :
         {"account[1].id",
          "account[0].quota_bytes",
          "account[0].max_sessions",
          "accounting.state_file",
          "node.id",
          "backend.report_interval",
          "backend.managed[1]"})
    {
        CHECK_MESSAGE(diagnosed(errors, path), path);
    }
    pace::run(
        [&]() -> pace::task<void>
        {
            auto initial = std::make_shared<config::edge_config>(config::parse(base).value());
            auto created = node::edge_node::create(initial, {.tun = false});
            REQUIRE(created);
            auto active = std::make_shared<config::edge_config>(before);
            const auto result = co_await (*created)->apply(active);
            CHECK_FALSE(result.applied);
            CHECK(result.error.contains("restart"));
            CHECK((*created)->generation() == 1);
            CHECK_FALSE(std::filesystem::exists(before.accounting->state_file));
        }
    );
}

TEST_CASE("backend policy: exact delegation and no anonymous fallback or unowned listener changes")
{
    const std::vector<std::string> sections{"users", "routes", "limits"};
    auto policy = backend::parse_policy(
        R"({
        "revision":2,
        "users":{"proxy":[{"username":"alice","password":"credential","account_id":"group"}]},
        "routes":{"final":"deny","rules":[{"account_id":["group"],"outbound":"direct"}]},
        "limits":[{"id":"group","quota_bytes":1048576,"max_sessions":3}]
    })",
        sections
    );
    config::edge_config local;
    local.inbound.push_back({.tag = "proxy", .type = "socks", .listen = "127.0.0.1:0"});
    local.inbound.push_back({.tag = "site", .type = "tcp", .listen = "127.0.0.1:0"});
    auto merged = backend::overlay(local, policy);
    CHECK_FALSE(local.inbound.front().users);
    CHECK(merged.inbound.front().users->front().account_id == "group");
    CHECK(merged.route->final == "deny");
    CHECK(merged.account->front().quota_bytes == 1048576);
    CHECK(merged.inbound.back() == local.inbound.back());
    auto rejected = [&](const auto& candidate)
    { CHECK_THROWS_AS((void)backend::overlay(local, candidate), std::invalid_argument); };
    policy.users->emplace("site", policy.users->at("proxy"));
    rejected(policy);
    policy.users->erase("site");
    policy.users->at("proxy").clear();
    rejected(policy);
    policy.users->clear();
    rejected(policy);
    for (const auto text :
         {R"({"revision":1,"limits":[],"routes":{}})",
          R"({"revision":0,"limits":[]})",
          R"({"revision":2,"node":{},"limits":[]})",
          R"({"revision":1,"limits":[]}trailing)",
          R"({"revision":1})",
          R"({"revision":1,"limits":[],"routes": null})",
          R"({"revision":2,"limits":null})"})
    {
        CAPTURE(text);
        CHECK_THROWS_AS((void)backend::parse_policy(text, {"limits"}), std::invalid_argument);
    }
}

TEST_CASE("backend storage: failed initialization and immediate shutdown both release the ledger")
{
    testing::temp_directory dir;
    auto local = config::parse(base).value();
    local.accounting = config::accounting_config{.state_file = (dir.path() / "state.json").string()};
    local.backend = config::backend_config{
        .url = "https://panel.invalid/api/v1",
        .token_file = dir.write("token", "invalid\ntoken\n").string(),
        .enabled = true,
    };
    CHECK_THROWS_AS((void)backend::client(local), std::invalid_argument);
    dir.write("token", "local-test-key\n");
    // stop() can race run() on a short-lived node. Every new owner must reacquire
    // the same exclusive lock without needing a delay or an event-loop tick.
    for (unsigned i = 0; i < 16; ++i)
    {
        backend::client client(local);
        CHECK_FALSE(client.cached_policy());
    }
}

TEST_CASE("backend policy: cached credentials are encrypted and bound to the token and backend")
{
    testing::temp_directory dir;
    auto local = config::parse(base).value();
    const auto file = dir.path() / "state.json";
    local.accounting = config::accounting_config{.state_file = file.string()};
    local.backend = config::backend_config{
        .url = "https://panel.invalid/api/v1",
        .token_file = dir.write("token", "local-test-key-1\n").string(),
        .managed = {"users"},
        .enabled = true,
    };
    auto remote = backend::parse_policy(
        R"({"revision":3,"users":{"proxy":[{"username":"alice","password":"secret-do-not-store"}]}})",
        {"users"}
    );
    {
        backend::client client(local);
        CHECK_FALSE(client.cached_policy());
        pace::run([&] { return client.persist(remote); });
    }
    {
        std::ifstream stream(file, std::ios::binary);
        const std::string text{std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>()};
        CHECK_FALSE(text.empty());
        CHECK_FALSE(text.contains("secret-do-not-store"));
        CHECK_FALSE(text.contains("local-test-key-1"));
    }
    {
        backend::client client(local);
        CHECK(client.cached_policy() == remote);
    }
    SUBCASE("migration preserves the node, the ledger location and the delegated scope")
    {
        auto next = local;
        next.backend->token_file = dir.write("next", "local-test-key-2").string();
        SUBCASE("identity")
        {
            next.node.id = "other";
        }
        SUBCASE("state file")
        {
            next.accounting->state_file += ".new";
        }
        SUBCASE("managed")
        {
            next.backend->managed.clear();
        }
        SUBCASE("disabled")
        {
            next.backend->enabled = false;
        }
        SUBCASE("identity unchanged but secret also unchanged")
        {
            next.backend->token_file = local.backend->token_file;
        }
        CHECK_THROWS((void)backend::migrate_backend(local, next, {}, false));
        CHECK(backend::client(local).cached_policy() == remote);
        return;
    }
    SUBCASE("different backend")
    {
        local.backend->url = "https://other.invalid";
        CHECK_THROWS_AS((void)backend::client(local), std::runtime_error);
        return;
    }
    SUBCASE("rotated token")
    {
        dir.write("token", "local-test-key-2\n");
    }
    SUBCASE("ending delegation removes cached credentials without losing the ledger")
    {
        {
            auto reporting = local;
            reporting.backend->managed.clear();
            backend::client client(reporting);
            pace::run([&] { return client.clear_policy(); });
        }
        backend::client client(local);
        CHECK_FALSE(client.cached_policy());
        return;
    }
    backend::client client(local);
    CHECK_THROWS_AS((void)client.cached_policy(), std::runtime_error);
}

TEST_CASE("backend configuration: a cold managed node never binds without its first policy")
{
    testing::temp_directory dir;
    pace::run(
        [&](pace::io_context& io) -> pace::task<void>
        {
            auto endpoint = pace::tcp::listen(io, {"127.0.0.1", 0});
            const auto port = endpoint.local_endpoint().port;
            endpoint.close();
            auto local = std::make_shared<config::edge_config>(config::parse(base).value());
            local->accounting = config::accounting_config{.state_file = (dir.path() / "state.json").string()};
            local->backend = config::backend_config{
                .url = "http://127.0.0.1:" + std::to_string(port),
                .token_file = dir.write("token", "node-key").string(),
                .managed = {"routes"},
                .enabled = true,
            };
            auto created = node::edge_node::create(local, {.tun = false});
            REQUIRE(created);
            pace::runtime workers(1);
            try
            {
                co_await pace::with_deadline(pace::deadline::after(3s), (*created)->run(workers));
                FAIL("a managed node started without a policy");
            }
            catch (const std::exception&)
            {
                CHECK_FALSE((*created)->listening("site"));
                CHECK((*created)->status().backend_revision == 0);
            }
        }
    );
}

TEST_CASE("backend policy: incremental replacements retain undeclared listeners and cannot widen authority")
{
    const std::vector<std::string> sections{"users", "limits", "routes"};
    const auto base = backend::parse_policy(
        R"({
        "revision":7,
        "users":{"one":[{"username":"a","password":"first"}],"two":[{"username":"b","password":"second"}]},
        "limits":[{"id":"a","blocked":true},{"id":"b"},{"id":"c","quota_bytes":10}],
        "routes":{"final":"deny"}
    })",
        sections
    );
    const auto patch = R"({
        "base_revision":7, "revision":9, "users":{"one":[{"username":"x","password":"new"}]},
        "limits":[{"id":"a","quota_bytes":42},{"id":"d","blocked":true}],
        "remove_limits":["b"]
    })";
    const auto next = backend::parse_update(patch, sections, base);
    REQUIRE(next);
    CHECK(next->revision == 9);
    CHECK(next->users->at("one").front().username == "x");
    CHECK(next->users->at("two") == base.users->at("two"));
    CHECK(next->routes == base.routes);
    REQUIRE(next->limits->size() == 3);
    CHECK(next->limits->at(0).quota_bytes == 42u);
    CHECK_FALSE(next->limits->at(0).blocked);
    CHECK(next->limits->at(1) == base.limits->at(2));
    CHECK(next->limits->at(2).id == "d");
    CHECK(base.limits->front().blocked);
    CHECK_FALSE(backend::parse_update(patch, sections, *next));
    CHECK_THROWS_AS((void)backend::parse_policy(patch, sections), std::invalid_argument);
    CHECK_THROWS_AS((void)backend::parse_update(patch, {"limits"}, base), std::invalid_argument);
    for (auto bad :
         {R"({"base_revision":7,"revision":7,"routes":{}})",
          R"({"base_revision":7,"revision":8})",
          R"({"base_revision":7,"revision":8,"users": null,"routes":{}})",
          R"({"base_revision":7,"revision":8,"users":{"one":[]}})",
          R"({"base_revision":7,"revision":8,"users":{"unknown":[{}]}})",
          R"({"base_revision":7,"revision":8,"limits":[{"id":"b"}],"remove_limits":["b"]})",
          R"({"base_revision":7,"revision":8,"limits":[{"id":"a"},{"id":"a"}]})",
          R"({"base_revision":7,"revision":8,"remove_limits":["missing"]})",
          R"({"base_revision":7,"revision":8,"inbound":[]})"})
    {
        CAPTURE(bad);
        CHECK_THROWS_AS((void)backend::parse_update(bad, sections, base), std::invalid_argument);
    }
}
