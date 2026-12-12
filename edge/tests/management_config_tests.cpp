#include <pace/crypto/primitives.hpp>
#include <pace/net/buffer.hpp>
#include <pace/runtime.hpp>
#include "config_test_support.hpp"

#include <algorithm>
#include <array>
#include <filesystem>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <doctest/doctest.h>
#include <edge/config/config.hpp>
#include <edge/config/diff.hpp>
#include <edge/node/node.hpp>

namespace
{
using namespace tau::edge::config;
using tau::edge::node::check;
using tau::edge::node::edge_node;
using tau::edge::testing::temp_directory;

constexpr std::string_view base = R"(
[node]
id = "test"
services = ["gateway"]
[[inbound]]
tag = "site"
type = "tcp"
listen = "127.0.0.1:0"
target = "127.0.0.1:8000"
)";
constexpr std::string_view admin = R"(
[management]
listen = "127.0.0.1:0/tcp"
token_file = "./keys/admin"
)";
constexpr std::string_view token = "0123456789abcdef0123456789abcdef";

bool diagnosed(const std::vector<problem>& errors, std::string_view path)
{
    return std::ranges::any_of(errors, [&](const auto& error) { return error.path == path; });
}

TEST_CASE("management configuration: disabled by default and restricted to numeric TCP loopback")
{
    auto settings = parse(base);
    REQUIRE(settings);
    CHECK_FALSE(settings->management);
    CHECK(check(*settings).empty());
    const auto text = to_toml(*settings);
    REQUIRE(text);
    CHECK_FALSE(text->contains("[management]"));
    auto& local = settings->management.emplace();
    local.token_file = "admin.key";
    for (const auto address : {"127.0.0.1:0", "127.0.0.1:8080/tcp", "[::1]:0/tcp", "[::1]:65535"})
    {
        local.listen = address;
        CHECK_MESSAGE(validate(*settings).empty(), address);
    }
    for (const auto address :
         {"",
          "localhost:8080",
          "127.0.0.1",
          "127.0.0.1:65536",
          "127.0.0.2:8080",
          "0.0.0.0:0",
          "[::]:0",
          "192.0.2.1:80",
          "[2001:db8::1]:80",
          "127.0.0.1:8080/udp",
          "[::1]:8080/udp"})
    {
        local.listen = address;
        CHECK_MESSAGE(diagnosed(validate(*settings), "management.listen"), address);
    }
    local.listen = "127.0.0.1:0";
    local.token_file.clear();
    CHECK(diagnosed(validate(*settings), "management.token_file"));
    local.token_file = std::string("a\0b", 3);
    CHECK(diagnosed(validate(*settings), "management.token_file"));
}

TEST_CASE("management configuration: resolve the drop-in key and keep it separate from backend and ledger files")
{
    temp_directory dir;
    const auto main = dir.write("node.toml", base);
    dir.write("conf.d/10-admin.toml", admin);
    const auto key = dir.write("conf.d/keys/admin", std::string(token) + "\r\n");
    const auto settings = load(main, check);
    REQUIRE(settings);
    REQUIRE(settings->management);
    CHECK(settings->management->token_file == key.string());
    const auto text = to_toml(*settings);
    REQUIRE(text);
    CHECK_FALSE(text->contains(token));
    REQUIRE(parse(*text) == *settings);
    for (const auto section :
         {R"([backend]
url = "https://panel.invalid"
token_file = "conf.d/keys/admin"
)",
          R"([accounting]
state_file = "conf.d/keys/admin"
)"})
    {
        dir.write("node.toml", std::string(base) + section);
        auto conflict = load(main, check);
        REQUIRE_FALSE(conflict);
        CHECK(diagnosed(conflict.error(), "management.token_file"));
    }
    dir.write("node.toml", base);
    dir.write("conf.d/20-admin.toml", admin);
    auto duplicate = load(main, check);
    REQUIRE_FALSE(duplicate);
    CHECK(diagnosed(duplicate.error(), "management"));
}

TEST_CASE("management configuration: check a bounded single-line key without printing its contents")
{
    temp_directory dir;
    const auto main = dir.write("node.toml", base);
    const auto fragment = dir.write("conf.d/10-admin.toml", admin);
    const auto missing = load(main, check);
    REQUIRE_FALSE(missing);
    CHECK(diagnosed(missing.error(), "management.token_file"));
    for (const auto& valid : {std::string(token), std::string(token) + "\n", std::string(4096, 'x')})
    {
        dir.write("conf.d/keys/admin", valid);
        CHECK(load(main, check));
    }
    for (const auto& bad :
         {std::string{},
          std::string(31, 'x') + "\r\n",
          std::string(4096, 'x') + "\n",
          std::string(token) + "\nsecond",
          std::string(token) + "\rsecond",
          std::string(token) + '\0'})
    {
        dir.write("conf.d/keys/admin", bad);
        const auto result = load(main, check);
        REQUIRE_FALSE(result);
        REQUIRE(result.error().size() == 1);
        const auto& error = result.error().front();
        CHECK(error.path == "management.token_file");
        CHECK(std::filesystem::path(error.file) == fragment);
        CHECK_FALSE(error.message.contains(token));
    }
}

TEST_CASE("management configuration: a separate read-only key is optional and relative to its own fragment")
{
    temp_directory dir;
    const auto main = dir.write("node.toml", base);
    dir.write("conf.d/keys/admin", token);
    const auto extra =
        dir.write("conf.d/10-admin.toml", std::string(admin) + "read_only_token_file = \"keys/reader\"\n");
    const auto rejected = [&]
    {
        const auto settings = load(main, check);
        REQUIRE_FALSE(settings);
        REQUIRE(settings.error().size() == 1);
        const auto& issue = settings.error().front();
        CHECK(issue.path == "management.read_only_token_file");
        CHECK(std::filesystem::path(issue.file) == extra);
        CHECK_FALSE(issue.message.contains(token));
    };
    rejected();
    dir.write("conf.d/keys/reader", "short");
    rejected();
    dir.write("conf.d/keys/reader", std::string(token) + "\r\n");
    rejected();

    // These are distinct valid file contents but equivalent keys under HMAC-SHA256.
    const std::string long_key(65, 'x');
    const auto digest = pace::crypto::digest(pace::crypto::hash::sha256, pace::as_bytes(long_key));
    dir.write("conf.d/keys/admin", long_key);
    dir.write("conf.d/keys/reader", pace::as_string_view(digest));
    rejected();
    const auto reader = dir.write("conf.d/keys/reader", token);
    auto settings = load(main, check);
    REQUIRE(settings);
    REQUIRE(settings->management);
    CHECK(settings->management->read_only_token_file == reader.string());
    const auto text = to_toml(*settings);
    REQUIRE(text);
    CHECK_FALSE(text->contains(token));
    CHECK_FALSE(text->contains(long_key));
    CHECK(parse(*text) == *settings);

    settings->backend.emplace().token_file = "backend.key";
    settings->accounting.emplace().state_file = "state.json";
    for (const auto& path : std::vector<
             std::string>{"", std::string("a\0b", 3), "./backend.key", "state.json", settings->management->token_file})
    {
        settings->management->read_only_token_file = path;
        CHECK(diagnosed(validate(*settings), "management.read_only_token_file"));
    }
}

TEST_CASE("management configuration: changing listener or key path requires restart and preserves the generation")
{
    temp_directory dir;
    auto plain = std::make_shared<edge_config>(parse(base).value());
    auto enabled = std::make_shared<edge_config>(*plain);
    enabled->management = management_config{"127.0.0.1:0", dir.write("admin", token).string(), {}};
    auto moved = std::make_shared<edge_config>(*enabled);
    moved->management->listen = "[::1]:0";
    auto rekeyed = std::make_shared<edge_config>(*enabled);
    rekeyed->management->token_file = dir.write("other", token).string();
    auto read_only = std::make_shared<edge_config>(*enabled);
    read_only->management->read_only_token_file = dir.write("reader", std::string(32, 'r')).string();
    const std::array changes{
        std::pair{plain, enabled},
        std::pair{enabled, plain},
        std::pair{enabled, moved},
        std::pair{enabled, rekeyed},
        std::pair{enabled, read_only},
        std::pair{read_only, enabled}
    };
    pace::run(
        [&]() -> pace::task<void>
        {
            for (const auto& [before, after] : changes)
            {
                CHECK(diff(*before, *after).node_changed);
                REQUIRE(check(*after).empty());
                auto node = edge_node::create(before, {.tun = false});
                REQUIRE(node);
                const auto result = co_await (*node)->apply(after);
                CHECK_FALSE(result.applied);
                CHECK(result.error.contains("restart"));
                CHECK(result.error.contains("management"));
                CHECK((co_await (*node)->apply(before)).applied);
                CHECK((*node)->generation() == 1);
            }
        }
    );
}
} // namespace
