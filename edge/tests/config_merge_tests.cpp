// conf.d: drop-ins merged into the main file, conflicts, and problems located in their files.

#include "config_test_support.hpp"

#include <algorithm>
#include <string>
#include <string_view>
#include <vector>

#include <doctest/doctest.h>
#include <edge/config/config.hpp>

using namespace tau::edge::config;
using tau::edge::testing::temp_directory;

namespace
{
constexpr std::string_view main_file = R"(
[node]
id = "laptop"
roles = ["client"]

[[inbound]]
tag = "mixed-in"
type = "mixed"
listen = "127.0.0.1:2080"

[[outbound]]
tag = "direct"
type = "direct"

[route]
final = "direct"
)";

const problem* find(const std::vector<problem>& problems, std::string_view path)
{
    const auto found = std::ranges::find_if(problems, [&](const problem& p) { return p.path == path; });
    return found == problems.end() ? nullptr : &*found;
}

std::string listing(const std::vector<problem>& problems)
{
    std::string text;
    for (const auto& item : problems)
    {
        text += item.file + " | " + item.path + ": " + item.message + "\n";
    }
    return text;
}

std::string filename(const std::string& file)
{
    return std::filesystem::path(file).filename().string();
}
} // namespace

TEST_CASE("conf.d: drop-ins are merged in name order, arrays of tables appended")
{
    temp_directory dir;
    const auto main = dir.write("tauedge.toml", main_file);
    dir.write("conf.d/20-upstream.toml", R"(
[[outbound]]
tag = "upstream"
type = "socks"
server = "proxy.example:1080"

[[route.rules]]
domain_suffix = ["example.com"]
outbound = "upstream"
)");
    dir.write("conf.d/10-lan.toml", R"(
[[inbound]]
tag = "socks-lan"
type = "socks"
listen = "0.0.0.0:1080"

[[route.rules]]
ip_is_private = true
outbound = "direct"

[dns]
final = "local"

[[dns.servers]]
tag = "local"
address = "local"
)");
    dir.write("conf.d/.10-hidden.toml", "this is not TOML");
    dir.write("conf.d/README.txt", "not a drop-in");
    std::filesystem::create_directories(dir.path() / "conf.d" / "30-directory.toml");

    const auto files = config_files(main);
    REQUIRE(files.size() == 3);
    CHECK(files[0] == main);
    CHECK(files[1].filename() == "10-lan.toml");
    CHECK(files[2].filename() == "20-upstream.toml");

    auto config = load(main);
    REQUIRE_MESSAGE(config, listing(config ? std::vector<problem>{} : config.error()));
    REQUIRE(config->inbound.size() == 2);
    CHECK(config->inbound[0].tag == "mixed-in");
    CHECK(config->inbound[1].tag == "socks-lan");
    REQUIRE(config->outbound);
    REQUIRE(config->outbound->size() == 2);
    CHECK((*config->outbound)[0].tag == "direct"); // the main file's first outbound stays the default
    CHECK((*config->outbound)[1].tag == "upstream");
    REQUIRE(config->route);
    CHECK(config->route->final == "direct");
    REQUIRE(config->route->rules);
    REQUIRE(config->route->rules->size() == 2);
    CHECK((*config->route->rules)[0].ip_is_private == true);
    CHECK((*config->route->rules)[1].outbound == "upstream");
    REQUIRE(config->dns);
    CHECK(config->dns->final == "local");
    REQUIRE(config->dns->servers);
    CHECK(config->dns->servers->size() == 1);

    // The merged configuration exports as one document that loads alone.
    auto text = to_toml(*config);
    REQUIRE(text);
    auto again = parse(*text);
    REQUIRE_MESSAGE(again, *text);
    CHECK(*again == *config);
}

TEST_CASE("conf.d: a key set in two files is a problem in the second naming the first")
{
    temp_directory dir;
    const auto main = dir.write("tauedge.toml", std::string(main_file) + "\n[log]\nlevel = \"debug\"\n");
    dir.write("conf.d/50-dup.toml", R"(
[node]
id = "other"
roles = ["client"]

[log]
level = "warn"

[route]
final = "direct"
sniff = true

[dns]
strategy = "ipv4_only"
)");
    dir.write("conf.d/60-dup.toml", R"(
[dns]
strategy = "ipv6_only"
final = "x"
)");
    auto config = load(main);
    REQUIRE_FALSE(config);
    const auto& problems = config.error();
    for (auto path : {"node", "log", "route.final"})
    {
        const auto* found = find(problems, path);
        REQUIRE_MESSAGE(found, path);
        CHECK(filename(found->file) == "50-dup.toml");
        CHECK_MESSAGE(found->message.find(main.string()) != std::string::npos, found->message);
    }
    const auto* strategy = find(problems, "dns.strategy");
    REQUIRE(strategy);
    CHECK(filename(strategy->file) == "60-dup.toml");
    CHECK(strategy->message.find("50-dup.toml") != std::string::npos);
    CHECK_FALSE(find(problems, "route.sniff")); // set once
    CHECK_FALSE(find(problems, "dns.final"));   // set once
}

TEST_CASE("conf.d: problems are located in the file and at the index of their entry")
{
    temp_directory dir;
    const auto main = dir.write("tauedge.toml", std::string(main_file) + R"(
[[route.rules]]
domain = ["a.example"]
outbound = "missing-in-main"
)");
    dir.write("conf.d/10-a.toml", R"(
[[outbound]]
tag = "good"
type = "direct"

[[outbound]]
tag = "bad"
type = "warp"

[[route.rules]]
domain = ["b.example"]
outbound = "missing-in-a"
)");
    dir.write("conf.d/20-b.toml", R"(
[[inbound]]
tag = "mixed-in"
type = "mixed"
listen = "127.0.0.1:2081"

[dns]
final = "nowhere"
)");
    auto config = load(main);
    REQUIRE_FALSE(config);
    const auto& problems = config.error();
    INFO(listing(problems));

    const auto* type = find(problems, "outbound[1].type");
    REQUIRE(type);
    CHECK(filename(type->file) == "10-a.toml");
    const auto* rule_in_a = find(problems, "route.rules[0].outbound");
    REQUIRE(rule_in_a);
    const auto rules_flagged =
        std::ranges::count_if(problems, [](const problem& p) { return p.path == "route.rules[0].outbound"; });
    CHECK(rules_flagged == 2); // one in each file, both at their local index 0
    CHECK(
        std::ranges::any_of(
            problems,
            [&](const problem& p) { return p.path == "route.rules[0].outbound" && p.file == main.string(); }
        )
    );
    CHECK(
        std::ranges::any_of(
            problems,
            [](const problem& p) { return p.path == "route.rules[0].outbound" && p.file.ends_with("10-a.toml"); }
        )
    );
    const auto* duplicate = find(problems, "inbound[0].tag");
    REQUIRE(duplicate);
    CHECK(filename(duplicate->file) == "20-b.toml");
    const auto* final = find(problems, "dns.final");
    REQUIRE(final);
    CHECK(filename(final->file) == "20-b.toml");
}

TEST_CASE("conf.d: syntax errors and unknown keys name their file")
{
    temp_directory dir;
    const auto main = dir.write("tauedge.toml", main_file);
    dir.write("conf.d/10-typo.toml", "[[outbound]]\ntag = \"x\"\ntype = \"direct\"\nconect_timeout = \"1s\"\n");
    dir.write("conf.d/20-broken.toml", "[[inbound]\n");
    auto config = load(main);
    REQUIRE_FALSE(config);
    REQUIRE(config.error().size() == 2);
    CHECK(filename(config.error()[0].file) == "10-typo.toml");
    CHECK(filename(config.error()[1].file) == "20-broken.toml");
    CHECK(config.error()[0].path.empty());
}

TEST_CASE("conf.d: missing files and directories")
{
    temp_directory dir;
    const auto main = dir.write("tauedge.toml", main_file);
    CHECK(config_files(main).size() == 1); // no conf.d: no drop-ins, no error
    CHECK(load(main));
    CHECK(drop_in_directory(main) == dir.path() / "conf.d");

    auto missing = load(dir.path() / "absent.toml");
    REQUIRE_FALSE(missing);
    CHECK(filename(missing.error().front().file) == "absent.toml");
}

TEST_CASE("conf.d: a listing failure does not silently load the main file alone")
{
    temp_directory dir;
    const auto main = dir.write("tauedge.toml", main_file);
    const auto wrong_type = dir.write("conf.d", "not a directory");
    const auto result = load(main);
    REQUIRE_FALSE(result);
    REQUIRE_FALSE(result.error().empty());
    CHECK(result.error().front().file == wrong_type.string());
}

TEST_CASE("parse_sources merges in memory and runs the extra checks only on a valid result")
{
    const std::vector<source> sources = {
        {"main", std::string(main_file)},
        {"extra", "[[outbound]]\ntag = \"second\"\ntype = \"block\"\n"},
    };
    int calls = 0;
    auto config = parse_sources(
        sources,
        [&](const edge_config& merged)
        {
            ++calls;
            CHECK(merged.outbound->size() == 2);
            return std::vector<problem>{{"outbound[1].type", "not on this platform"}};
        }
    );
    CHECK(calls == 1);
    REQUIRE_FALSE(config);
    REQUIRE(config.error().size() == 1);
    CHECK(config.error()[0].file == "extra");
    CHECK(config.error()[0].path == "outbound[0].type");

    const std::vector<source> invalid = {{"main", "[node]\nid = \"\"\nroles = [\"client\"]\n"}};
    calls = 0;
    auto rejected = parse_sources(
        invalid,
        [&](const edge_config&)
        {
            ++calls;
            return std::vector<problem>{};
        }
    );
    REQUIRE_FALSE(rejected);
    CHECK(calls == 0);
    CHECK(rejected.error().front().file == "main");
    CHECK(rejected.error().front().path == "node.id");

    CHECK_FALSE(parse_sources({}));
}
