// Hot reload: config_source (on demand and watched files) and diff().

#include <pace/runtime.hpp>
#include "config_test_support.hpp"

#include <chrono>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

#include <doctest/doctest.h>
#include <edge/config/diff.hpp>
#include <edge/config/reload.hpp>

using namespace tau::edge::config;
using namespace std::chrono_literals;
using tau::edge::testing::temp_directory;

namespace
{
/// Generous: file events on a loaded CI machine (or a polling fallback) can take a while.
constexpr auto patience = 30s;

std::string proxy_config(std::string_view listen, std::string_view extra = "")
{
    return std::format(
        R"(
[node]
id = "laptop"
roles = ["client"]

[[inbound]]
tag = "mixed-in"
type = "mixed"
listen = "{}"

[[outbound]]
tag = "direct"
type = "direct"
{}
)",
        listen,
        extra
    );
}

edge_config parsed(std::string_view text)
{
    auto config = parse(text);
    REQUIRE_MESSAGE(config, (config ? "" : config.error().front().message));
    return std::move(*config);
}

/// The next event of `events` that satisfies `wanted`, or a timeout.
template <class Predicate>
pace::task<reload_event> next_event(pace::channel<reload_event>& events, Predicate wanted)
{
    return pace::with_deadline(
        pace::deadline::after(patience),
        [&events, wanted]() -> pace::task<reload_event>
        {
            for (;;)
            {
                auto event = co_await events.receive();
                REQUIRE(event);
                if (wanted(*event))
                {
                    co_return std::move(*event);
                }
            }
        }
    );
}
} // namespace

TEST_CASE("diff: inbounds and outbounds by tag, sections by value")
{
    const auto before = parsed(R"(
[node]
id = "a"
roles = ["client"]

[[inbound]]
tag = "keep"
type = "mixed"
listen = "127.0.0.1:1"

[[inbound]]
tag = "change"
type = "socks"
listen = "127.0.0.1:2"

[[inbound]]
tag = "drop"
type = "http"
listen = "127.0.0.1:3"

[[outbound]]
tag = "first"
type = "direct"

[[outbound]]
tag = "socks"
type = "socks"
server = "a.example:1080"

[[outbound]]
tag = "gone"
type = "block"

[route]
final = "first"
)");
    CHECK(diff(before, before).empty());

    auto after = before;
    after.inbound[1].users =
        std::vector<user_config>{user_config{.username = "u", .password = "p", .name = {}, .uuid = {}, .flow = {}}};
    after.inbound.erase(after.inbound.begin() + 2);
    after.inbound.push_back({.tag = "new", .type = "mixed", .listen = "127.0.0.1:4"});
    auto& outbounds = *after.outbound;
    outbounds[1].server = "b.example:1080";
    outbounds.erase(outbounds.begin() + 2);
    outbounds.insert(outbounds.begin(), outbound_config{.tag = "block", .type = "block"});
    after.route->final = "socks";
    after.log.level = "debug";

    const auto changes = diff(before, after);
    CHECK(changes.inbounds_added == std::vector<std::string>{"new"});
    CHECK(changes.inbounds_removed == std::vector<std::string>{"drop"});
    CHECK(changes.inbounds_changed == std::vector<std::string>{"change"});
    CHECK(changes.outbounds_added == std::vector<std::string>{"block"});
    CHECK(changes.outbounds_removed == std::vector<std::string>{"gone"});
    CHECK(changes.outbounds_changed == std::vector<std::string>{"socks"});
    CHECK(changes.default_outbound_changed);
    CHECK(changes.route_changed);
    CHECK_FALSE(changes.dns_changed);
    CHECK(changes.log_changed);
    CHECK_FALSE(changes.node_changed);
    CHECK_FALSE(changes.empty());

    auto with_dns = before;
    with_dns.dns = dns_config{.strategy = "ipv4_only"};
    with_dns.node.id = "b";
    const auto dns_changes = diff(before, with_dns);
    CHECK(dns_changes.dns_changed);
    CHECK(dns_changes.node_changed);
    CHECK_FALSE(dns_changes.route_changed);
    CHECK(dns_changes.inbounds_changed.empty());
}

TEST_CASE("diff: reordering direct outbounds changes the default detour even when the first tag stays")
{
    auto before = parsed(proxy_config("127.0.0.1:0"));
    before.outbound = std::vector<outbound_config>{
        {.tag = "block", .type = "block"},
        {.tag = "a", .type = "direct"},
        {.tag = "b", .type = "direct"},
    };
    auto after = before;
    std::swap(after.outbound->at(1), after.outbound->at(2));
    const auto changes = diff(before, after);
    CHECK_FALSE(changes.empty());
    CHECK_FALSE(changes.default_outbound_changed);
    CHECK(changes.primary_direct_changed);
}

TEST_CASE("diff: the implicit direct outbound")
{
    const auto implicit = parsed("[node]\nid = \"a\"\nroles = [\"client\"]\n");
    auto explicit_direct = implicit;
    explicit_direct.outbound = std::vector<outbound_config>{{.tag = "direct", .type = "direct"}};
    CHECK(diff(implicit, explicit_direct).empty());

    auto other = implicit;
    other.outbound = std::vector<outbound_config>{{.tag = "proxy", .type = "socks", .server = "p.example:1080"}};
    const auto changes = diff(implicit, other);
    CHECK(changes.outbounds_added == std::vector<std::string>{"proxy"});
    CHECK(changes.outbounds_removed == std::vector<std::string>{"direct"});
    CHECK(changes.default_outbound_changed);
}

TEST_CASE("config_source: reload on demand publishes valid changes and keeps the old snapshot on errors")
{
    temp_directory dir;
    const auto main = dir.write("tauedge.toml", proxy_config("127.0.0.1:2080"));
    pace::run(
        [&](pace::io_context& io) -> pace::task<void>
        {
            auto opened = config_source::open(main, {&io});
            REQUIRE_MESSAGE(opened, (opened ? "" : opened.error().front().message));
            auto& source = **opened;
            CHECK(source.revision() == 1);
            CHECK(source.files() == std::vector<std::filesystem::path>{main});
            const auto first = source.snapshot().get();
            REQUIRE(first);
            CHECK(first->inbound[0].listen == "127.0.0.1:2080");
            auto events = source.subscribe(io);
            auto valid = source.subscribe(io, 1, true);

            // Comments and formatting only: nothing to publish.
            dir.write("tauedge.toml", "# edited\n" + proxy_config("127.0.0.1:2080"));
            const auto drop_in = dir.write("conf.d/comment.toml", "# empty\n");
            auto same = source.reload();
            CHECK(source.files() == std::vector<std::filesystem::path>{main, drop_in});
            auto retry = valid.try_receive();
            REQUIRE(retry);
            CHECK(retry->status == reload_status::unchanged);
            CHECK(same.status == reload_status::unchanged);
            CHECK(same.revision == 1);
            CHECK(source.current() == first);

            dir.write("tauedge.toml", proxy_config("127.0.0.1:2081"));
            auto applied = source.reload();
            CHECK(applied.status == reload_status::applied);
            CHECK(applied.revision == 2);
            CHECK(source.revision() == 2);
            CHECK(source.snapshot().get()->inbound[0].listen == "127.0.0.1:2081"); // this context sees it at once
            CHECK(source.current() == applied.config);
            CHECK(first->inbound[0].listen == "127.0.0.1:2080"); // a held snapshot never changes
            const auto changes = diff(*first, *applied.config);
            CHECK(changes.inbounds_changed == std::vector<std::string>{"mixed-in"});

            dir.write("tauedge.toml", proxy_config("localhost:2082"));
            auto rejected = source.reload();
            CHECK(rejected.status == reload_status::rejected);
            CHECK(rejected.revision == 2);
            CHECK(source.revision() == 2);
            CHECK(rejected.config == applied.config);
            REQUIRE_FALSE(rejected.problems.empty());
            CHECK(rejected.problems.front().path == "inbound[0].listen");
            CHECK(rejected.problems.front().file == main.string());
            CHECK(source.snapshot().get()->inbound[0].listen == "127.0.0.1:2081");

            auto latest = valid.try_receive();
            REQUIRE(latest);
            CHECK(latest->status == reload_status::applied);
            CHECK(latest->config == applied.config);

            // Subscribers saw the applied and the rejected reload, not the unchanged one.
            auto seen = events.try_receive();
            REQUIRE(seen);
            CHECK(seen->status == reload_status::applied);
            CHECK(seen->revision == 2);
            seen = events.try_receive();
            REQUIRE(seen);
            CHECK(seen->status == reload_status::rejected);
            CHECK_FALSE(events.try_receive());

            CHECK(co_await source.wait_for_revision(1) == 2); // already past
            source.stop();
            CHECK(events.closed());
            CHECK(co_await source.wait_for_revision(2) == 2); // returns after stop()
        }
    );
}

TEST_CASE("config_source: open fails with the problems of the files")
{
    temp_directory dir;
    const auto main = dir.write("tauedge.toml", proxy_config("127.0.0.1:2080"));
    dir.write("conf.d/10-bad.toml", "[[outbound]]\ntag = \"x\"\ntype = \"nope\"\n");
    pace::run(
        [&](pace::io_context& io) -> pace::task<void>
        {
            auto opened = config_source::open(main, {&io});
            REQUIRE_FALSE(opened);
            CHECK(std::filesystem::path(opened.error().front().file).filename() == "10-bad.toml");
            co_return;
        }
    );
}

TEST_CASE("config_source: edits between open and watch include same-name changes and new drop-ins")
{
    for (const bool drop_in : {false, true})
    {
        CAPTURE(drop_in);
        temp_directory dir;
        const auto main = dir.write("tauedge.toml", proxy_config("127.0.0.1:2080"));
        pace::run(
            [&](pace::io_context& io) -> pace::task<void>
            {
                auto opened = config_source::open(main, {&io}, {.debounce = 20ms, .rescan = 1h});
                REQUIRE(opened);
                auto& source = **opened;
                auto valid = source.subscribe(io, 4, true);
                if (drop_in)
                {
                    dir.write("conf.d/10-log.toml", "[log]\nlevel = \"debug\"\n");
                }
                else
                {
                    dir.write("tauedge.toml", proxy_config("127.0.0.1:2081"));
                }
                co_await pace::with_task_group(
                    {.deadline = pace::deadline::after(patience)},
                    [&](pace::task_group& group) -> pace::task<void>
                    {
                        auto watching = group.spawn(source.watch());
                        const auto event = co_await valid.receive();
                        REQUIRE(event);
                        CHECK(event->status == reload_status::applied);
                        CHECK(event->revision == 2);
                        if (drop_in)
                        {
                            CHECK(source.current()->log.level == "debug");
                            CHECK(source.files().size() == 2);
                        }
                        else
                        {
                            CHECK(source.current()->inbound[0].listen == "127.0.0.1:2081");
                        }
                        source.stop();
                        co_await std::move(watching);
                    }
                );
            }
        );
    }
}

TEST_CASE("config_source: watched files reload after a change; a broken edit keeps the old snapshot")
{
    temp_directory dir;
    const auto main = dir.write("tauedge.toml", proxy_config("127.0.0.1:2080"));
    pace::run(
        [&](pace::io_context& io) -> pace::task<void>
        {
            auto opened = config_source::open(main, {&io}, {.debounce = 50ms, .rescan = 200ms});
            REQUIRE(opened);
            auto& source = **opened;
            auto events = source.subscribe(io, 32);
            co_await pace::with_task_group(
                [&](pace::task_group& group) -> pace::task<void>
                {
                    auto watching = group.spawn(source.watch());
                    co_await pace::sleep_for(100ms); // let the watches arm

                    // An edit of the main file.
                    dir.write("tauedge.toml", proxy_config("127.0.0.1:2081"));
                    CHECK(
                        co_await pace::with_deadline(pace::deadline::after(patience), source.wait_for_revision(1)) == 2
                    );
                    CHECK(source.current()->inbound[0].listen == "127.0.0.1:2081");

                    // A broken drop-in in a conf.d created after the watch started.
                    dir.write("conf.d/50-upstream.toml", "[[outbound]]\ntag = \"up\"\ntype = \"socks\"\nserver = \n");
                    auto rejected = co_await next_event(
                        events,
                        [](const reload_event& event) { return event.status == reload_status::rejected; }
                    );
                    CHECK(rejected.revision == 2);
                    CHECK(source.revision() == 2);
                    REQUIRE_FALSE(rejected.problems.empty());
                    CHECK(std::filesystem::path(rejected.problems.front().file).filename() == "50-upstream.toml");
                    CHECK(source.current()->outbound->size() == 1);

                    // Fixed: applied.
                    dir.write(
                        "conf.d/50-upstream.toml",
                        "[[outbound]]\ntag = \"up\"\ntype = \"socks\"\nserver = \"u.example:1080\"\n"
                    );
                    CHECK(
                        co_await pace::with_deadline(pace::deadline::after(patience), source.wait_for_revision(2)) == 3
                    );
                    REQUIRE(source.current()->outbound->size() == 2);
                    CHECK((*source.current()->outbound)[1].tag == "up");
                    CHECK(source.files().size() == 2);

                    // Removed again.
                    std::filesystem::remove(dir.path() / "conf.d" / "50-upstream.toml");
                    CHECK(
                        co_await pace::with_deadline(pace::deadline::after(patience), source.wait_for_revision(3)) == 4
                    );
                    CHECK(source.current()->outbound->size() == 1);
                    CHECK(source.files().size() == 1);

                    source.stop();
                    co_await std::move(watching);
                }
            );
        }
    );
}

TEST_CASE("config_source: stop() ends an idle watch and its waiters")
{
    temp_directory dir;
    const auto main = dir.write("tauedge.toml", proxy_config("127.0.0.1:2080"));
    pace::run(
        [&](pace::io_context& io) -> pace::task<void>
        {
            auto opened = config_source::open(main, {&io}, {.debounce = 20ms, .rescan = 50ms});
            REQUIRE(opened);
            auto& source = **opened;
            auto valid = source.subscribe(io, 4, true);
            const auto extra = dir.write("conf.d/00-empty.toml", "# no semantic change\n");
            co_await pace::with_task_group(
                [&](pace::task_group& group) -> pace::task<void>
                {
                    auto watching = group.spawn(source.watch());
                    auto waiting = group.spawn(source.wait_for_revision(1));
                    co_await pace::sleep_for(150ms);
                    CHECK_FALSE(valid.try_receive());
                    CHECK(source.files() == std::vector<std::filesystem::path>{main, extra});
                    source.stop();
                    co_await pace::with_deadline(
                        pace::deadline::after(patience),
                        [&]() -> pace::task<void> { co_await std::move(watching); }
                    );
                    CHECK(co_await std::move(waiting) == 1);
                }
            );
            CHECK(source.revision() == 1);
        }
    );
}
