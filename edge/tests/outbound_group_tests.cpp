#include <pace/net.hpp>
#include <pace/runtime.hpp>
#include "fakes.hpp"
#include "outbound_test_support.hpp"

#include <atomic>
#include <chrono>
#include <format>
#include <memory>
#include <string>
#include <system_error>
#include <thread>
#include <vector>

#include <doctest/doctest.h>
#include <edge/core/outbound/block.hpp>
#include <edge/core/outbound/direct.hpp>
#include <edge/core/outbound/selector.hpp>
#include <edge/core/outbound/urltest.hpp>

using namespace std::chrono_literals;
using tau::edge::block_outbound;
using tau::edge::direct_outbound;
using tau::edge::outbound;
using tau::edge::selector_outbound;
using tau::edge::urltest_options;
using tau::edge::urltest_outbound;
using namespace tau::edge::testing;

namespace
{
/// Starts the urltest probe server; returns its URL.
std::string start_probe(pace::io_context& io, std::shared_ptr<std::atomic<int>> requests)
{
    auto listener = pace::tcp::listen(io, {"127.0.0.1", 0});
    const auto port = listener.local_endpoint().port;
    io.spawn(http_204_server(std::move(listener), std::move(requests)));
    return std::format("http://127.0.0.1:{}/generate_204", port);
}
} // namespace

TEST_CASE("block outbound: refuses at once with operation_not_permitted")
{
    pace::run(
        []() -> pace::task<void>
        {
            block_outbound block;
            CHECK(block.tag() == "block");
            const auto start = std::chrono::steady_clock::now();
            CHECK(
                co_await failure_of(block.connect(tcp_session("example.com", 443)))
                == std::errc::operation_not_permitted
            );
            CHECK(co_await failure_of(block.open_datagram(udp_session())) == std::errc::operation_not_permitted);
            CHECK(std::chrono::steady_clock::now() - start < 100ms);
        }
    );
    CHECK_THROWS_AS(block_outbound(""), std::invalid_argument);
}

TEST_CASE("selector outbound: forwards to the selected member and switches at run time")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            const auto echo = start_tcp_echo(io);
            const auto udp_echo = start_udp_echo(io);
            direct_outbound direct;
            delaying_outbound first("first", direct, 0ms);
            delaying_outbound second("second", direct, 0ms);
            block_outbound blocked("blocked");

            selector_outbound selector("select", {&first, &second, &blocked});
            CHECK(selector.tag() == "select");
            CHECK(selector.selected_tag() == "first");
            CHECK(selector.members().size() == 3);

            auto connection = co_await selector.connect(tcp_session("127.0.0.1", echo));
            CHECK(co_await round_trip(*connection, "a") == "a");
            CHECK(first.connects == 1);

            CHECK(selector.select("second"));
            CHECK(selector.selected_tag() == "second");
            CHECK(&selector.selected() == &second);
            connection = co_await selector.connect(tcp_session("127.0.0.1", echo));
            CHECK(co_await round_trip(*connection, "b") == "b");
            auto datagram = co_await selector.open_datagram(udp_session());
            co_await datagram->send({"127.0.0.1", udp_echo}, to_bytes("udp"));
            std::array<std::byte, 64> buffer{};
            const auto reply = co_await datagram->receive(buffer);
            CHECK(to_text(std::span(buffer).first(reply.size)) == "udp");
            CHECK(second.connects == 1);
            CHECK(second.datagrams == 1);
            CHECK(first.connects == 1);

            CHECK_FALSE(selector.select("missing"));
            CHECK(selector.selected_tag() == "second");

            // select() from another thread, as the REST API would.
            std::thread([&selector] { CHECK(selector.select("blocked")); }).join();
            CHECK(
                co_await failure_of(selector.connect(tcp_session("127.0.0.1", echo)))
                == std::errc::operation_not_permitted
            );
        }
    );
}

TEST_CASE("selector outbound: default member and invalid member lists")
{
    block_outbound a("a");
    block_outbound b("b");
    CHECK(selector_outbound("s", {&a, &b}, "b").selected_tag() == "b");
    CHECK_THROWS_AS(selector_outbound("s", {&a, &b}, "c"), std::invalid_argument);
    CHECK_THROWS_AS(selector_outbound("s", {}), std::invalid_argument);
    CHECK_THROWS_AS(selector_outbound("s", {&a, &a}), std::invalid_argument);
    CHECK_THROWS_AS(selector_outbound("s", {&a, nullptr}), std::invalid_argument);
    CHECK_THROWS_AS(selector_outbound("a", {&a, &b}), std::invalid_argument);
    CHECK_THROWS_AS(selector_outbound("", {&a}), std::invalid_argument);
}

TEST_CASE("urltest outbound: measures through each member and picks the fastest")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto requests = std::make_shared<std::atomic<int>>(0);
            const auto url = start_probe(io, requests);
            direct_outbound direct;
            delaying_outbound slow("slow", direct, 300ms);
            delaying_outbound fast("fast", direct, 0ms);
            block_outbound broken("broken");

            urltest_outbound group("auto", {&slow, &fast, &broken}, {.url = url});
            CHECK(group.tag() == "auto");
            CHECK(group.selected_tag() == "slow"); // nothing measured yet: the first member
            co_await group.check();
            CHECK(group.selected_tag() == "fast");
            CHECK(requests->load() == 2); // through slow and fast; broken never reached the server
            CHECK(slow.connects == 1);
            CHECK(fast.connects == 1);

            const auto results = group.results();
            REQUIRE(results.size() == 3);
            CHECK(results[0].tag == "slow");
            REQUIRE(results[0].delay.has_value());
            CHECK(*results[0].delay >= 300ms);
            REQUIRE(results[1].delay.has_value());
            CHECK(*results[1].delay < 300ms);
            CHECK_FALSE(results[2].delay.has_value());
            CHECK(results[2].tested != std::chrono::steady_clock::time_point{});
        }
    );
}

TEST_CASE("urltest outbound: wait for the final head without downloading the body")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto listener = pace::tcp::listen(io, {"127.0.0.1", 0});
            direct_outbound direct;
            const auto url = std::format("http://127.0.0.1:{}/probe", listener.local_endpoint().port);
            urltest_outbound group("auto", {&direct}, {.url = url, .timeout = 2s});
            co_await pace::with_task_group(
                [&](pace::task_group& tasks) -> pace::task<void>
                {
                    (void)tasks.spawn(
                        [&]() -> pace::task<void>
                        {
                            for (int i = 0; i < 2; ++i)
                            {
                                auto client = co_await listener.accept();
                                (void)co_await tau::edge::testing::read_request_head(client);
                                co_await client.write_all(pace::as_bytes("HTTP/1.1 103 Early Hints\r\n\r\n"));
                                if (i == 1)
                                {
                                    co_await client.write_all(
                                        pace::as_bytes("HTTP/1.1 404 Not Found\r\nContent-Length: 1000000\r\n\r\n")
                                    );
                                    co_await pace::sleep_for(5s);
                                }
                            }
                        }
                    );
                    co_await group.check();
                    CHECK_FALSE(group.results().front().delay.has_value());
                    co_await group.check();
                    CHECK(group.results().front().delay.has_value());
                    tasks.cancel();
                }
            );
        }
    );
}

TEST_CASE("urltest outbound: tolerance keeps the current member")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            const auto url = start_probe(io, std::make_shared<std::atomic<int>>(0));
            direct_outbound direct;
            delaying_outbound first("first", direct, 150ms);
            delaying_outbound second("second", direct, 0ms);

            // second is faster, but by less than the tolerance: first stays.
            urltest_outbound tolerant("tolerant", {&first, &second}, {.url = url, .tolerance = 2s});
            co_await tolerant.check();
            CHECK(tolerant.selected_tag() == "first");

            // With a small tolerance the group moves, and then stays on second while first is not faster.
            urltest_outbound strict("strict", {&first, &second}, {.url = url, .tolerance = 20ms});
            co_await strict.check();
            CHECK(strict.selected_tag() == "second");
            co_await strict.check();
            CHECK(strict.selected_tag() == "second");
        }
    );
}

TEST_CASE("urltest outbound: the first session starts measuring; a failing member is dropped")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto requests = std::make_shared<std::atomic<int>>(0);
            const auto url = start_probe(io, requests);
            const auto echo = start_tcp_echo(io);
            direct_outbound direct;
            delaying_outbound slow("slow", direct, 200ms);
            delaying_outbound fast("fast", direct, 0ms);

            urltest_outbound group("auto", {&slow, &fast}, {.url = url, .interval = 1h});
            CHECK(requests->load() == 0); // nothing measures before the group is used

            // The first session goes to the first member and starts the loop on this context.
            auto connection = co_await group.connect(tcp_session("127.0.0.1", echo));
            CHECK(co_await round_trip(*connection, "first") == "first");
            const auto deadline = std::chrono::steady_clock::now() + 5s;
            while (group.selected_tag() != "fast" && std::chrono::steady_clock::now() < deadline)
            {
                co_await pace::sleep_for(20ms);
            }
            CHECK(group.selected_tag() == "fast");
            CHECK(requests->load() == 2);

            // Later sessions go to fast; within the interval nothing is measured again.
            connection = co_await group.connect(tcp_session("127.0.0.1", echo));
            CHECK(co_await round_trip(*connection, "second") == "second");
            co_await pace::sleep_for(50ms);
            CHECK(requests->load() == 2);

            // A session that fails on fast drops its measurement: the next one goes to slow.
            auto closed = pace::tcp::listen(io, {"127.0.0.1", 0});
            const auto nobody = closed.local_endpoint().port;
            closed.close();
            CHECK(static_cast<bool>(co_await failure_of(group.connect(tcp_session("127.0.0.1", nobody)))));
            CHECK(group.selected_tag() == "slow");
        }
    );
}

TEST_CASE("urltest outbound: invalid options")
{
    block_outbound a("a");
    CHECK_THROWS_AS(urltest_outbound("u", {&a}, {.url = "ftp://example.com/"}), std::invalid_argument);
    CHECK_THROWS_AS(urltest_outbound("u", {&a}, {.url = "http:///path"}), std::invalid_argument);
    CHECK_THROWS_AS(urltest_outbound("u", {&a}, {.url = "http://host:99999/"}), std::invalid_argument);
    CHECK_THROWS_AS(urltest_outbound("u", {&a}, {.interval = 0ms}), std::invalid_argument);
    CHECK_THROWS_AS(urltest_outbound("u", {&a}, {.tolerance = -1ms}), std::invalid_argument);
    CHECK_THROWS_AS(urltest_outbound("u", {}), std::invalid_argument);
    CHECK_NOTHROW(urltest_outbound("u", {&a}, {.url = "http://[::1]:8080/probe?x=1"}));
    CHECK(urltest_outbound("u", {&a}).options().url == "https://www.gstatic.com/generate_204");
}
