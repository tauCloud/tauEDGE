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

using namespace std::chrono_literals;
using tau::edge::block_outbound;
using tau::edge::direct_outbound;
using tau::edge::outbound;
using tau::edge::selector_outbound;
using namespace tau::edge::testing;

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
