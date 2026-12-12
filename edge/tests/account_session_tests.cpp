#include "fakes.hpp"

#include <array>
#include <chrono>
#include <future>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include <doctest/doctest.h>
#include <edge/core/sessions.hpp>

using namespace std::chrono_literals;

namespace
{
using namespace tau::edge;
using namespace tau::edge::testing;

std::vector<session_limit> credentials()
{
    return {
        {.inbound_tag = "one", .user = "a", .account_id = "team", .device_id = "desktop"},
        {.inbound_tag = "two", .user = "b", .account_id = "team", .device_id = "phone"},
    };
}

session_meta source(bool second = false)
{
    return {
        .id = next_session_id(),
        .inbound_tag = second ? "two" : "one",
        .destination = {"example.test", 443},
        .user = second ? "b" : "a",
    };
}

template <class T>
pace::task<std::error_code> failure(pace::task<T> task)
{
    try
    {
        (void)co_await std::move(task);
    }
    catch (const std::system_error& error)
    {
        co_return error.code();
    }
    co_return std::error_code{};
}
} // namespace

TEST_CASE("accounts: concurrent sessions on distinct inbounds share a bidirectional quota and concurrency cap")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            session_registry registry(0);
            registry.set_limits(credentials(), {{.id = "team", .quota_bytes = 9, .max_sessions = 2}});
            auto first = registry.track_backend(source(), make_stream_pair(io).first);
            auto [client, peer] = make_stream_pair(io);
            auto second = registry.track_backend(source(true), std::move(client));
            REQUIRE(first);
            REQUIRE(second);
            CHECK_FALSE(registry.track_backend(source(), make_stream_pair(io).first));
            CHECK(registry.account_totals("team").active == 2);
            co_await first->write_all(pace::as_bytes("up"));
            first.reset();
            CHECK(registry.totals("one", "a").sessions == 0); // Idle key evicted.
            co_await peer->write_all(pace::as_bytes("downstream"));
            std::array<std::byte, 16> buffer{};
            const auto received = co_await second->read_some(buffer);
            REQUIRE(received == 7);
            CHECK(to_text(std::span(buffer).first(received)) == "downstr");
            CHECK_FALSE(registry.track_backend(source(), make_stream_pair(io).first));
            CHECK(co_await failure(second->read_some(buffer)) == std::errc::permission_denied);
            const auto snapshot = registry.traffic();
            REQUIRE(snapshot.size() == 2);
            CHECK(snapshot[0] == traffic_record{"team", "desktop", "one", "a", 1, 2, 0});
            CHECK(snapshot[1] == traffic_record{"team", "phone", "two", "b", 1, 0, 7});
            second.reset();
            CHECK(registry.traffic() == snapshot);
            const auto totals = registry.account_totals("team");
            CHECK(totals.active == 0);
            CHECK(totals.sessions == 2);
            CHECK(totals.uplink_bytes == 2);
            CHECK(totals.downlink_bytes == 7);
            CHECK_THROWS_AS(registry.restore_traffic({}), std::logic_error);
            CHECK_THROWS_AS(registry.set_billing_period(1), std::logic_error);
        }
    );
}

TEST_CASE("accounts: outstanding writes reserve quota across workers and failed writes return it")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            session_registry registry;
            auto rules = credentials();
            rules[0].uplink_bytes_per_second = 1;
            registry.set_limits(rules, {{"team", 10}});
            auto slow = registry.track_backend(source(), make_stream_pair(io).first);
            REQUIRE(slow);
            pace::async_event started(io);
            co_await pace::with_task_group(
                {.deadline = pace::deadline::after(3s)},
                [&](pace::task_group& group) -> pace::task<void>
                {
                    auto pending = group.spawn(
                        [&]() -> pace::task<std::error_code>
                        {
                            started.set();
                            co_return co_await failure(slow->write_all(pace::as_bytes("123456")));
                        }
                    );
                    co_await started.wait();
                    CHECK(registry.account_totals("team").uplink_bytes == 0);
                    auto other = std::async(
                        std::launch::async,
                        [&]
                        {
                            return pace::run(
                                [&](pace::io_context& worker) -> pace::task<std::string>
                                {
                                    auto [client, peer] = make_stream_pair(worker);
                                    auto stream = registry.track_backend(source(true), std::move(client));
                                    if (!stream
                                        || co_await failure(stream->write_all(pace::as_bytes("abcdefg")))
                                               != std::errc::permission_denied)
                                    {
                                        co_return "unexpected admission or write";
                                    }
                                    co_return to_text(
                                        co_await pace::with_deadline(
                                            pace::deadline::after(1s),
                                            pace::read_exact(*peer, 4)
                                        )
                                    );
                                }
                            );
                        }
                    );
                    CHECK(other.get() == "abcd");
                    CHECK(registry.account_totals("team").uplink_bytes == 4);
                    slow->close();
                    CHECK(co_await std::move(pending) == std::errc::operation_canceled);
                }
            );
            auto failed = registry.track_backend(source(true), make_stream_pair(io).first);
            REQUIRE(failed);
            co_await failed->shutdown_write();
            CHECK(co_await failure(failed->write_all(pace::as_bytes("123456"))) == std::errc::broken_pipe);
            CHECK(registry.account_totals("team").uplink_bytes == 4);
            auto final = registry.track_backend(source(true), make_stream_pair(io).first);
            REQUIRE(final);
            co_await final->write_all(pace::as_bytes("123456"));
            CHECK(registry.account_totals("team").uplink_bytes == 10);
        }
    );
}

TEST_CASE("accounts: quota changes, blocking and credential reassignment preserve original traffic")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            session_registry registry(0);
            auto rules = credentials();
            registry.set_limits(rules);
            auto first = registry.track_backend(source(), make_stream_pair(io).first);
            auto second = registry.track_backend(source(true), make_stream_pair(io).first);
            REQUIRE(first);
            REQUIRE(second);
            co_await first->write_all(pace::as_bytes("prior"));
            registry.set_limits(rules, {{"team", 4}});
            for (const auto& row : registry.active())
            {
                CHECK(row.cancel_requested);
            }
            CHECK_FALSE(registry.track_backend(source(), make_stream_pair(io).first));
            first.reset();
            second.reset();
            registry.set_limits(rules, {{"team", 10}});
            first = registry.track_backend(source(), make_stream_pair(io).first);
            REQUIRE(first);
            registry.set_limits(rules, {{.id = "team", .blocked = true}});
            CHECK_FALSE(registry.track_backend(source(true), make_stream_pair(io).first));
            CHECK(co_await failure(first->write_all(pace::as_bytes("late"))) == std::errc::operation_canceled);
            rules[0].account_id = "other";
            registry.set_limits(rules);
            auto replacement = registry.track_backend(source(), make_stream_pair(io).first);
            REQUIRE(replacement);
            co_await replacement->write_all(pace::as_bytes("new"));
            registry.set_limits({});
            replacement.reset();
            CHECK(registry.account_totals("team").uplink_bytes == 5);
            CHECK(registry.account_totals("other").uplink_bytes == 3);
            CHECK(registry.traffic().size() == 3);
            registry.set_limits(credentials(), {{"team", 5}});
            CHECK_FALSE(registry.track_backend(source(), make_stream_pair(io).first));
            CHECK_THROWS_AS(registry.set_limits({}, {{"team"}, {"team"}}), std::invalid_argument);
            CHECK_THROWS_AS(registry.set_limits({}, {{""}}), std::invalid_argument);
            CHECK_FALSE(registry.track_backend(source(), make_stream_pair(io).first));
        }
    );
}

TEST_CASE("accounts: a pending read leaves quota free and cannot silently skip an undelivered suffix")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            session_registry registry;
            auto rules = credentials();
            rules[0].uplink_bytes_per_second = 1;
            registry.set_limits(rules, {{"team", 10}});
            auto slow = registry.track_backend(source(), make_stream_pair(io).first);
            auto [client, peer] = make_stream_pair(io);
            auto reader = registry.track_backend(source(true), std::move(client));
            REQUIRE(reader);
            REQUIRE(slow);
            std::array<std::byte, 16> buffer{};
            pace::async_event started(io);
            co_await pace::with_task_group(
                {.deadline = pace::deadline::after(3s)},
                [&](pace::task_group& group) -> pace::task<void>
                {
                    auto incoming = group.spawn(
                        [&]() -> pace::task<std::size_t>
                        {
                            started.set();
                            co_return co_await reader->read_some(buffer);
                        }
                    );
                    co_await started.wait();
                    auto pending = group.spawn(
                        [&]() -> pace::task<std::error_code>
                        {
                            started.set();
                            co_return co_await failure(slow->write_all(pace::as_bytes("123456")));
                        }
                    );
                    co_await started.wait();
                    co_await peer->write_all(pace::as_bytes("abcdefgh"));
                    CHECK(co_await std::move(incoming) == 4);
                    CHECK(to_text(std::span(buffer).first(4)) == "abcd");
                    slow->close();
                    CHECK(co_await std::move(pending) == std::errc::operation_canceled);
                    co_await peer->write_all(pace::as_bytes("after"));
                    CHECK(co_await failure(reader->read_some(buffer)) == std::errc::permission_denied);
                }
            );
            CHECK(registry.account_totals("team").uplink_bytes == 0);
            CHECK(registry.account_totals("team").downlink_bytes == 4);
        }
    );
}

TEST_CASE("accounts: UDP rejects an oversized packet in either direction without consuming quota")
{
    struct handler final : session_handler
    {
        fake_datagram_session* wire = nullptr;

        pace::task<void> handle_stream(session_meta, std::unique_ptr<stream>) override
        {
            FAIL("unexpected stream");
            co_return;
        }

        pace::task<void> handle_datagram(session_meta meta, std::unique_ptr<datagram_session> client) override
        {
            REQUIRE(meta.account_id == "team");
            std::array<std::byte, 16> buffer{};
            CHECK(co_await failure(client->receive(buffer)) == std::errc::permission_denied);
            CHECK((co_await client->receive(buffer)).size == 2);
            CHECK(
                co_await failure(client->send(meta.destination, pace::as_bytes("too large")))
                == std::errc::permission_denied
            );
            co_await client->send(meta.destination, pace::as_bytes("ok"));
            const auto sent = co_await pace::with_deadline(pace::deadline::after(1s), wire->next_sent());
            REQUIRE(sent);
            CHECK(to_text(sent->payload) == "ok");
        }
    };

    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            session_registry registry;
            registry.set_limits(credentials(), {{"team", 4}});
            handler next;
            auto packet = std::make_unique<fake_datagram_session>(io);
            next.wire = packet.get();
            auto meta = source();
            meta.transport = network::udp;
            packet->inject(meta.destination, to_bytes("oversized"));
            packet->inject(meta.destination, to_bytes("in"));
            co_await registry.handle_datagram(next, meta, std::move(packet));
            const auto totals = registry.account_totals("team");
            CHECK(totals.uplink_bytes == 2);
            CHECK(totals.downlink_bytes == 2);
            CHECK_FALSE(registry.track_backend(source(true), make_stream_pair(io).first));
        }
    );
}

TEST_CASE("accounts: startup restoration is atomic and checks duplicate keys and overflowing totals")
{
    session_registry registry;
    registry.set_limits(credentials(), {{"team", 10}});
    const traffic_record prior{"team", "desktop", "one", "a", 12, 3, 4};
    const traffic_record another{"team", "phone", "two", "b", 1, 1, 2};
    const auto maximum = std::numeric_limits<std::uint64_t>::max();
    CHECK_THROWS_AS(registry.restore_traffic({prior, prior}), std::invalid_argument);
    CHECK_THROWS_AS(registry.restore_traffic({{"", "", "one", "a"}}), std::invalid_argument);
    CHECK_THROWS_AS(registry.restore_traffic({{"team", "", "", "a"}}), std::invalid_argument);
    CHECK_THROWS_AS(registry.restore_traffic({{"team", "", "one", ""}}), std::invalid_argument);
    auto invalid = prior;
    invalid.sessions = maximum;
    CHECK_THROWS_AS(registry.restore_traffic({invalid, another}), std::invalid_argument);
    invalid = prior;
    invalid.uplink_bytes = maximum;
    CHECK_THROWS_AS(registry.restore_traffic({invalid}), std::invalid_argument);
    invalid.downlink_bytes = 0;
    CHECK_THROWS_AS(registry.restore_traffic({invalid, another}), std::invalid_argument);
    CHECK(registry.traffic().empty());
    registry.restore_traffic({prior, another});
    CHECK_THROWS_AS(registry.restore_traffic({}), std::logic_error);
    CHECK(registry.account_totals("team").sessions == 13);
    CHECK(registry.account_totals("team").active == 0);
    CHECK(registry.account_totals("team").uplink_bytes == 4);
    CHECK(registry.account_totals("team").downlink_bytes == 6);
    CHECK(registry.totals().sessions == 0);
    pace::run(
        [&](pace::io_context& io) -> pace::task<void>
        {
            CHECK_FALSE(registry.track_backend(source(), make_stream_pair(io).first));
            registry.set_limits(credentials(), {{"team", 11}});
            auto resumed = registry.track_backend(source(), make_stream_pair(io).first);
            REQUIRE(resumed);
            co_await resumed->write_all(pace::as_bytes("x"));
            CHECK_FALSE(registry.track_backend(source(true), make_stream_pair(io).first));
        }
    );
    CHECK(registry.account_totals("team").sessions == 14);
    CHECK(registry.account_totals("team").uplink_bytes == 5);
}

TEST_CASE("accounts: a new billing period preserves history and isolates quota for the same credentials")
{
    session_registry registry;
    registry.set_limits(credentials(), {{"team", 5}});
    constexpr auto maximum = std::numeric_limits<std::uint64_t>::max();
    const traffic_record legacy{"team", "desktop", "one", "a", maximum, maximum, 0};
    const traffic_record prior{"team", "phone", "two", "b", 3, 17, 12, 8};
    const traffic_record current{"team", "phone", "two", "b", 1, 0, 2, 10};
    CHECK_THROWS_AS(registry.restore_traffic({prior}), std::invalid_argument);
    registry.set_billing_period(8);
    CHECK_THROWS_AS(registry.set_billing_period(0), std::invalid_argument);
    CHECK_THROWS_AS(registry.restore_traffic({prior, current}), std::invalid_argument);
    CHECK(registry.traffic().empty());
    registry.set_billing_period(10);
    CHECK_THROWS_AS(registry.restore_traffic({prior, prior}), std::invalid_argument);
    CHECK_THROWS_AS(registry.restore_traffic({{"team", "", "one", "a", 1, 0, 0, 0}}), std::invalid_argument);
    registry.restore_traffic({current, legacy, prior});
    CHECK_THROWS_AS(registry.set_billing_period(11), std::logic_error);
    CHECK(registry.account_totals("team").sessions == 1);
    CHECK(registry.account_totals("team").downlink_bytes == 2);
    pace::run(
        [&](pace::io_context& io) -> pace::task<void>
        {
            auto backend = registry.track_backend(source(), make_stream_pair(io).first);
            REQUIRE(backend);
            co_await backend->write_all(pace::as_bytes("now"));
            CHECK_FALSE(registry.track_backend(source(true), make_stream_pair(io).first));
        }
    );
    const traffic_record added{"team", "desktop", "one", "a", 1, 3, 0, 10};
    CHECK(registry.traffic() == std::vector{legacy, prior, added, current});
    CHECK(registry.billing_period() == 10);
    CHECK(registry.traffic_page(0, 1, 0).items == std::vector{legacy});
    CHECK(registry.traffic_page(0, 1, 8).items == std::vector{prior});
    CHECK(registry.traffic_page(0, 1, 9).total == 0);
    CHECK(registry.traffic_page(1, 1, 10).total == 2);
    CHECK(registry.traffic_page(1, 1, 10).items == std::vector{current});
    CHECK(registry.traffic_page(1, 2).items == std::vector{prior, added});
    CHECK(registry.traffic_page(0, 0).total == 4);
    CHECK(registry.traffic_page(maximum, 128).items.empty());
    CHECK(registry.account_totals("team").sessions == 2);
    CHECK(registry.account_totals("team").uplink_bytes == 3);

    session_registry next;
    next.set_billing_period(11);
    next.restore_traffic(registry.traffic());
    CHECK(next.traffic() == registry.traffic());
    CHECK(next.account_totals("team").sessions == 0);
    CHECK(next.account_totals("team").uplink_bytes == 0);
    CHECK(next.account_totals("team").downlink_bytes == 0);
}

TEST_CASE("accounts: a full ledger retains existing identities and leaves unmapped users unmetered")
{
    session_registry registry;
    registry.set_limits(credentials());
    std::vector<traffic_record> records;
    records.reserve(max_traffic_records);
    records.push_back({"team", "desktop", "one", "a", 1, 2, 3});
    for (std::size_t i = 1; i < max_traffic_records; ++i)
    {
        records.push_back({"old", "", "gone", std::to_string(i), 1, 0, 0});
    }
    registry.restore_traffic(std::move(records));
    pace::run(
        [&](pace::io_context& io) -> pace::task<void>
        {
            auto existing = registry.track_backend(source(), make_stream_pair(io).first);
            REQUIRE(existing);
            co_await existing->write_all(pace::as_bytes("ok"));
            CHECK_FALSE(registry.track_backend(source(true), make_stream_pair(io).first));
            auto anonymous = source();
            anonymous.user.clear();
            anonymous.account_id = "spoofed";
            auto plain = registry.track_backend(anonymous, make_stream_pair(io).first);
            REQUIRE(plain);
            co_await plain->write_all(pace::as_bytes("unmapped"));
        }
    );
    CHECK(registry.traffic().size() == max_traffic_records);
    CHECK(registry.account_totals("team").uplink_bytes == 4);
    CHECK(registry.account_totals("spoofed").sessions == 0);
    CHECK(registry.totals().uplink_bytes == 10);
}

TEST_CASE("accounts: escaped identity bytes bound both restoration and new admissions")
{
    std::size_t remaining = 12;
    CHECK_FALSE(reserve_traffic_identity(remaining, "a", "\"", "\\", "xy\x01"));
    CHECK(remaining == 12);
    CHECK(reserve_traffic_identity(remaining, "a", "\"", "\\", "x\x01"));
    CHECK(remaining == 0);

    // Leave exactly enough room for ("team", "desktop", "one", "a"). One historical row alone
    // approaches the byte budget while remaining well below the count limit.
    auto history = []
    {
        constexpr auto payload = max_traffic_identity_bytes - 7 - 15; // "old", "gone" and the new key
        std::string user(payload / 6, '\x01');
        user.append(payload % 6, 'x');
        return traffic_record{"old", "", "gone", std::move(user), 1, 0, 0};
    };
    session_registry registry(0);
    registry.set_limits(credentials());
    std::vector<traffic_record> oversized;
    oversized.push_back(history());
    oversized.push_back({"team", "desktop", "one", "aa"});
    CHECK_THROWS_AS(registry.restore_traffic(std::move(oversized)), std::invalid_argument);
    CHECK(registry.traffic().empty());
    std::vector<traffic_record> prior;
    prior.push_back(history());
    registry.restore_traffic(std::move(prior));
    pace::run(
        [&](pace::io_context& io) -> pace::task<void>
        {
            auto existing = registry.track_backend(source(), make_stream_pair(io).first);
            REQUIRE(existing);
            existing.reset();
            CHECK_FALSE(registry.track_backend(source(true), make_stream_pair(io).first));
            auto reused = registry.track_backend(source(), make_stream_pair(io).first);
            REQUIRE(reused);
            co_await reused->write_all(pace::as_bytes("ok"));
        }
    );
    CHECK(registry.account_totals("team").sessions == 2);
    CHECK(registry.account_totals("team").uplink_bytes == 2);
}
