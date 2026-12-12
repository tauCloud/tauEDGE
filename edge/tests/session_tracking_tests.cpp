#include "fakes.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <exception>
#include <memory>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#include <doctest/doctest.h>
#include <edge/core/sessions.hpp>

using namespace std::chrono_literals;

namespace
{
using namespace tau::edge;
using namespace tau::edge::testing;

session_meta meta(std::string tag, std::string user, network transport = network::tcp)
{
    return {
        .id = next_session_id(),
        .inbound_tag = std::move(tag),
        .transport = transport,
        .destination = {"example.test", 443},
        .user = std::move(user),
    };
}

class exchange_handler final : public session_handler
{
public:
    explicit exchange_handler(session_registry& registry)
        : registry_(registry)
    {
    }

    pace::task<void> handle_stream(session_meta session, std::unique_ptr<stream> client) override
    {
        const auto request = co_await pace::read_exact(*client, 6);
        CHECK(to_text(request) == "upload");
        co_await client->write_all(pace::as_bytes("ack"));
        const auto active = registry_.active();
        REQUIRE(active.size() == 1);
        CHECK(active.front().meta.id == session.id);
        CHECK(active.front().uplink_bytes == 6);
        CHECK(active.front().downlink_bytes == 3);
        co_await client->shutdown_write();
    }

    pace::task<void> handle_datagram(session_meta session, std::unique_ptr<datagram_session> client) override
    {
        std::array<std::byte, 5> buffer{};
        const auto request = co_await client->receive(buffer);
        CHECK(request.peer == session.destination);
        CHECK(request.size == 5);
        co_await client->send(request.peer, pace::as_bytes("pong"));
        const auto total = registry_.totals(session.inbound_tag, session.user);
        CHECK(total.sessions == 2);
        CHECK(total.active == 1);
        CHECK(total.uplink_bytes == 11);
        CHECK(total.downlink_bytes == 7);
        client->close();
    }

private:
    session_registry& registry_;
};

class waiting_handler final : public session_handler
{
public:
    unsigned attempts = 0;

    pace::task<std::unique_ptr<stream>> connect_stream(session_meta, std::string) override
    {
        ++attempts;
        co_await pace::sleep_for(1h);
        co_return nullptr;
    }

    pace::task<void> handle_stream(session_meta, std::unique_ptr<stream>) override
    {
        co_await pace::sleep_for(1h); // A pending dial, independent of reads on the inbound stream.
    }

    pace::task<void> handle_datagram(session_meta, std::unique_ptr<datagram_session> client) override
    {
        std::array<std::byte, 16> buffer{};
        (void)co_await client->receive(buffer);
    }
};
} // namespace

TEST_CASE("sessions: TCP and UDP count delivered payload once across live and completed snapshots")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            session_registry registry;
            exchange_handler handler(registry);
            auto [client, peer] = make_stream_pair(io);
            co_await peer->write_all(pace::as_bytes("up"));
            co_await peer->write_all(pace::as_bytes("load"));
            co_await registry.handle_stream(handler, meta("edge", "bob"), std::move(client));
            CHECK(to_text(co_await pace::read_exact(*peer, 3)) == "ack");
            auto datagram = std::make_unique<fake_datagram_session>(io);
            auto info = meta("edge", "bob", network::udp);
            datagram->inject(info.destination, to_bytes("truncated"));
            co_await registry.handle_datagram(handler, std::move(info), std::move(datagram));
            CHECK(registry.active().empty());
            const auto total = registry.totals();
            CHECK(total.active == 0);
            CHECK(total.sessions == 2);
            CHECK(total.uplink_bytes == 11);
            CHECK(total.downlink_bytes == 7);
            CHECK(registry.totals("edge", "bob").uplink_bytes == total.uplink_bytes);
        }
    );
}

TEST_CASE("sessions: backend writes are uplink, reads are downlink and failed writes do not count")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            session_registry registry;
            auto [transport, peer] = make_stream_pair(io);
            auto backend = registry.track_backend(meta("web", ""), std::move(transport));
            co_await backend->write_all(pace::as_bytes("request"));
            co_await peer->write_all(pace::as_bytes("response"));
            CHECK(to_text(co_await pace::read_exact(*backend, 8)) == "response");
            co_await backend->shutdown_write();
            try
            {
                co_await backend->write_all(pace::as_bytes("lost"));
                FAIL("a write after shutdown should fail");
            }
            catch (const std::system_error& error)
            {
                CHECK(error.code() == std::errc::broken_pipe);
            }
            CHECK(registry.totals().active == 1);
            backend->close();
            const auto total = registry.totals("web", "");
            CHECK(total.active == 0);
            CHECK(total.sessions == 1);
            CHECK(total.uplink_bytes == 7);
            CHECK(total.downlink_bytes == 8);
        }
    );
}

TEST_CASE("sessions: cross-thread cancellation affects only existing sessions with the exact inbound and user")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            session_registry registry;
            waiting_handler handler;
            auto sibling = registry.track_backend(meta("two", "alice"), make_stream_pair(io).first);
            auto neighbor = registry.track_backend(meta("one", "bob"), make_stream_pair(io).first);
            auto backend = registry.track_backend(meta("one", "alice"), make_stream_pair(io).first);
            co_await pace::with_task_group(
                {.deadline = pace::deadline::after(5s)},
                [&](pace::task_group& group) -> pace::task<void>
                {
                    (void)group.spawn(
                        registry.handle_stream(handler, meta("one", "alice"), make_stream_pair(io).first)
                    );
                    (void)group.spawn(registry.handle_datagram(
                        handler,
                        meta("one", "alice", network::udp),
                        std::make_unique<fake_datagram_session>(io)
                    ));
                    (void)group.spawn(
                        [&]() -> pace::task<void>
                        {
                            std::array<std::byte, 1> byte{};
                            try
                            {
                                (void)co_await backend->read_some(byte);
                                FAIL("the backend should have been closed");
                            }
                            catch (const std::system_error& error)
                            {
                                CHECK(error.code() == std::errc::operation_canceled);
                            }
                        }
                    );
                    while (registry.totals("one", "alice").active != 3)
                    {
                        co_await pace::yield();
                    }
                    std::size_t requested = 0;
                    std::thread worker([&] { requested = registry.cancel_user("one", "alice"); });
                    worker.join();
                    CHECK(requested == 3);
                    CHECK(registry.cancel_user("one", "alice") == 0);
                    for (const auto& item : registry.active())
                    {
                        CHECK(item.cancel_requested == (item.meta.inbound_tag == "one" && item.meta.user == "alice"));
                    }
                }
            );
            CHECK(registry.totals("one", "alice").active == 0);
            CHECK(registry.totals("one", "bob").active == 1);
            CHECK(registry.totals("two", "alice").active == 1);
            auto later = registry.track_backend(meta("one", "alice"), make_stream_pair(io).first);
            co_await later->write_all(pace::as_bytes("new"));
            CHECK(registry.totals("one", "alice").uplink_bytes == 3);
        }
    );
}

TEST_CASE("sessions: bounded idle history preserves active users and node totals")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            session_registry registry(2);
            auto active = registry.track_backend(meta("edge", "active"), make_stream_pair(io).first);
            for (const auto* name : {"alice", "bob", "alice", "carol"})
            {
                auto session = registry.track_backend(meta("edge", name), make_stream_pair(io).first);
                co_await session->write_all(pace::as_bytes("x"));
            }
            CHECK(registry.totals("edge", "alice").sessions == 2);
            CHECK(registry.totals("edge", "bob").sessions == 0);
            CHECK(registry.totals("edge", "carol").sessions == 1);
            CHECK(registry.totals("edge", "active").active == 1);
            CHECK(registry.totals().sessions == 5);
            CHECK(registry.totals().uplink_bytes == 4);
            session_registry no_history(0);
            no_history.track_backend(meta("edge", "anonymous"), make_stream_pair(io).first)->close();
            CHECK(no_history.totals("edge", "anonymous").sessions == 0);
            CHECK(no_history.totals().sessions == 1);
        }
    );
}

TEST_CASE("sessions: changing a shared TCP and UDP limit only affects new admissions")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            session_registry registry;
            recording_handler next;
            auto first = registry.track_backend(meta("edge", "alice"), make_stream_pair(io).first);
            auto second = registry.track_backend(meta("edge", "alice"), make_stream_pair(io).first);
            registry.set_limits({{.inbound_tag = "edge", .user = "alice", .max_sessions = 1}});
            co_await first->write_all(pace::as_bytes("a"));
            co_await second->write_all(pace::as_bytes("b"));
            auto [excess, peer] = make_stream_pair(io);
            co_await registry.handle_stream(next, meta("edge", "alice"), std::move(excess));
            CHECK(next.streams.empty());
            std::array<std::byte, 1> byte{};
            CHECK(co_await pace::with_deadline(pace::deadline::after(3s), peer->read_some(byte)) == 0);
            first->close();
            co_await registry.handle_datagram(
                next,
                meta("edge", "alice", network::udp),
                std::make_unique<fake_datagram_session>(io)
            );
            CHECK(next.datagrams.empty());
            CHECK(registry.totals().sessions == 2);
            CHECK(registry.totals().uplink_bytes == 2);
            second->close();
            co_await registry.handle_datagram(
                next,
                meta("edge", "alice", network::udp),
                std::make_unique<fake_datagram_session>(io)
            );
            CHECK(next.datagrams.size() == 1);
            CHECK(registry.totals().sessions == 3);
            CHECK(registry.totals().active == 0);
        }
    );
}

TEST_CASE("sessions: a live ban cancels old sessions and a later unban leaves new ones alone")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            session_registry registry;
            recording_handler next;
            auto old = registry.track_backend(meta("edge", "alice"), make_stream_pair(io).first);
            auto sibling = registry.track_backend(meta("other", "alice"), make_stream_pair(io).first);
            std::thread worker([&] { registry.set_limits({{"edge", "alice", true}}); });
            worker.join();
            // The I/O loop has not yet processed the cancellation callback. Do not allow a final ready write.
            try
            {
                co_await old->write_all(pace::as_bytes("late"));
                FAIL("a cancelled backend should reject a new write immediately");
            }
            catch (const std::system_error& error)
            {
                CHECK(error.code() == std::errc::operation_canceled);
            }
            CHECK_FALSE(registry.track_backend(meta("edge", "alice"), make_stream_pair(io).first));
            co_await registry.handle_stream(next, meta("edge", "alice"), make_stream_pair(io).first);
            CHECK(next.streams.empty());
            registry.set_limits({});
            auto fresh = registry.track_backend(meta("edge", "alice"), make_stream_pair(io).first);
            REQUIRE(fresh);
            co_await pace::with_deadline(
                pace::deadline::after(3s),
                [&]() -> pace::task<void>
                {
                    while (registry.totals("edge", "alice").active != 1)
                    {
                        co_await pace::yield();
                    }
                }
            );
            co_await fresh->write_all(pace::as_bytes("ok"));
            co_await sibling->write_all(pace::as_bytes("unchanged"));
            CHECK(registry.totals("edge", "alice").sessions == 2);
            CHECK(registry.totals("edge", "alice").uplink_bytes == 2);
            CHECK(registry.totals("other", "alice").active == 1);
        }
    );
}

TEST_CASE("sessions: anonymous rules match exactly and invalid replacements preserve the previous table")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            session_registry registry;
            registry.set_limits({{"edge", "", true}});
            CHECK_THROWS_AS(registry.set_limits({{"two", "u"}, {"two", "u"}}), std::invalid_argument);
            CHECK_THROWS_AS(registry.set_limits({{"", "u"}}), std::invalid_argument);
            CHECK_FALSE(registry.track_backend(meta("edge", ""), make_stream_pair(io).first));
            CHECK(registry.track_backend(meta("edge", "bob"), make_stream_pair(io).first));
            CHECK(registry.track_backend(meta("other", ""), make_stream_pair(io).first));
            CHECK(registry.totals().sessions == 2);
            co_return;
        }
    );
}

TEST_CASE("sessions: two workers sharing one admission slot cannot both enter")
{
    session_registry registry;
    registry.set_limits({{.inbound_tag = "edge", .user = "alice", .max_sessions = 1}});
    std::atomic<int> ready{0};
    std::atomic<int> checked{0};
    std::atomic<int> accepted{0};
    const auto attempt = [&](pace::io_context& io) -> pace::task<void>
    {
        ++ready;
        while (ready != 2)
        {
            co_await pace::yield();
        }
        auto backend = registry.track_backend(meta("edge", "alice"), make_stream_pair(io).first);
        if (backend)
        {
            ++accepted;
        }
        ++checked;
        while (checked != 2)
        {
            co_await pace::yield(); // Keep the admitted stream live until both workers have attempted admission.
        }
    };
    const auto run = [&]
    { pace::run([&](pace::io_context& io) { return pace::with_deadline(pace::deadline::after(3s), attempt(io)); }); };
    std::exception_ptr failure;
    std::jthread other(
        [&]
        {
            try
            {
                run();
            }
            catch (...)
            {
                failure = std::current_exception();
            }
        }
    );
    run();
    other.join();
    if (failure)
    {
        std::rethrow_exception(failure);
    }
    CHECK(accepted.load() == 1);
    CHECK(registry.totals().sessions == 1);
    CHECK(registry.totals().active == 0);
}

TEST_CASE("sessions: HTTP policy rejects before dialing and cancels an in-flight dial")
{
    pace::run(
        []() -> pace::task<void>
        {
            session_registry registry;
            waiting_handler handler;
            const auto attempt = [&]() -> pace::task<void>
            {
                try
                {
                    (void)co_await registry.connect_stream(handler, meta("site", ""), "test.example");
                    FAIL("a rejected backend must not open");
                }
                catch (const std::system_error& error)
                {
                    CHECK(error.code() == std::errc::permission_denied);
                }
            };
            registry.set_limits({{"site", "", true}});
            co_await attempt();
            CHECK(handler.attempts == 0);
            CHECK(registry.totals().sessions == 0);
            registry.set_limits({});
            co_await pace::with_task_group(
                {.deadline = pace::deadline::after(5s)},
                [&](pace::task_group& group) -> pace::task<void>
                {
                    auto pending = group.spawn(attempt());
                    while (handler.attempts == 0)
                    {
                        co_await pace::yield();
                    }
                    CHECK(registry.cancel_user("site", "") == 1);
                    co_await std::move(pending);
                }
            );
            CHECK(registry.totals().active == 0);
        }
    );
}

TEST_CASE("sessions: trusted identity mappings, device cancellation and reassignment across listeners")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            session_registry registry;
            std::vector<session_limit> rules{
                {.inbound_tag = "a", .user = "alice", .account_id = "team", .device_id = "phone"},
                {.inbound_tag = "b", .user = "bob", .account_id = "team", .device_id = "laptop"},
                {.inbound_tag = "c", .user = "carol", .account_id = "other", .device_id = "phone"},
            };
            registry.set_limits(rules);
            auto connect = [&](session_meta data)
            {
                data.account_id = "spoofed";
                data.device_id = "fake";
                return registry.track_backend(data, make_stream_pair(io).first);
            };
            auto first = connect(meta("a", "alice"));
            auto second = connect(meta("b", "bob"));
            auto third = connect(meta("c", "carol"));
            const auto anonymous = meta("d", "");
            auto fourth = connect(anonymous);
            auto rows = registry.active();
            REQUIRE(rows.size() == 4);
            CHECK(rows.front().meta.account_id == "team");
            CHECK(rows.front().meta.device_id == "phone");
            CHECK(rows.back().meta.account_id.empty());
            CHECK(rows.back().meta.device_id.empty());
            CHECK(registry.cancel_account("") == 0);
            CHECK(registry.cancel_account("team", "phone") == 1);
            CHECK(registry.cancel_account("team") == 1);
            CHECK(registry.cancel_session(anonymous.id));
            CHECK_FALSE(registry.cancel_session(anonymous.id));
            const auto third_active = [&]
            {
                for (const auto& row : registry.active())
                {
                    if (row.meta.account_id == "other" && !row.cancel_requested)
                    {
                        return true;
                    }
                }
                return false;
            };
            CHECK(third_active());
            rules[2].account_id = "new";
            registry.set_limits(rules);
            CHECK_FALSE(third_active());
            auto replacement = connect(meta("c", "carol"));
            CHECK(registry.cancel_account("new") == 1);
            CHECK_THROWS_AS(registry.set_limits({{.inbound_tag = "a", .account_id = "bad"}}), std::invalid_argument);
            CHECK_THROWS_AS(
                registry.set_limits({{.inbound_tag = "a", .user = "user", .device_id = "bad"}}),
                std::invalid_argument
            );
            co_return;
        }
    );
}

TEST_CASE("sessions: throttled backend writes wake on cancellation and rate updates without counting rejected bytes")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            session_registry registry;
            registry.set_limits({{.inbound_tag = "proxy", .user = "alice", .uplink_bytes_per_second = 1}});
            auto [socket, peer] = make_stream_pair(io);
            auto [other, other_peer] = make_stream_pair(io);
            const auto identity = meta("proxy", "alice");
            auto stopped = registry.track_backend(identity, std::move(socket));
            auto continuing = registry.track_backend(meta("proxy", "alice"), std::move(other));
            co_await pace::with_task_group(
                {.deadline = pace::deadline::after(3s)},
                [&](pace::task_group& group) -> pace::task<void>
                {
                    auto cancelled = group.spawn(
                        [&]() -> pace::task<void>
                        {
                            try
                            {
                                co_await stopped->write_all(pace::as_bytes("cancelled"));
                                FAIL("cancelled write succeeded");
                            }
                            catch (const std::system_error& error)
                            {
                                CHECK(error.code() == std::errc::operation_canceled);
                            }
                        }
                    );
                    auto waiting = group.spawn(
                        [&]() -> pace::task<void> { co_await continuing->write_all(pace::as_bytes("continue")); }
                    );
                    co_await pace::sleep_for(25ms);
                    CHECK(registry.totals().uplink_bytes == 0);
                    CHECK(registry.cancel_session(identity.id));
                    co_await std::move(cancelled);
                    registry.set_limits({});
                    co_await std::move(waiting);
                    CHECK(to_text(co_await pace::read_exact(*other_peer, 8)) == "continue");
                    CHECK(registry.totals().uplink_bytes == 8);
                }
            );
        }
    );
}

TEST_CASE("sessions: expiry cancels live transports, blocks new admission and respects renewal")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            session_registry registry;
            const auto due = std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now()) + 1h;
            session_limit rule{.inbound_tag = "proxy", .user = "user", .expires_at = due};
            auto open = [&] { return registry.track_backend(meta("proxy", "user"), make_stream_pair(io).first); };
            registry.set_limits({rule});
            auto first = open();
            REQUIRE(first);
            CHECK(registry.expire(due - 1s) == 0);
            rule.expires_at = due + 1h;
            registry.set_limits({rule});
            CHECK(registry.expire(due) == 0);
            CHECK(registry.expire(due + 1h) == 1);
            CHECK(registry.expire(due + 1h) == 0);
            CHECK_FALSE(open());
            registry.set_limits({});
            auto renewed = open();
            REQUIRE(renewed);
            rule.expires_at = std::chrono::sys_seconds(1s);
            registry.set_limits({rule});
            CHECK_FALSE(open());
            CHECK(registry.cancel_user("proxy", "user") == 0);
            co_return;
        }
    );
}
