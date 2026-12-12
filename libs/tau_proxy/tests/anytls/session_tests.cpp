#include <pace/runtime.hpp>
#include "anytls/session.hpp"
#include "test_support.hpp"

#include <array>
#include <memory>
#include <string>
#include <vector>

#include <doctest/doctest.h>

using namespace tau::proxy::anytls;
using namespace tau::proxy::anytls::testing;
using namespace std::chrono_literals;

namespace
{
// Hold the first PSH on the transport so subsequent writers really queue on the session mutex.
class gated_transport final : public tau::proxy::stream
{
public:
    explicit gated_transport(pace::io_context& io)
        : entered(io)
        , release(io)
        , io_(io)
    {
    }

    pace::task<std::size_t> read_some(std::span<std::byte>) override
    {
        co_return 0;
    }

    pace::task<void> write_all(std::span<const std::byte> bytes) override
    {
        if (writes.empty())
        {
            entered.set();
            co_await release.wait();
        }
        writes.push_back(text_of(bytes.subspan(frame_header_size)));
    }

    pace::task<void> shutdown_write() override
    {
        co_return;
    }

    void close() noexcept override
    {
        release.set();
    }

    pace::io_context& context() const noexcept override
    {
        return io_;
    }

    pace::async_event entered;
    pace::async_event release;
    std::vector<std::string> writes;

private:
    pace::io_context& io_;
};

std::shared_ptr<detail::session> server_session(std::unique_ptr<gated_transport> transport)
{
    detail::session::config config;
    config.side = detail::session::role::server;
    detail::frame_reader reader(*transport);
    return std::make_shared<detail::session>(std::move(config), std::move(transport), std::move(reader));
}
} // namespace

TEST_CASE("anytls: cancelling a woken reader preserves the buffered bytes for its successor")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto session = server_session(std::make_unique<gated_transport>(io));
            detail::stream_state state(1, io);
            pace::async_event waiting(io);
            pace::cancellation_source cancel;
            std::array<std::byte, 4> buffer{};
            std::error_code failure;
            co_await pace::with_task_group(
                {.deadline = pace::deadline::after(3s)},
                [&](pace::task_group& group) -> pace::task<void>
                {
                    (void)group.spawn(
                        [&]() -> pace::task<void>
                        {
                            waiting.set();
                            failure = co_await failure_of(
                                pace::with_cancellation(cancel.token(), session->read(state, buffer))
                            );
                        }
                    );
                    co_await waiting.wait();
                    state.rx.append(bytes_of("data"));
                    state.readable.set();
                    cancel.request_cancellation();
                }
            );
            CHECK(failure == std::errc::operation_canceled);
            REQUIRE(state.rx.size() == buffer.size());
            CHECK(co_await session->read(state, buffer) == buffer.size());
            CHECK(text_of(buffer) == "data");
        }
    );
}

TEST_CASE("anytls: cancellation during a write lock handoff skips the cancelled stream and wakes the next writer")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            auto transport = std::make_unique<gated_transport>(io);
            auto& wire = *transport;
            auto session = server_session(std::move(transport));
            detail::stream_state one(1, io), two(2, io), three(3, io);
            pace::async_event queued(io);
            pace::cancellation_source cancel;
            std::error_code failure;
            co_await pace::with_task_group(
                {.deadline = pace::deadline::after(3s)},
                [&](pace::task_group& group) -> pace::task<void>
                {
                    (void)group.spawn(
                        [&]() -> pace::task<void>
                        {
                            co_await session->write(one, bytes_of("one"));
                            // The lock is handed to stream 2, but its continuation has not run yet.
                            cancel.request_cancellation();
                        }
                    );
                    co_await wire.entered.wait();
                    (void)group.spawn(
                        [&]() -> pace::task<void>
                        {
                            queued.set();
                            failure = co_await failure_of(
                                pace::with_cancellation(cancel.token(), session->write(two, bytes_of("two")))
                            );
                        }
                    );
                    co_await queued.wait();
                    (void)group.spawn(
                        [&]() -> pace::task<void>
                        {
                            queued.set();
                            co_await session->write(three, bytes_of("three"));
                        }
                    );
                    co_await queued.wait();
                    wire.release.set();
                }
            );
            CHECK(failure == std::errc::operation_canceled);
            CHECK_FALSE(session->closed());
            CHECK(wire.writes == std::vector<std::string>{"one", "three"});
        }
    );
}
