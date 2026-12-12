#include <pace/runtime.hpp>

#include <chrono>
#include <future>
#include <limits>
#include <system_error>

#include <doctest/doctest.h>
#include <edge/core/detail/rate_limit.hpp>

using namespace std::chrono_literals;
using std::chrono::steady_clock;
using tau::edge::detail::rate_limit;

TEST_CASE("rate limit: unchanged rates preserve credit and a packet can exceed the burst")
{
    pace::run(
        []() -> pace::task<void>
        {
            rate_limit budget;
            CHECK_FALSE(budget.enabled());
            co_await budget.acquire(std::numeric_limits<std::size_t>::max());
            const auto start = steady_clock::now();
            budget.set_rate(1000);
            CHECK(budget.enabled());
            co_await budget.acquire(100);
            budget.set_rate(1000);
            co_await pace::with_deadline(pace::deadline::after(3s), budget.acquire(150));
            // 250 bytes less one initial 100-byte burst take at least 150 ms.
            CHECK(steady_clock::now() - start >= 140ms);
        }
    );
}

TEST_CASE("rate limit: separate PACE contexts draw from one shared direction")
{
    rate_limit budget;
    budget.set_rate(1000);
    const auto worker = [&]
    { pace::run([&] { return pace::with_deadline(pace::deadline::after(3s), budget.acquire(125)); }); };
    const auto start = steady_clock::now();
    auto other = std::async(std::launch::async, worker);
    worker();
    other.get();
    CHECK(steady_clock::now() - start >= 140ms);
}

TEST_CASE("rate limit: cancellation leaves no outstanding debt for another stream")
{
    pace::run(
        []() -> pace::task<void>
        {
            rate_limit budget;
            budget.set_rate(1000);
            try
            {
                co_await pace::with_deadline(pace::deadline::after(20ms), budget.acquire(1000000));
                FAIL("the large request should still be waiting");
            }
            catch (const std::system_error& error)
            {
                CHECK(error.code() == std::errc::timed_out);
            }
            co_await pace::with_deadline(pace::deadline::after(1s), budget.acquire(10));
        }
    );
}

TEST_CASE("rate limit: disabling a slow direction releases sleepers even across a rapid re-enable")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            rate_limit upload, download;
            upload.set_rate(1);
            download.set_rate(1000);
            pace::async_event started(io);
            co_await pace::with_task_group(
                {.deadline = pace::deadline::after(1s)},
                [&](pace::task_group& group) -> pace::task<void>
                {
                    auto waiting = group.spawn(
                        [&]() -> pace::task<void>
                        {
                            started.set();
                            co_await upload.acquire(65535);
                        }
                    );
                    co_await started.wait();
                    co_await download.acquire(100);
                    upload.set_rate(0);
                    CHECK_FALSE(upload.enabled());
                    upload.set_rate(1);
                    co_await std::move(waiting);
                }
            );
        }
    );
}

TEST_CASE("rate limit: raising a live rate accelerates a pending packet without granting a fresh burst")
{
    pace::run(
        [](pace::io_context& io) -> pace::task<void>
        {
            rate_limit budget;
            budget.set_rate(1);
            pace::async_event started(io);
            co_await pace::with_task_group(
                {.deadline = pace::deadline::after(2s)},
                [&](pace::task_group& group) -> pace::task<void>
                {
                    auto waiting = group.spawn(
                        [&]() -> pace::task<void>
                        {
                            started.set();
                            co_await budget.acquire(100);
                        }
                    );
                    co_await started.wait();
                    const auto raised = steady_clock::now();
                    budget.set_rate(1000);
                    co_await std::move(waiting);
                    CHECK(steady_clock::now() - raised >= 90ms);
                }
            );
        }
    );
}
