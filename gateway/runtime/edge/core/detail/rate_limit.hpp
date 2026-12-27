#pragma once

#include <pace/runtime/task.hpp>
#include <pace/runtime/this_context.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <mutex>

namespace tau::edge::detail
{
/// One direction of a shared byte budget. The owner must outlive every acquire().
class rate_limit
{
public:
    [[nodiscard]] bool enabled() const noexcept
    {
        return rate_.load(std::memory_order_relaxed) != 0;
    }

    void set_rate(std::uint32_t bytes_per_second) noexcept
    {
        const std::lock_guard lock(mutex_);
        const auto prior = rate_.load(std::memory_order_relaxed);
        if (prior == bytes_per_second)
        {
            return;
        }
        refill(prior);
        const auto capacity = bytes_per_second * burst;
        available_ = prior ? std::min(available_, capacity) : capacity;
        if (!bytes_per_second)
        {
            // Release current callers even if the rate is re-enabled before they wake.
            ++generation_;
            waiting_ = 0;
            share_ = 0;
        }
        rate_.store(bytes_per_second, std::memory_order_relaxed);
    }

    pace::task<void> acquire(std::size_t bytes)
    {
        if (!bytes || !enabled())
        {
            co_return;
        }
        (co_await pace::this_task::cancellation()).throw_if_cancelled();
        reservation request{*this};
        auto rate = rate_.load(std::memory_order_relaxed);
        if (!rate)
        {
            co_return;
        }
        refill(rate);
        const auto cost = static_cast<double>(bytes);
        if (cost <= available_)
        {
            available_ -= cost;
            co_return;
        }

        // Only spend earned credit. A large request can span many refills without borrowing future
        // capacity from other callers. Each waiter sleeps on its own context, never holding the mutex.
        const auto target = share_ + (cost - available_);
        available_ = 0;
        request.generation = generation_;
        ++waiting_;
        while (share_ < target)
        {
            const auto seconds = (target - share_) * static_cast<double>(waiting_) / rate;
            request.lock.unlock();
            co_await pace::sleep_for(std::chrono::duration<double>(std::clamp(seconds, 0.001, 0.020)));
            request.lock.lock();
            if (request.generation != generation_)
            {
                co_return;
            }
            rate = rate_.load(std::memory_order_relaxed);
            refill(rate);
        }
        // Return the surplus accrued between the last timer tick and resumption.
        available_ = std::min(rate * burst, available_ + (share_ - target));
    }

private:
    using clock = std::chrono::steady_clock;
    static constexpr double burst = 0.1;

    // On cancellation or coroutine destruction during a sleep, account for the elapsed time
    // before leaving the shared budget. Disabling already released all previous waiters.
    struct reservation
    {
        rate_limit& owner;
        std::unique_lock<std::mutex> lock{owner.mutex_};
        std::uint64_t generation = 0;

        ~reservation()
        {
            if (!generation)
            {
                return;
            }
            if (!lock.owns_lock())
            {
                lock.lock();
                owner.refill(owner.rate_.load(std::memory_order_relaxed));
            }
            if (generation == owner.generation_ && --owner.waiting_ == 0)
            {
                owner.share_ = 0;
            }
        }
    };

    void refill(std::uint32_t rate) noexcept
    {
        const auto now = clock::now();
        const auto elapsed = std::chrono::duration<double>(now - updated_).count();
        updated_ = now;
        const auto earned = std::min(burst, elapsed) * rate;
        if (waiting_)
        {
            share_ += earned / static_cast<double>(waiting_);
        }
        else
        {
            available_ = std::min(rate * burst, available_ + earned);
        }
    }

    std::atomic<std::uint32_t> rate_{0};
    std::mutex mutex_;
    clock::time_point updated_{};
    std::uint64_t generation_ = 1;
    std::size_t waiting_ = 0;
    double available_ = 0;
    double share_ = 0; ///< Cumulative credit per waiter. A new arrival uses this as its starting point.
};
} // namespace tau::edge::detail
