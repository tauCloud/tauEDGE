#pragma once

#include <pace/runtime/io_context.hpp>
#include <pace/runtime/task.hpp>

#include <coroutine>
#include <stdexcept>
#include <system_error>
#include <utility>

namespace tau::edge::tun::detail
{
/// One coroutine on one io_context waits until something else on that context calls notify(). A notify() with
/// nobody waiting is remembered, so the next wait completes at once; waiters re-check their condition in a loop, so
/// a stale notification only costs one spurious wake. The wait observes the task's cancellation token and the
/// context's stop, like PACE's own awaiters. Resumption goes through the ready queue, never inline, so notify()
/// is safe to call from inside the engine's packet processing.
class wakeup
{
public:
    explicit wakeup(pace::io_context& io) noexcept
        : io_(&io)
    {
    }

    wakeup(const wakeup&) = delete;
    wakeup& operator=(const wakeup&) = delete;

    ~wakeup()
    {
        if (waiter_)
        {
            waiter_->owner = nullptr;
        }
    }

    struct [[nodiscard]] awaiter
    {
        wakeup* owner;
        std::coroutine_handle<> handle{};
        pace::cancellation_token token{};
        pace::io_context::cancellation_handle registration{};
        std::error_code error{};

        explicit awaiter(wakeup& target) noexcept
            : owner(&target)
        {
        }

        awaiter(const awaiter&) = delete;
        awaiter& operator=(const awaiter&) = delete;

        // A coroutine destroyed while suspended here (its context was destroyed) unlinks itself.
        ~awaiter()
        {
            if (owner && owner->waiter_ == this)
            {
                owner->waiter_ = nullptr;
            }
        }

        bool await_ready() noexcept
        {
            if (owner->signaled_)
            {
                owner->signaled_ = false;
                return true;
            }
            if (owner->io_->stopped())
            {
                error = std::make_error_code(std::errc::operation_canceled);
                return true;
            }
            return false;
        }

        template <class Promise>
        bool await_suspend(std::coroutine_handle<Promise> suspended)
        {
            if (owner->waiter_)
            {
                throw std::logic_error("tau::edge::tun: a second concurrent wait on one operation");
            }
            if constexpr (requires { suspended.promise().cancellation; })
            {
                token = suspended.promise().cancellation;
            }
            if (token.can_be_cancelled())
            {
                if (auto reason = token.error())
                {
                    error = reason;
                    return false;
                }
                registration = owner->io_->on_cancel(
                    token,
                    [this](std::error_code reason)
                    {
                        if (owner && owner->waiter_ == this)
                        {
                            owner->waiter_ = nullptr;
                            error = reason;
                            pace::scheduler_access::schedule(*owner->io_, handle);
                        }
                    }
                );
            }
            handle = suspended;
            owner->waiter_ = this;
            return true;
        }

        void await_resume()
        {
            registration.cancel();
            if (token.can_be_cancelled())
            {
                if (auto reason = token.error())
                {
                    throw std::system_error(reason);
                }
            }
            if (error)
            {
                throw std::system_error(error);
            }
        }
    };

    /// Completes after the next notify() (or at once if one is pending). Throws std::system_error with the task
    /// token's error, or operation_canceled once the context is stopped. One waiter at a time.
    awaiter wait() noexcept
    {
        return awaiter(*this);
    }

    /// Wakes the waiter, or remembers the notification for the next wait. Call on the context's thread.
    void notify() noexcept
    {
        if (auto* waiting = std::exchange(waiter_, nullptr))
        {
            pace::scheduler_access::schedule(*io_, waiting->handle);
        }
        else
        {
            signaled_ = true;
        }
    }

    [[nodiscard]] bool waiting() const noexcept
    {
        return waiter_ != nullptr;
    }

    [[nodiscard]] pace::io_context& context() const noexcept
    {
        return *io_;
    }

private:
    pace::io_context* io_;
    awaiter* waiter_ = nullptr;
    bool signaled_ = false;
};
} // namespace tau::edge::tun::detail
