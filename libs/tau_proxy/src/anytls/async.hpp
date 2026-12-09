#pragma once

// Single-context coroutine primitives for the AnyTLS session. Protocol-agnostic; candidates for a shared tau_proxy
// detail header (the same event exists in edge/core/tun/wakeup.hpp, which a shared library cannot include).
// PACE 1.0.0 has no async mutex or event; both are built on pace::scheduler_access, which PACE documents as
// implementation support only. Replace them once PACE provides these (TabNahida/PACE#53).

#include <pace/runtime/cancellation.hpp>
#include <pace/runtime/io_context.hpp>
#include <pace/runtime/task.hpp>

#include <coroutine>
#include <stdexcept>
#include <system_error>
#include <utility>

namespace tau::proxy::anytls::detail
{
template <class Promise>
pace::cancellation_token token_of(std::coroutine_handle<Promise> handle) noexcept
{
    if constexpr (requires { handle.promise().cancellation; })
    {
        return handle.promise().cancellation;
    }
    else
    {
        return {};
    }
}

/// One coroutine on one io_context waits until something else on that context calls notify(). A notify() with
/// nobody waiting is remembered, so the next wait completes at once; waiters re-check their condition in a loop. The
/// wait observes the task's cancellation token and the context's stop. Resumption goes through the ready queue.
class event
{
public:
    explicit event(pace::io_context& io) noexcept
        : io_(&io)
    {
    }

    event(const event&) = delete;
    event& operator=(const event&) = delete;

    ~event()
    {
        if (waiter_)
        {
            waiter_->owner = nullptr;
        }
    }

    struct [[nodiscard]] awaiter
    {
        event* owner;
        std::coroutine_handle<> handle{};
        pace::cancellation_token token{};
        pace::io_context::cancellation_handle registration{};
        std::error_code error{};

        explicit awaiter(event& target) noexcept
            : owner(&target)
        {
        }

        awaiter(const awaiter&) = delete;
        awaiter& operator=(const awaiter&) = delete;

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
                throw std::logic_error("tau::proxy::anytls: a second concurrent wait on one operation");
            }
            token = token_of(suspended);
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

private:
    pace::io_context* io_;
    awaiter* waiter_ = nullptr;
    bool signaled_ = false;
};

/// A FIFO coroutine mutex on one io_context. lock() completes with the mutex held; unlock() hands it to the oldest
/// waiter. A waiter that is cancelled before it gets the mutex leaves the queue and throws. Use on the owning thread.
class async_mutex
{
public:
    explicit async_mutex(pace::io_context& io) noexcept
        : io_(&io)
    {
    }

    async_mutex(const async_mutex&) = delete;
    async_mutex& operator=(const async_mutex&) = delete;

    ~async_mutex()
    {
        for (auto* waiting = first_; waiting; waiting = waiting->next)
        {
            waiting->owner = nullptr;
        }
    }

    struct [[nodiscard]] awaiter
    {
        async_mutex* owner;
        awaiter* next = nullptr;
        awaiter* previous = nullptr;
        bool queued = false;
        std::coroutine_handle<> handle{};
        pace::cancellation_token token{};
        pace::io_context::cancellation_handle registration{};
        std::error_code error{};

        explicit awaiter(async_mutex& target) noexcept
            : owner(&target)
        {
        }

        awaiter(const awaiter&) = delete;
        awaiter& operator=(const awaiter&) = delete;

        ~awaiter()
        {
            if (owner && queued)
            {
                owner->unlink(*this);
            }
        }

        bool await_ready() noexcept
        {
            if (!owner->locked_)
            {
                owner->locked_ = true;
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
            token = token_of(suspended);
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
                        if (owner && queued)
                        {
                            owner->unlink(*this);
                            error = reason;
                            pace::scheduler_access::schedule(*owner->io_, handle);
                        }
                    }
                );
            }
            handle = suspended;
            owner->append(*this);
            return true;
        }

        void await_resume()
        {
            registration.cancel();
            // A waiter that was handed the mutex keeps it even if its token fired meanwhile; the caller's next
            // operation sees the cancellation.
            if (error)
            {
                throw std::system_error(error);
            }
        }
    };

    /// Acquires the mutex. Throws std::system_error with the token's error when cancelled while queued.
    awaiter lock() noexcept
    {
        return awaiter(*this);
    }

    /// Releases the mutex, handing it to the oldest waiter if any.
    void unlock() noexcept
    {
        if (auto* next = first_)
        {
            unlink(*next);
            pace::scheduler_access::schedule(*io_, next->handle);
            return;
        }
        locked_ = false;
    }

    /// Unlocks on destruction.
    class guard
    {
    public:
        explicit guard(async_mutex& mutex) noexcept
            : mutex_(&mutex)
        {
        }

        guard(const guard&) = delete;
        guard& operator=(const guard&) = delete;

        ~guard()
        {
            mutex_->unlock();
        }

    private:
        async_mutex* mutex_;
    };

private:
    void append(awaiter& waiting) noexcept
    {
        waiting.queued = true;
        waiting.previous = last_;
        waiting.next = nullptr;
        if (last_)
        {
            last_->next = &waiting;
        }
        else
        {
            first_ = &waiting;
        }
        last_ = &waiting;
    }

    void unlink(awaiter& waiting) noexcept
    {
        if (waiting.previous)
        {
            waiting.previous->next = waiting.next;
        }
        else
        {
            first_ = waiting.next;
        }
        if (waiting.next)
        {
            waiting.next->previous = waiting.previous;
        }
        else
        {
            last_ = waiting.previous;
        }
        waiting.next = waiting.previous = nullptr;
        waiting.queued = false;
    }

    pace::io_context* io_;
    bool locked_ = false;
    awaiter* first_ = nullptr;
    awaiter* last_ = nullptr;
};
} // namespace tau::proxy::anytls::detail
