#pragma once

#include <pace/runtime/io_context.hpp>

#include <atomic>
#include <cstddef>
#include <map>
#include <memory>
#include <mutex>
#include <system_error>
#include <utility>

namespace tau::edge::detail
{
/// A client per context and optional server index. Callers borrow clients until their last session/query finishes.
/// After that, the node can release clients on their respective owners while the runtime is still running.
template <class Client>
class context_pool
{
    struct slot
    {
        std::unique_ptr<Client> client;
        bool posted = false;
        std::atomic<bool> released{false};

        void release() noexcept
        {
            client.reset();
            released.store(true, std::memory_order_release);
        }
    };

public:
    [[nodiscard]] Client* find(pace::io_context& io, std::size_t index = 0)
    {
        const std::lock_guard lock(mutex_);
        check_running();
        const auto found = clients_.find({&io, index});
        return found == clients_.end() ? nullptr : found->second->client.get();
    }

    /// Another first use on the same context may have won while the caller was resolving the server.
    Client& insert(pace::io_context& io, std::unique_ptr<Client> made, std::size_t index = 0)
    {
        auto entry = std::make_shared<slot>();
        entry->client = std::move(made);
        const std::lock_guard lock(mutex_);
        check_running();
        const auto [it, inserted] = clients_.try_emplace({&io, index}, std::move(entry));
        return *it->second->client;
    }

    /// Poll from a single collector, only after all users have finished. The pool and its dependencies stay alive
    /// until every destructor has returned. A stopped context may discard a post. In that case the node keeps the
    /// pool until after runtime shutdown, as it does for the current generation.
    [[nodiscard]] bool try_retire() noexcept
    {
        const std::lock_guard lock(mutex_);
        retiring_ = true;
        bool ready = true;
        for (const auto& [key, entry] : clients_)
        {
            if (entry->released.load(std::memory_order_acquire))
            {
                continue;
            }
            auto* owner = key.first;
            if (owner == pace::io_context::current())
            {
                entry->release();
                continue;
            }
            ready = false;
            if (!entry->posted)
            {
                try
                {
                    owner->post(
                        [weak = std::weak_ptr<slot>(entry)]
                        {
                            if (auto held = weak.lock())
                            {
                                held->release();
                            }
                        }
                    );
                    entry->posted = true;
                }
                catch (...)
                {
                    // No allocation or the owner has stopped. The next sweep can retry.
                }
            }
        }
        return ready;
    }

private:
    std::mutex mutex_;

    // A closing transport may try to redial after its slot was released on another worker.
    void check_running() const
    {
        if (retiring_)
        {
            throw std::system_error(std::make_error_code(std::errc::operation_canceled), "client pool retired");
        }
    }

    bool retiring_ = false;
    std::map<std::pair<pace::io_context*, std::size_t>, std::shared_ptr<slot>> clients_;
};
} // namespace tau::edge::detail
