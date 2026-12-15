#include <pace/runtime/channel.hpp>
#include <pace/runtime/on.hpp>
#include <pace/runtime/operation.hpp>
#ifndef _WIN32
#include <fcntl.h>
#include <unistd.h>
#endif

#include <exception>
#include <stdexcept>
#include <system_error>
#include <utility>

#include <edge/core/detail/address.hpp>
#include <edge/core/detail/session_text.hpp>
#include <edge/core/inbound/tcp_inbound.hpp>
#include <edge/core/log.hpp>

namespace tau::edge
{
namespace
{
std::size_t checked_limit(std::size_t limit)
{
    if (limit == 0)
    {
        throw std::invalid_argument("TCP inbound: max_connections must be at least 1");
    }
    return limit;
}

/// Decrements the connection count however the connection ends.
struct connection_count
{
    std::atomic_size_t& active;

    ~connection_count()
    {
        --active;
    }
};
} // namespace

// Only the acceptor reserves slots. The queue owns each duplicated descriptor
// and reservation until adoption, including during cancellation and shutdown.
struct tcp_inbound::inbox
{
#ifndef _WIN32
    struct pending
    {
        std::shared_ptr<std::atomic_size_t> active;
        int fd = -1;

        explicit pending(std::shared_ptr<std::atomic_size_t> count)
            : active(std::move(count))
        {
            ++*active;
        }

        ~pending()
        {
            if (fd >= 0)
            {
                ::close(fd);
            }
            if (active)
            {
                --*active;
            }
        }
    };

    pace::channel<std::unique_ptr<pending>> sockets;

    inbox(pace::io_context& io, std::size_t capacity)
        : sockets(io, capacity)
    {
    }
#endif
};

void tcp_inbound::add_worker(std::unique_ptr<tcp_inbound> worker)
{
    if (ran_ || queue_ || !worker || !worker->queue_ || worker->ran_ || &worker->io_ == &io_)
    {
        throw std::logic_error("invalid TCP worker");
    }
    worker->active_ = active_;
    workers_.push_back(std::move(worker));
}

tcp_inbound::tcp_inbound(
    pace::io_context& io,
    std::string tag,
    pace::tcp::endpoint listen,
    session_handler& handler,
    std::size_t max_connections,
    bool dual_stack,
    bool worker
)
    : io_(io)
    , tag_(std::move(tag))
    , max_connections_(checked_limit(max_connections))
    , handler_(handler)
{
    if (worker)
    {
#ifndef _WIN32
        queue_ = std::make_unique<inbox>(io, max_connections_);
#else
        throw std::invalid_argument("TCP worker dispatch requires POSIX");
#endif
    }
    else
    {
        listener_.emplace(io, std::move(listen), pace::tcp::listen_options{.ipv6_only = !dual_stack});
    }
}

tcp_inbound::~tcp_inbound() = default;

pace::task<void> tcp_inbound::run()
{
    if (std::exchange(ran_, true))
    {
        throw std::logic_error("tau::edge::tcp_inbound::run() runs once");
    }
    if (stop_requested_.load(std::memory_order_relaxed))
    {
        if (listener_)
        {
            listener_->close();
        }
        co_return;
    }
    running_ = true;
    std::exception_ptr failure;
    try
    {
        co_await pace::with_cancellation(
            stop_source_.token(),
            [this]() { return pace::with_task_group([this](pace::task_group& group) { return accept_loop(group); }); }
        );
    }
    catch (const std::system_error& error)
    {
        if (error.code() != std::errc::operation_canceled || !stop_requested_.load(std::memory_order_relaxed))
        {
            failure = std::current_exception();
        }
    }
    catch (...)
    {
        failure = std::current_exception();
    }
    on_stopped();
    running_ = false;
    if (listener_)
    {
        listener_->close();
    }
    if (failure)
    {
        std::rethrow_exception(failure);
    }
}

void tcp_inbound::stop() noexcept
{
    stop_requested_.store(true, std::memory_order_relaxed);
    stop_source_.request_cancellation();
}

pace::task<void> tcp_inbound::accept_loop(pace::task_group& group)
{
    struct publish
    {
        pace::task_group*& slot;

        ~publish()
        {
            slot = nullptr;
        }
    } published{group_};

    group_ = &group;
#ifndef _WIN32
    if (queue_)
    {
        while (auto transfer = co_await queue_->sockets.receive())
        {
            try
            {
                auto client = pace::tcp::stream::adopt(io_, (*transfer)->fd);
                (*transfer)->fd = -1;
                (void)group.spawn(connection(std::move(client)));
                (*transfer)->active.reset(); // connection() releases this slot
            }
            catch (const std::system_error& error)
            {
                log::debug("{}: socket handoff failed: {}", tag_, error.what());
            }
        }
        co_return;
    }
    for (auto& worker : workers_)
    {
        (void)group.spawn(pace::on(worker->io_, worker->run()));
    }
    std::size_t cursor = 0;
#endif
    log::debug("{}: listening on {}", tag_, detail::format_target(bound_address()));
    while (true)
    {
        auto client = co_await listener_->accept();
        if (active_->load() >= max_connections_)
        {
            log::debug("{}: connection limit ({}) reached, closing a new connection", tag_, max_connections_);
            client.close();
            continue;
        }
#ifndef _WIN32
        if (!workers_.empty())
        {
            const auto index = cursor++ % (1 + workers_.size());
            if (index)
            {
                auto transfer = std::make_unique<inbox::pending>(active_);
                transfer->fd = ::fcntl(client.native_handle(), F_DUPFD_CLOEXEC, 0);
                if (transfer->fd >= 0
                    && workers_[index - 1]->queue_->sockets.try_send(std::move(transfer)) == pace::send_status::sent)
                {
                    continue;
                }
                // A descriptor shortage must not drop an already accepted connection.
            }
        }
#endif
        ++*active_;
        try
        {
            (void)group.spawn(connection(std::move(client)));
        }
        catch (...)
        {
            --*active_;
            throw;
        }
    }
}

pace::task<void> tcp_inbound::connection(pace::tcp::stream client)
{
    connection_count count{*active_};
    try
    {
        co_await handle_connection(std::move(client));
    }
    catch (const std::system_error& error)
    {
        if (!detail::is_cancellation(error.code()) || error.code() == std::errc::timed_out)
        {
            log::debug("{}: connection ended: {}", tag_, error.what());
        }
    }
    catch (const std::exception& error)
    {
        log::debug("{}: connection ended: {}", tag_, error.what());
    }
}

bool tcp_inbound::spawn_session(pace::task<void> session)
{
    if (!group_)
    {
        return false;
    }
    ++sessions_;
    try
    {
        (void)group_->spawn(spawned(std::move(session)));
    }
    catch (...)
    {
        --sessions_;
        return false;
    }
    return true;
}

pace::task<void> tcp_inbound::spawned(pace::task<void> session)
{
    struct count
    {
        std::size_t& sessions;

        ~count()
        {
            --sessions;
        }
    } counted{sessions_};

    try
    {
        co_await std::move(session);
    }
    catch (const std::system_error& error)
    {
        if (!detail::is_cancellation(error.code()))
        {
            log::debug("{}: session ended: {}", tag_, error.what());
        }
    }
    catch (const std::exception& error)
    {
        log::debug("{}: session ended: {}", tag_, error.what());
    }
}

pace::tcp::endpoint tcp_inbound::local_endpoint() const
{
    return listener_.value().local_endpoint();
}

target tcp_inbound::bound_address() const
{
    auto endpoint = local_endpoint();
    return target{.host = detail::unmap_ipv4(std::move(endpoint.address)), .port = endpoint.port};
}

std::size_t tcp_inbound::spawned_sessions() const noexcept
{
    return sessions_;
}

bool tcp_inbound::running() const noexcept
{
    return running_;
}

std::size_t tcp_inbound::connections() const noexcept
{
    return active_->load();
}

const std::string& tcp_inbound::tag() const noexcept
{
    return tag_;
}

pace::io_context& tcp_inbound::context() const noexcept
{
    return io_;
}

} // namespace tau::edge
