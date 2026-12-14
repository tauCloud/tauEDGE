#include <pace/runtime/operation.hpp>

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
    std::size_t& active;

    ~connection_count()
    {
        --active;
    }
};
} // namespace

tcp_inbound::tcp_inbound(
    pace::io_context& io,
    std::string tag,
    pace::tcp::endpoint listen,
    session_handler& handler,
    std::size_t max_connections,
    bool dual_stack
)
    : io_(io)
    , tag_(std::move(tag))
    , max_connections_(checked_limit(max_connections))
    , handler_(handler)
    , listener_(io, std::move(listen), {.ipv6_only = !dual_stack})
{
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
        listener_.close();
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
    running_ = false;
    listener_.close();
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
    log::debug("{}: listening on {}", tag_, detail::format_target(bound_address()));
    while (true)
    {
        auto client = co_await listener_.accept();
        if (active_ >= max_connections_)
        {
            log::debug("{}: connection limit ({}) reached, closing a new connection", tag_, max_connections_);
            client.close();
            continue;
        }
        ++active_;
        try
        {
            (void)group.spawn(connection(std::move(client)));
        }
        catch (...)
        {
            --active_;
            throw;
        }
    }
}

pace::task<void> tcp_inbound::connection(pace::tcp::stream client)
{
    connection_count count{active_};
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
    return listener_.local_endpoint();
}

target tcp_inbound::bound_address() const
{
    auto endpoint = listener_.local_endpoint();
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
    return active_;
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
