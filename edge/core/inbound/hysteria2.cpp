#include <pace/runtime/operation.hpp>

#include <exception>
#include <stdexcept>
#include <system_error>
#include <utility>

#include <edge/core/detail/session_text.hpp>
#include <edge/core/inbound/detail/protocols.hpp>
#include <edge/core/inbound/detail/proxy_bridge.hpp>
#include <edge/core/inbound/hysteria2.hpp>
#include <edge/core/log.hpp>

namespace tau::edge
{
namespace
{
std::size_t checked_limit(std::size_t limit)
{
    if (limit == 0)
    {
        throw std::invalid_argument("hysteria2 inbound: max_connections must be at least 1");
    }
    return limit;
}
} // namespace

hysteria2_inbound::hysteria2_inbound(pace::io_context& io, hysteria2_inbound_options options, session_handler& handler)
    : website_stats_(std::move(options.website_stats))
    , tag_(std::move(options.tag))
    , max_connections_(checked_limit(options.max_connections))
    // The server joins its handler tasks, so sessions run where it spawns them.
    , bridge_(std::make_shared<detail::proxy_bridge>(tag_, "hysteria2", handler))
    , server_(std::make_unique<tau::proxy::hysteria2::server>(std::move(options.server), *bridge_))
{
    if (options.realm)
    {
        realm_ = std::make_unique<detail::realm_server>(io, *server_, options.listen, std::move(*options.realm));
        return;
    }
    listeners_.push_back(server_->bind(io, options.listen));
    if (options.dual_stack)
    {
        listeners_.push_back(server_->bind(io, {"0.0.0.0", bound_address().port}));
    }
}

hysteria2_inbound::~hysteria2_inbound()
{
    bridge_->detach();
}

void hysteria2_inbound::close_listeners() noexcept
{
    if (realm_)
    {
        realm_->close();
    }
    for (auto& listener : listeners_)
    {
        std::visit([](auto& socket) { socket->close(); }, listener);
    }
}

pace::task<void> hysteria2_inbound::run()
{
    if (std::exchange(ran_, true))
    {
        throw std::logic_error("tau::edge::hysteria2_inbound::run() runs once");
    }
    if (stop_requested_.load(std::memory_order_relaxed))
    {
        close_listeners();
        co_return;
    }
    std::exception_ptr failure;
    try
    {
        co_await pace::with_cancellation(
            stop_source_.token(),
            [this]()
            {
                return pace::with_task_group(
                    [this](pace::task_group& group)
                    {
                        if (realm_)
                        {
                            (void)group.spawn(realm_->run());
                            return accept_loop(group, *realm_->listener);
                        }
                        const auto accept = [&](auto& socket) { return accept_loop(group, *socket); };
                        if (listeners_.size() == 2)
                        {
                            (void)group.spawn(std::visit(accept, listeners_.back()));
                        }
                        return std::visit(accept, listeners_.front());
                    }
                );
            }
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
    close_listeners();
    if (failure)
    {
        std::rethrow_exception(failure);
    }
}

void hysteria2_inbound::stop() noexcept
{
    stop_requested_.store(true, std::memory_order_relaxed);
    stop_source_.request_cancellation();
}

target hysteria2_inbound::bound_address() const
{
    auto endpoint = realm_ ? realm_->socket.local_endpoint()
                           : std::visit([](auto& socket) { return socket->local_endpoint(); }, listeners_.front());
    return target{.host = detail::unmap_ipv4(std::move(endpoint.address)), .port = endpoint.port};
}

const std::string& hysteria2_inbound::tag() const noexcept
{
    return tag_;
}

std::size_t hysteria2_inbound::connections() const noexcept
{
    return active_;
}

template <class Listener>
pace::task<void> hysteria2_inbound::accept_loop(pace::task_group& group, Listener& socket)
{
    log::debug("{}: listening on {}/udp", tag_, detail::format_target(bound_address()));
    while (true)
    {
        auto accepted = co_await socket.accept();
        if (active_ >= max_connections_)
        {
            log::debug("{}: connection limit ({}) reached, closing a new connection", tag_, max_connections_);
            accepted.close(0x100); // H3_NO_ERROR, as the server closes its connections
            continue;
        }
        ++active_;
        try
        {
            (void)group.spawn(connection(std::move(accepted)));
        }
        catch (...)
        {
            --active_;
            throw;
        }
    }
}

template <class Connection>
pace::task<void> hysteria2_inbound::connection(Connection accepted)
{
    struct count
    {
        std::size_t& active;

        ~count()
        {
            --active;
        }
    } counted{active_};

    try
    {
        co_await server_->serve_connection(std::move(accepted));
    }
    catch (const std::system_error& error)
    {
        if (!detail::is_cancellation(error.code()))
        {
            log::debug("{}: connection ended: {}", tag_, error.what());
        }
    }
    catch (const std::exception& error)
    {
        log::debug("{}: connection ended: {}", tag_, error.what());
    }
}
} // namespace tau::edge
