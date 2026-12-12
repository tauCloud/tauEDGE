#include <pace/net/client_options.hpp>
#include <pace/net/tcp.hpp>
#include <pace/runtime/operation.hpp>

#include <stdexcept>
#include <system_error>
#include <utility>

#include <edge/core/detail/session_text.hpp>
#include <edge/core/log.hpp>
#include <edge/services/gateway/upstream.hpp>

namespace tau::edge::services::gateway
{
upstream_pool::upstream_pool(
    std::string tag,
    std::vector<target> targets,
    strategy policy,
    std::optional<probe_options> probe
)
    : tag_(std::move(tag))
    , policy_(policy)
    , probe_(probe)
{
    if (targets.empty())
    {
        throw std::invalid_argument("gateway: empty upstream group");
    }
    if (probe
        && (probe->interval.count() <= 0 || probe->timeout.count() <= 0 || !probe->failure_threshold
            || !probe->recovery_threshold))
    {
        throw std::invalid_argument("gateway: invalid health probe settings");
    }
    for (auto& address : targets)
    {
        if (address.host.empty() || !address.port)
        {
            throw std::invalid_argument("gateway: missing upstream host or port");
        }
        members_.push_back({.status = {.address = std::move(address)}});
    }
}

std::optional<target> upstream_pool::select(std::vector<target>* alternatives)
{
    if (alternatives)
    {
        alternatives->clear();
    }
    const auto start = policy_ == strategy::round_robin ? cursor_ : 0;
    std::optional<target> primary;
    for (std::size_t offset = 0; offset < members_.size(); ++offset)
    {
        const auto index = (start + offset) % members_.size();
        auto& state = members_[index].status;
        if (!state.healthy)
        {
            continue;
        }
        if (!primary)
        {
            primary = state.address;
            ++state.selections;
            cursor_ = (index + 1) % members_.size();
            if (!alternatives)
            {
                break;
            }
        }
        else
        {
            // Bound the cumulative connect timeout even for very large pools.
            alternatives->push_back(state.address);
            if (alternatives->size() == 2)
            {
                break;
            }
        }
    }
    return primary;
}

void upstream_pool::record(member& endpoint, bool succeeded)
{
    auto& state = endpoint.status;
    ++state.probes;
    if (!succeeded)
    {
        ++state.failed_probes;
    }
    if (succeeded == state.healthy)
    {
        endpoint.consecutive = 0;
    }
    else if (++endpoint.consecutive >= (succeeded ? probe_->recovery_threshold : probe_->failure_threshold))
    {
        state.healthy = succeeded;
        endpoint.consecutive = 0;
        log::info("upstream {}: {} {}", tag_, detail::format_target(state.address), succeeded ? "recovered" : "down");
    }
}

pace::task<void> upstream_pool::monitor(member& endpoint)
{
    const auto& address = endpoint.status.address;
    while (true)
    {
        bool ok = false;
        try
        {
            auto connection = co_await pace::with_deadline(
                pace::deadline::after(probe_->timeout),
                pace::tcp::connect(address.host, address.port, pace::client_options{})
            );
            connection.close();
            ok = true;
        }
        catch (const std::system_error& failure)
        {
            if (failure.code() == std::errc::operation_canceled)
            {
                throw;
            }
        }
        catch (const std::exception& failure)
        {
            log::debug("upstream {}: probe failed: {}", tag_, failure.what());
        }
        record(endpoint, ok);
        co_await pace::sleep_for(probe_->interval);
    }
}

void upstream_pool::start(pace::task_group& group)
{
    if (!probe_ || started_)
    {
        return;
    }
    started_ = true;
    for (auto& endpoint : members_)
    {
        (void)group.spawn(
            [self = shared_from_this(), &endpoint]() -> pace::task<void>
            {
                try
                {
                    co_await pace::with_cancellation(self->stop_.token(), self->monitor(endpoint));
                }
                catch (const std::system_error& failure)
                {
                    if (failure.code() != std::errc::operation_canceled)
                    {
                        throw;
                    }
                }
            }
        );
    }
}

void upstream_pool::stop() noexcept
{
    stop_.request_cancellation();
}

std::vector<upstream_status> upstream_pool::status() const
{
    std::vector<upstream_status> result;
    for (const auto& endpoint : members_)
    {
        result.push_back(endpoint.status);
    }
    return result;
}
} // namespace tau::edge::services::gateway
