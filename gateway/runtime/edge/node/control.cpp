#include <chrono>
#include <exception>
#include <stdexcept>
#include <string>
#include <utility>

#include <edge/core/log.hpp>
#include <edge/node/node.hpp>

namespace tau::edge::node
{
pace::async_mutex& edge_node::update_mutex()
{
    // Only configuration publication is serialized. A slow backend never holds this across a network call.
    if (!updates_)
    {
        updates_.emplace(pace::this_context());
    }
    return *updates_;
}

void edge_node::initialize_control(std::shared_ptr<const config::edge_config> local)
{
    if (!initial_accounting_)
    {
        return;
    }
    control_ = std::make_unique<backend::client>(*local);
    control_->restore(sessions_);
    if (initial_backend_ && initial_backend_->enabled && !initial_backend_->managed.empty())
    {
        local_ = std::move(local);
    }
}

pace::task<bool> edge_node::apply_policy(backend::policy next)
{
    auto guard = co_await update_mutex().scoped_lock();
    std::shared_ptr<const config::edge_config> effective;
    try
    {
        effective = std::make_shared<const config::edge_config>(backend::overlay(*local_, next));
    }
    catch (const std::invalid_argument&)
    {
        co_return false;
    }
    if (!config::validate(*effective).empty() || !check(*effective).empty())
    {
        co_return false;
    }
    // A backend change is independent of the file publication sequence, including a failed local update.
    const auto file_revision = status().applied_revision;
    auto result = co_await apply_configuration(std::move(effective));
    if (!result.applied)
    {
        co_return false;
    }
    policy_ = std::move(next);
    {
        const std::lock_guard lock(mutex_);
        status_.applied_revision = file_revision;
    }
    if (group_)
    {
        // A storage failure here must stop the node. Continuing would acknowledge transient authority.
        co_await control_->persist(*policy_);
        const std::lock_guard lock(mutex_);
        status_.backend_revision = policy_->revision;
    }
    co_return true;
}

pace::task<void> edge_node::bootstrap_control()
{
    // Never expose an unmanaged proxy listener while fetching its first credential table.
    std::optional<backend::policy> cached;
    try
    {
        cached = control_->cached_policy();
    }
    catch (const std::exception&)
    {
        // Token rotation or a new delegation scope makes the old ciphertext unusable.
        log::warn("backend policy cache unavailable, requiring an online refresh");
    }
    if (cached && co_await apply_policy(*cached))
    {
        co_return;
    }
    // The new local file can contain listeners absent from the cache. Fetch a full, compatible replacement.
    auto local = local_;
    co_await control_->announce(*local, 0);
    auto next = co_await control_->fetch(std::nullopt);
    if (!next || (cached && next->revision <= cached->revision) || !(co_await apply_policy(std::move(*next))))
    {
        throw std::runtime_error("cannot start with the delegated backend configuration");
    }
}

pace::task<void> edge_node::start_control(pace::task_group& group)
{
    control_->activate();
    if (policy_)
    {
        // Startup has successfully bound every listener. A failed bind cannot advance the offline cache.
        co_await control_->persist(*policy_);
        const std::lock_guard lock(mutex_);
        status_.backend_revision = policy_->revision;
    }
    else if (initial_backend_ && initial_backend_->enabled)
    {
        // Running with local authority ends any previous delegation, even if the token is unchanged.
        co_await control_->clear_policy();
    }
    (void)group.spawn(checkpoint_loop());
    if (initial_backend_ && initial_backend_->enabled)
    {
        (void)group.spawn(sync_loop());
        (void)group.spawn(report_loop());
    }
}

pace::task<void> edge_node::checkpoint_loop()
{
    const auto interval = config::parse_duration(initial_accounting_->checkpoint_interval).value();
    for (;;)
    {
        co_await pace::sleep_for(interval);
        co_await control_->checkpoint(sessions_);
    }
}

pace::task<void> edge_node::sync_loop()
{
    const auto interval = config::parse_duration(initial_backend_->sync_interval).value();
    const auto token = co_await pace::this_task::cancellation();
    std::optional<std::uint64_t> registered;
    for (;;)
    {
        std::optional<backend::policy> candidate;
        std::string error;
        try
        {
            // Listener and service changes must be advertised after a successful reload. Keep the
            // generation captured before the request, since another reload may finish while it is in flight.
            const auto active = generation();
            if (registered != active)
            {
                registered.reset();
                auto running = current();
                co_await control_->announce(running->configuration(), status().backend_revision);
                registered = active;
            }
            if (local_)
            {
                candidate = co_await control_->fetch(policy_);
            }
        }
        catch (const std::exception& failure)
        {
            token.throw_if_cancelled();
            error = failure.what();
        }
        if (candidate && !(co_await apply_policy(std::move(*candidate))))
        {
            error = "backend revision rejected, retaining the last applied configuration";
        }
        if (registered)
        {
            auto current_status = status();
            backend::heartbeat message{
                .revision = current_status.backend_revision,
                .published_revision = current_status.published_revision,
                .applied_revision = current_status.applied_revision,
                .generation = current_status.generation,
                .retired_generations = current_status.retired_generations,
                .pending_restart = std::move(current_status.pending_restart),
                .totals = sessions_.totals(),
                .sync_ok = error.empty(),
            };
            try
            {
                co_await control_->status(std::move(message));
            }
            catch (const std::exception& failure)
            {
                token.throw_if_cancelled();
                if (error.empty())
                {
                    error = failure.what();
                }
                registered.reset();
            }
        }
        {
            const std::lock_guard lock(mutex_);
            if (error == status_.last_sync_error)
            {
                error.clear();
            }
            else
            {
                status_.last_sync_error = error;
            }
        }
        if (!error.empty())
        {
            log::warn("backend sync: {}", error);
        }
        co_await pace::sleep_for(interval);
    }
}

pace::task<void> edge_node::report_loop()
{
    const auto interval = config::parse_duration(initial_backend_->report_interval).value();
    const auto token = co_await pace::this_task::cancellation();
    for (;;)
    {
        std::uint64_t seq = 0;
        std::string error;
        try
        {
            seq = co_await control_->report(sessions_);
        }
        catch (const std::exception& failure)
        {
            token.throw_if_cancelled();
            error = failure.what();
        }
        {
            const std::lock_guard lock(mutex_);
            if (seq)
            {
                status_.last_report_seq = seq;
            }
            if (error == status_.last_report_error)
            {
                error.clear();
            }
            else
            {
                status_.last_report_error = error;
            }
        }
        if (!error.empty())
        {
            log::warn("backend traffic: {}", error);
        }
        co_await pace::sleep_for(interval);
    }
}
} // namespace tau::edge::node
