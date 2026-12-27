#pragma once

#include <pace/runtime/io_context.hpp>
#include <pace/runtime/task_group.hpp>

#include <functional>
#include <map>
#include <memory>
#include <string>

#include <edge/config/config.hpp>
#include <edge/core/inbound.hpp>
#include <edge/core/outbound.hpp>
#include <edge/services/gateway/upstream.hpp>

namespace tau::edge::node
{
using upstream_table = std::map<std::string, services::gateway::pool_ptr, std::less<>>;

/// Open document roots and verify web credentials without binding sockets.
void check_web_options(const config::inbound_config& settings);

/// Prepare only referenced groups. Reuse unchanged groups to preserve probe state and the selection cursor.
[[nodiscard]] upstream_table prepare_upstreams(
    const config::edge_config& next,
    const upstream_table& active,
    const config::edge_config* before = nullptr
);

/// Apply the probe lifecycle only after the replacement has bound successfully.
void activate_upstreams(upstream_table& active, upstream_table next, pace::task_group& group);

/// How to apply an inbound edit. Routing-only changes need only a new pipeline.
enum class listener_change
{
    keep,
    update,
    restart,
};

/// Compare two configurations for the same listener tag.
[[nodiscard]] listener_change compare_listener(config::inbound_config current, const config::inbound_config& next);

/// Bind a configured service on the given context. The caller decides when to start serving.
[[nodiscard]] std::unique_ptr<inbound> make_listener(
    pace::io_context& io,
    const config::inbound_config& settings,
    session_handler& handler,
    const upstream_table& upstreams
);

/// Prepare an edit without mutating the running listener. Call the result on the listening context
/// after all credentials have been loaded and all new listeners have bound.
[[nodiscard]] std::function<void()> prepare_listener_update(
    inbound& running,
    const config::inbound_config& next,
    const upstream_table& upstreams
);
} // namespace tau::edge::node
