#pragma once
#include <pace/runtime/task_group.hpp>

#include <functional>
#include <memory>
#include <optional>

#include <edge/config/reload.hpp>
#include <edge/core/outbound.hpp>

namespace tau::edge::node
{
class edge_node;
struct management_keys;
[[nodiscard]] std::optional<config::problem> check_management(const config::management_config& settings);
/// Prepare off the live key set. Commit on the listener's context only after the whole node update succeeds.
[[nodiscard]] std::function<void()> prepare_management_rotation(
    const config::management_config& settings,
    const std::shared_ptr<management_keys>& active
);
[[nodiscard]] std::shared_ptr<management_keys> start_management(
    const config::management_config& settings,
    edge_node& node,
    config::config_source* source,
    session_handler& handler,
    pace::task_group& tasks
);
} // namespace tau::edge::node
