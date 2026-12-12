#pragma once

#include <pace/runtime/task_group.hpp>

#include <functional>
#include <memory>

#include <edge/config/config.hpp>
#include <edge/services/vpn/ikev2.hpp>

namespace tau::edge::node
{
void check_ikev2(const config::edge_config& config, std::vector<config::problem>& errors);
std::shared_ptr<services::vpn::ikev2_server> start_ikev2(const config::edge_config& config, pace::task_group& tasks);
std::function<void()> prepare_ikev2_rotation(
    const config::ikev2_config& settings,
    services::vpn::ikev2_server& service
);
} // namespace tau::edge::node
