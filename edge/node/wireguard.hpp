#pragma once

#include <pace/runtime/task_group.hpp>

#include <cstddef>
#include <memory>

#include <edge/config/config.hpp>
#include <edge/services/vnet/switch.hpp>
#include <edge/services/vpn/wireguard.hpp>

namespace tau::edge::node
{
/// Address plan in configuration order, for the checked CLI configuration and the running switch.
[[nodiscard]] std::vector<services::vnet::device> wireguard_devices(const config::edge_config& config);
/// Fully validate the proposed plan and node before atomically initializing or refreshing the offline lease file.
[[nodiscard]] std::size_t update_wireguard_leases(const config::edge_config& config, bool initialize);
void check_wireguard(const config::edge_config& config, std::vector<config::problem>& errors);
/// Only key fields may change during a live update. Peer identities and switch ports must be stable.
[[nodiscard]] bool same_wireguard_topology(const config::edge_config& current, const config::edge_config& next);
[[nodiscard]] std::shared_ptr<services::vpn::wireguard> prepare_wireguard(
    const config::edge_config& config,
    const services::vpn::wireguard* running = nullptr
);
[[nodiscard]] std::shared_ptr<services::vpn::wireguard> start_wireguard(
    const config::edge_config& config,
    pace::task_group& tasks,
    session_handler& handler
);
} // namespace tau::edge::node
