#pragma once

#include <pace/runtime/task_group.hpp>

#include <cstddef>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include <edge/config/config.hpp>
#include <edge/services/tunnel/tunnel.hpp>

namespace tau::edge::node
{
struct tunnel_entry
{
    std::shared_ptr<services::tunnel::service> instance;
    std::vector<std::byte> client_fingerprint;
    std::shared_ptr<services::tunnel::registration_server> server;
};

using tunnel_table = std::map<std::string, tunnel_entry, std::less<>>;

struct tunnel_update
{
    tunnel_table next;
    std::vector<std::function<void()>> rotations;
    std::vector<std::shared_ptr<services::tunnel::registration_server>> start;
    std::vector<std::shared_ptr<services::tunnel::registration_server>> stop;
};

void check_tunnels(const config::edge_config& config, std::vector<config::problem>& problems);

/// Build new services and bind their sockets without changing active registrations.
tunnel_update prepare_tunnels(
    const config::edge_config& next,
    const tunnel_table& active,
    const config::edge_config* before = nullptr
);
void activate_tunnels(tunnel_table& active, tunnel_update prepared, pace::task_group& group);
} // namespace tau::edge::node
