#include <algorithm>
#include <chrono>
#include <format>
#include <map>
#include <stdexcept>
#include <utility>

#include <edge/core/detail/publishing.hpp>
#include <edge/node/build.hpp>
#include <edge/node/credentials.hpp>
#include <edge/node/listeners.hpp>
#include <edge/services/gateway/asset_cache.hpp>
#include <edge/services/gateway/forwarder.hpp>
#include <edge/services/gateway/publisher.hpp>
#include <edge/services/gateway/tcp.hpp>
#include <edge/services/gateway/tls_passthrough.hpp>
#include <edge/services/gateway/udp.hpp>

namespace tau::edge::node
{
#include <edge/node/gateway_upstreams.inc>

listener_change compare_listener(config::inbound_config current, const config::inbound_config& next)
{
    // The node enforces limits before routing, including for sessions on existing authenticated transports.
    if (current.users && next.users && current.users->size() == next.users->size())
    {
        for (std::size_t i = 0; i < current.users->size(); ++i)
        {
            auto& old = (*current.users)[i];
            const auto& updated = (*next.users)[i];
            old.blocked = updated.blocked;
            old.max_sessions = updated.max_sessions;
            old.expires_at = updated.expires_at;
            old.uplink_bytes_per_second = updated.uplink_bytes_per_second;
            old.downlink_bytes_per_second = updated.downlink_bytes_per_second;
        }
    }
    // The router reads sniff settings from the generation, independently of the listening socket.
    current.sniff = next.sniff;
    current.sniff_override_destination = next.sniff_override_destination;
    current.sniff_timeout = next.sniff_timeout;
    if (current == next)
    {
        return listener_change::keep;
    }
    if (next.type == "tcp" || next.type == "udp")
    {
        current.target = next.target;
        current.upstream = next.upstream;
    }
    else if (config::is_publishing_inbound(next))
    {
        current.target = next.target;
        if (config::is_udp_listener(current) != config::is_udp_listener(next))
        {
            return listener_change::restart;
        }
        current.routes = next.routes;
        current.files = next.files;
        current.http3_port = next.http3_port;
        current.max_request_bytes = next.max_request_bytes;
        current.max_response_bytes = next.max_response_bytes;
        current.upstream_ca_file = next.upstream_ca_file;
        current.client_ca_file = next.client_ca_file;
        current.upstream_certificate_path = next.upstream_certificate_path;
        current.upstream_key_path = next.upstream_key_path;
        // Changing between cleartext and TLS must also retire existing cleartext connections.
        const auto tls = [](const auto& listener) { return listener.tls && listener.tls->enabled.value_or(true); };
        if (tls(current) == tls(next))
        {
            current.tls = next.tls;
        }
    }
    else if (next.type == "anytls" || next.type == "vless")
    {
        // A multiplexed transport authenticated under an old binding must never inherit a new identity.
        const auto bindings = [](const auto& users)
        {
            std::map<std::string, std::pair<std::string, std::string>> result;
            if (users)
            {
                for (const auto& user : *users)
                {
                    if (user.account_id)
                    {
                        result.emplace(user.name.value(), std::pair{*user.account_id, user.device_id.value_or("")});
                    }
                }
            }
            return result;
        };
        if (bindings(current.users) != bindings(next.users))
        {
            return listener_change::restart;
        }
        current.users = next.users;
    }
    return current == next ? listener_change::update : listener_change::restart;
}

std::unique_ptr<inbound> make_listener(
    pace::io_context& io,
    const config::inbound_config& settings,
    session_handler& handler,
    const upstream_table& upstreams
)
{
#include <edge/node/gateway_bind.inc>
    throw std::invalid_argument(std::format("unsupported listener type \"{}\"", settings.type));
}

std::function<void()> prepare_listener_update(
    inbound& running,
    const config::inbound_config& next,
    const upstream_table& upstreams
)
{
#include <edge/node/gateway_update.inc>
    throw std::logic_error("listener does not support in-place updates");
}
} // namespace tau::edge::node
