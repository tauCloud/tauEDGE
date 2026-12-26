#include <algorithm>
#include <chrono>
#include <format>
#include <map>
#include <stdexcept>
#include <utility>

#include <edge/core/detail/publishing.hpp>
#ifndef TAUEDGE_GATEWAY_ONLY
#include <edge/core/inbound/http.hpp>
#include <edge/core/inbound/mixed.hpp>
#include <edge/core/inbound/socks.hpp>
#endif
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
namespace
{
using services::gateway::pool_ptr;
using services::gateway::upstream_pool;

target gateway_target(std::string_view address)
{
    auto parsed = config::parse_server(address, std::nullopt);
    if (!parsed)
    {
        throw std::invalid_argument(parsed.error());
    }
    return {std::move(parsed->host), parsed->port};
}

pool_ptr pool_for(const config::inbound_config& settings, const upstream_table& upstreams)
{
    if (settings.upstream)
    {
        return upstreams.at(*settings.upstream);
    }
    return std::make_shared<upstream_pool>(settings.tag, std::vector{gateway_target(settings.target.value())});
}

const config::upstream_config& find_group(const config::edge_config& config, const std::string& tag)
{
    const auto& groups = config.upstream.value();
    const auto it = std::ranges::find(groups, tag, &config::upstream_config::tag);
    if (it == groups.end())
    {
        throw std::invalid_argument("unknown upstream: " + tag);
    }
    return *it;
}

services::gateway::http_destination web_destination(
    std::string_view path,
    std::string_view address,
    const std::optional<config::static_files_config>& files
)
{
    services::gateway::http_destination result;
    if (files)
    {
        pace::gateway::static_files_options options;
        options.index = files->index;
        options.cache_control = files->cache_control;
        options.max_file_bytes = files->max_file_bytes;
        result.files.emplace(std::string(detail::canonical_route_path(path).value()), files->root, std::move(options));
    }
    else
    {
        result.protocol = detail::http_backend(address);
        result.address = gateway_target(address);
    }
    return result;
}

services::gateway::reverse_proxy_options make_web_options(const config::inbound_config& settings)
{
    services::gateway::reverse_proxy_options options;
    options.quic = config::is_udp_listener(settings);
    options.h2c = settings.h2c.value_or(false);
    options.max_request_bytes = settings.max_request_bytes;
    options.max_response_bytes = settings.max_response_bytes;
    if (settings.http3_port)
    {
        options.alt_svc = std::format("h3=\":{}\"; ma=3600", *settings.http3_port);
    }
    if (settings.target || settings.files)
    {
        options.fallback = web_destination("/", settings.target.value_or(""), settings.files);
    }
    if (settings.tls && settings.tls->enabled.value_or(true))
    {
        options.credentials = make_server_credentials(settings);
        if (settings.tls->alpn)
        {
            options.alpn = *settings.tls->alpn;
        }
    }
    if (settings.upstream_ca_file)
    {
        pace::tls::config tls;
        pace::tls::load_verify_pem(tls, read_file(*settings.upstream_ca_file, "upstream CA"));
        options.trust = std::move(tls.trust);
    }
    if (settings.routes)
    {
        for (const auto& route : *settings.routes)
        {
            services::gateway::http_destination destination;
            if (route.tunnels)
            {
                for (const auto& tag : *route.tunnels)
                {
                    destination.tunnels.push_back({tag});
                }
            }
            else
            {
                destination = web_destination(route.path, route.target, route.files);
            }
            if (route.cache)
            {
                destination.cache = std::make_shared<services::gateway::asset_cache>(
                    route.cache->max_bytes,
                    route.cache->max_object_bytes,
                    std::chrono::seconds(route.cache->ttl_seconds)
                );
            }
            options.routes.push_back({route.host, route.path, std::move(destination)});
        }
    }
    return options;
}

services::gateway::tls_routes make_tls_routes(const config::inbound_config& settings)
{
    services::gateway::tls_routes routes;
    if (settings.target)
    {
        routes.fallback = gateway_target(*settings.target);
    }
    if (settings.routes)
    {
        for (const auto& route : *settings.routes)
        {
            routes.names.emplace(detail::canonical_route_host(route.host, true).value(), gateway_target(route.target));
        }
    }
    return routes;
}
} // namespace

void check_web_options(const config::inbound_config& settings)
{
    auto options = make_web_options(settings);
    services::gateway::prepare(options);
}

upstream_table prepare_upstreams(
    const config::edge_config& next,
    const upstream_table& active,
    const config::edge_config* before
)
{
    upstream_table prepared;
    for (const auto& listener : next.inbound)
    {
        if (!listener.upstream || prepared.contains(*listener.upstream))
        {
            continue;
        }
        const auto& tag = *listener.upstream;
        const auto& settings = find_group(next, tag);
        if (before && active.contains(tag) && find_group(*before, tag) == settings)
        {
            prepared.emplace(tag, active.at(tag));
            continue;
        }
        std::vector<target> members;
        for (const auto& text : settings.targets)
        {
            members.push_back(gateway_target(text));
        }
        std::optional<services::gateway::probe_options> probe;
        if (settings.health_interval)
        {
            probe = services::gateway::probe_options{
                .interval = config::parse_duration(*settings.health_interval).value(),
                .timeout = duration_or(settings.health_timeout, std::chrono::seconds(2)),
                .failure_threshold = settings.failure_threshold.value_or(2),
                .recovery_threshold = settings.recovery_threshold.value_or(1),
            };
        }
        const auto policy =
            settings.strategy == "failover" ? upstream_pool::strategy::failover : upstream_pool::strategy::round_robin;
        prepared.emplace(tag, std::make_shared<upstream_pool>(tag, std::move(members), policy, probe));
    }
    return prepared;
}

void activate_upstreams(upstream_table& active, upstream_table next, pace::task_group& group)
{
    for (const auto& [tag, previous] : active)
    {
        const auto it = next.find(tag);
        if (it == next.end() || it->second != previous)
        {
            previous->stop();
        }
    }
    active = std::move(next);
    for (const auto& entry : active)
    {
        entry.second->start(group);
    }
}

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
    if (config::is_gateway_inbound(settings))
    {
        auto listen = config::parse_listen(settings.listen);
        if (!listen)
        {
            throw std::invalid_argument(listen.error());
        }
        const bool dual = settings.dual_stack.value_or(true) && listen->wildcard();
        const pace::tcp::endpoint address{dual ? "::" : listen->host, listen->port};
        if (settings.type == "reverse_proxy")
        {
            return services::gateway::make_reverse_proxy(
                io,
                settings.tag,
                address,
                make_web_options(settings),
                handler,
                dual
            );
        }
        if (settings.type == "tls_passthrough")
        {
            return services::gateway::make_tls_passthrough(
                io,
                settings.tag,
                address,
                make_tls_routes(settings),
                handler,
                dual
            );
        }
        if (config::is_udp_listener(settings))
        {
            return services::gateway::make_udp(
                io,
                settings.tag,
                address,
                pool_for(settings, upstreams),
                handler,
                1024,
                dual
            );
        }
        return services::gateway::make_tcp(io, settings.tag, address, pool_for(settings, upstreams), handler, dual);
    }
#ifndef TAUEDGE_GATEWAY_ONLY
    if (settings.type == "anytls")
    {
        return std::make_unique<anytls_inbound>(io, make_anytls_inbound_options(settings), handler);
    }
    if (settings.type == "vless")
    {
        return std::make_unique<vless_inbound>(io, make_vless_inbound_options(settings), handler);
    }
    if (settings.type == "hysteria2")
    {
        auto options = make_hysteria2_inbound_options(settings);
        if (settings.shared_http3())
        {
            auto web = make_web_options(settings);
            services::gateway::prepare(web);
            auto site = std::make_shared<services::gateway::http_publisher>(settings.tag, std::move(web), handler);
            options.server.transport.active_migration = false;
            options.website_stats = [site] { return site->statistics(); };
            options.server.website = [site](const pace::udp::endpoint& peer)
            { return site->requests({peer.address, peer.port}); };
            options.max_connections = 64;
        }
        return std::make_unique<hysteria2_inbound>(io, std::move(options), handler);
    }
    if (settings.type == "mixed")
    {
        return std::make_unique<mixed_inbound>(io, make_proxy_inbound_options(settings), handler);
    }
    if (settings.type == "socks")
    {
        return std::make_unique<socks_inbound>(io, make_proxy_inbound_options(settings), handler);
    }
    if (settings.type == "http")
    {
        return std::make_unique<http_inbound>(io, make_proxy_inbound_options(settings), handler);
    }
#endif
    throw std::invalid_argument(std::format("unsupported listener type \"{}\"", settings.type));
}

std::function<void()> prepare_listener_update(
    inbound& running,
    const config::inbound_config& next,
    const upstream_table& upstreams
)
{
    if (auto* gateway = dynamic_cast<services::gateway::forwarder*>(&running))
    {
        return [gateway, pool = pool_for(next, upstreams)]() mutable { gateway->set_upstream(std::move(pool)); };
    }
    if (auto* web = dynamic_cast<services::gateway::http_publisher*>(&running))
    {
        auto options = make_web_options(next);
        services::gateway::prepare(options);
        return [web, options = std::move(options)]() mutable { web->publish(std::move(options)); };
    }
    if (auto* tls = dynamic_cast<services::gateway::tls_publisher*>(&running))
    {
        return [tls, routes = make_tls_routes(next)]() mutable { tls->publish(std::move(routes)); };
    }
#ifndef TAUEDGE_GATEWAY_ONLY
    if (auto* anytls = dynamic_cast<anytls_inbound*>(&running))
    {
        return [anytls, users = make_anytls_users(next)]
        {
            anytls->update_users(users);
            for (auto& worker : anytls->workers())
            {
                dynamic_cast<anytls_inbound&>(*worker).update_users(users);
            }
        };
    }
    if (auto* vless = dynamic_cast<vless_inbound*>(&running))
    {
        return [vless, users = make_vless_users(next)]() mutable
        {
            for (auto& worker : vless->workers())
            {
                dynamic_cast<vless_inbound&>(*worker).set_users(users);
            }
            vless->set_users(std::move(users));
        };
    }
#endif
    throw std::logic_error("listener does not support in-place updates");
}
} // namespace tau::edge::node
