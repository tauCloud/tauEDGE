#include <pace/runtime/ascii.hpp>

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <format>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <edge/config/detail/checks.hpp>
#include <edge/core/detail/address.hpp>
#include <edge/core/detail/publishing.hpp>

namespace tau::edge::config::detail
{
namespace
{
// Parse and normalize each destination once, even when several listeners reference the same group.
std::optional<server_address> check_target(std::vector<problem>& out, const std::string& path, std::string_view value)
{
    auto target = parse_server(value, std::nullopt);
    if (!target
        || (target->is_domain
            && (target->host.size() > 253 || target->host.find_first_of(" /\\@[]?#") != std::string::npos
                || std::ranges::any_of(target->host, [](unsigned char c) { return c < 32 || c == 127; }))))
    {
        out.push_back({path, "expected host:port or [v6]:port with a port from 1 to 65535"});
        return std::nullopt;
    }
    if (target->is_domain)
    {
        target->host = pace::ascii::to_lower(std::move(target->host));
    }
    else
    {
        if (edge::detail::is_unspecified_host(target->host))
        {
            out.push_back({path, "use a destination address instead of a wildcard"});
            return std::nullopt;
        }
        target->host = edge::detail::unmap_ipv4(std::move(target->host));
    }
    return std::move(*target);
}

void check_health(std::vector<problem>& out, const std::string& path, const upstream_config& group, bool can_probe)
{
    const auto option = [&](std::string_view key)
    {
        const auto field = std::format("{}.{}", path, key);
        if (!group.health_interval)
        {
            out.push_back({field, "requires health_interval to enable TCP probes"});
        }
        return field;
    };
    const auto duration = [&](const std::string& field, const std::string& text)
    {
        if (auto value = parse_duration(text); !value || value->count() <= 0)
        {
            out.push_back({field, "expected a positive duration such as 500ms or 10s"});
        }
    };
    if (group.health_interval)
    {
        duration(path + ".health_interval", *group.health_interval);
        if (!can_probe)
        {
            out.push_back(
                {path + ".health_interval", "direct TCP probes cannot run with proxy/VPN outbounds or a tun inbound"}
            );
        }
    }
    if (group.health_timeout)
    {
        duration(option("health_timeout"), *group.health_timeout);
    }
    const auto threshold = [&](std::string_view key, std::optional<unsigned> value)
    {
        if (value)
        {
            const auto field = option(key);
            if (*value == 0)
            {
                out.push_back({field, "must be positive"});
            }
        }
    };
    threshold("failure_threshold", group.failure_threshold);
    threshold("recovery_threshold", group.recovery_threshold);
}

struct checked_group
{
    bool probes = false;
    std::vector<server_address> targets;
};

using group_index = std::map<std::string_view, checked_group>;

group_index check_groups(std::vector<problem>& out, const edge_config& config, bool can_probe)
{
    group_index groups;
    if (!config.upstream)
    {
        return groups;
    }
    for (std::size_t i = 0; i < config.upstream->size(); ++i)
    {
        const auto& group = (*config.upstream)[i];
        const auto path = std::format("upstream[{}]", i);
        require_service(out, config.node, path + ".tag", "gateway");
        if (group.strategy != "round_robin" && group.strategy != "failover")
        {
            out.push_back({path + ".strategy", "expected round_robin or failover"});
        }
        check_health(out, path, group, can_probe);
        checked_group checked;
        checked.probes = group.health_interval.has_value();
        if (group.targets.empty() || group.targets.size() > 256)
        {
            out.push_back({path + ".targets", "expected 1 to 256 destinations"});
        }
        else
        {
            std::set<std::pair<std::string, std::uint16_t>> seen;
            for (std::size_t j = 0; j < group.targets.size(); ++j)
            {
                const auto field = std::format("{}.targets[{}]", path, j);
                if (auto target = check_target(out, field, group.targets[j]))
                {
                    if (!seen.emplace(target->host, target->port).second)
                    {
                        out.push_back({field, "duplicate destination"});
                    }
                    checked.targets.push_back(std::move(*target));
                }
            }
        }
        if (group.tag.empty())
        {
            out.push_back({path + ".tag", "required"});
        }
        else if (!groups.emplace(group.tag, std::move(checked)).second)
        {
            out.push_back({path + ".tag", std::format("duplicate upstream tag \"{}\"", group.tag)});
        }
    }
    return groups;
}

bool public_path(const edge_config& config, const std::string& name)
{
    namespace fs = std::filesystem;
    if (name.empty() || name.contains('\0'))
    {
        return true;
    }
    const auto exposed = [&](const std::optional<static_files_config>& files)
    {
        if (!files)
        {
            return false;
        }
        std::error_code error;
        const auto relative = fs::relative(name, files->root, error);
        return error || (!relative.empty() && *relative.begin() != "..");
    };
    return std::ranges::any_of(
        config.inbound,
        [&](const auto& listener)
        {
            return exposed(listener.files)
                   || (listener.routes
                       && std::ranges::any_of(
                           *listener.routes,
                           [&](const auto& route) { return exposed(route.files); }
                       ));
        }
    );
}

void check_publishing(
    std::vector<problem>& out,
    const std::string& path,
    const inbound_config& inbound,
    [[maybe_unused]] const edge_config& config,
    const auto& check_backend
)
{
    const bool sni = inbound.type == "tls_passthrough";
    const auto unused = [&](bool present, std::string_view key)
    {
        if (present)
        {
            out.push_back({std::format("{}.{}", path, key), std::format("not used by {} inbounds", inbound.type)});
        }
    };
    const auto check_files = [&](const std::string& field, const static_files_config& files, bool has_target)
    {
        if (sni || has_target)
        {
            out.push_back({field, "files requires an HTTP site and excludes target"});
        }
        if (files.root.empty() || files.root.contains('\0'))
        {
            out.push_back({field + ".root", "expected a document root"});
        }
        if (!files.index.empty()
            && (files.index.starts_with('.') || files.index.find_first_of("/\\:%") != std::string::npos
                || files.index.contains('\0')))
        {
            out.push_back({field + ".index", "expected a non-hidden file name, or empty to disable directory indexes"});
        }
        if (!files.max_file_bytes || files.max_file_bytes > 64 * 1024 * 1024)
        {
            out.push_back({field + ".max_file_bytes", "expected 1 to 67108864 bytes"});
        }
        if (std::ranges::any_of(files.cache_control, [](unsigned char c) { return c < 32 || c == 127; }))
        {
            out.push_back({field + ".cache_control", "invalid Cache-Control value"});
        }
    };
    if (inbound.files)
    {
        check_files(path + ".files", *inbound.files, inbound.target.has_value());
    }
    unused(inbound.upstream.has_value(), "upstream");
    if (!inbound.shared_http3())
    {
        unused(inbound.sniff.has_value(), "sniff");
        unused(inbound.sniff_override_destination.has_value(), "sniff_override_destination");
        unused(inbound.sniff_timeout.has_value(), "sniff_timeout");
    }
    if (!inbound.routes || inbound.routes->empty())
    {
        if (!inbound.target && !inbound.files)
        {
            out.push_back({path + ".target", "provide a target, files or at least one route"});
        }
        return;
    }
    const bool restricted =
        std::ranges::any_of(*inbound.routes, [](const auto& route) { return route.readers.has_value(); });
    if (restricted && (inbound.type != "reverse_proxy" || !inbound.client_ca_file || inbound.target || inbound.files))
    {
        out.push_back({path + ".routes", "readers require client_ca_file on an HTTP listener without fallback"});
    }
    std::set<std::pair<std::string, std::string_view>> seen;
    for (std::size_t i = 0; i < inbound.routes->size(); ++i)
    {
        const auto& route = (*inbound.routes)[i];
        const auto field = std::format("{}.routes[{}]", path, i);
        if (restricted)
        {
            if (!route.readers || route.readers->empty() || route.readers->size() > 256)
            {
                out.push_back({field + ".readers", "set 1 to 256 readers on every route of a restricted listener"});
            }
            else
            {
                for (const auto& reader : *route.readers)
                {
                    if (reader.node.empty() || reader.node.size() > 128 || reader.node == config.node.id
                        || std::ranges::any_of(reader.node, [](unsigned char c) { return c <= 32 || c == 127; })
                        || reader.certificate_path.empty() || reader.certificate_path.contains('\0')
                        || (reader.expires_at && *reader.expires_at <= 0))
                    {
                        out.push_back(
                            {field + ".readers",
                             "expected a remote node, certificate_path and optional positive Unix expiry"}
                        );
                    }
                }
            }
        }
        if (route.origins)
        {
            const auto& entries = *route.origins;
            const auto key = field + ".origins";
            if (sni || route.files || route.tunnels || !route.target.empty() || entries.empty() || entries.size() > 16)
            {
                out.push_back({key, "expected 1 to 16 HTTP origins without target, files or tunnels"});
                continue;
            }
            const auto label = [](std::string_view text)
            {
                return !text.empty() && text.size() <= 128
                       && std::ranges::none_of(text, [](unsigned char c) { return c < 32 || c == 127; });
            };
            std::set<std::string> tags, paths;
            for (const auto& entry : entries)
            {
                if (!label(entry.tag) || !label(entry.node) || !label(entry.peer) || !label(entry.site)
                    || !label(entry.account) || entry.account != entries.front().account
                    || entry.site != entries.front().site || !tags.insert(entry.tag).second)
                {
                    out.push_back({key, "require distinct grants and explicit identities for one account and site"});
                }
                if (public_path(config, entry.file) || public_path(config, entry.key_file)
                    || !paths.insert(entry.file).second || entry.file == entry.key_file)
                {
                    out.push_back(
                        {key, "provide distinct snapshot files and keep keys and snapshots outside public roots"}
                    );
                }
                const auto address = parse_server(entry.target, std::nullopt);
                if (!address
                    || (entry.target != std::format("127.0.0.1:{}", address->port)
                        && entry.target != std::format("[::1]:{}", address->port)))
                {
                    out.push_back({key, "expected a fixed 127.0.0.1:port or [::1]:port handoff"});
                }
                else
                {
                    check_backend(key + ".target", entry.target);
                }
            }
        }
        else if (route.tunnels)
        {
#ifdef TAU_WITH_PORT
            const auto& tunnels = config.tunnel;
            if (sni || route.files || !route.target.empty() || route.tunnels->empty() || route.tunnels->size() > 16)
            {
                out.push_back({field + ".tunnels", "expected 1 to 16 HTTP origins without target or files"});
            }
            std::set<std::string_view> tags;
            const tunnel_config* first = nullptr;
            for (const auto& tag : *route.tunnels)
            {
                if (!tags.insert(tag).second || !tunnels)
                {
                    out.push_back({field + ".tunnels", "expected distinct native TCP tunnel server tags"});
                    break;
                }
                const auto it = std::ranges::find(*tunnels, tag, &tunnel_config::tag);
                if (it == tunnels->end() || it->protocol != "tauedge" || it->network != "tcp" || it->role != "server")
                {
                    out.push_back({field + ".tunnels", "expected distinct native TCP tunnel server tags"});
                    break;
                }
                if (!first)
                {
                    first = &*it;
                }
                const auto& scope = first->directory;
                if (scope.has_value() != it->directory.has_value()
                    || (scope && (scope->account != it->directory->account || scope->site != it->directory->site)))
                {
                    out.push_back({field + ".tunnels", "cannot mix directory modes, accounts or sites on one route"});
                    break;
                }
            }
#else
            out.push_back({field + ".tunnels", "tunnel origins require embedded tauPORT"});
#endif
        }
        else if (route.files)
        {
            check_files(field + ".files", *route.files, !route.target.empty());
        }
        else
        {
            check_backend(field + ".target", route.target);
        }
        if (route.cache)
        {
            const auto& cache = *route.cache;
            if (sni || route.files || (route.target.empty() && !route.tunnels && !route.origins))
            {
                out.push_back({field + ".cache", "requires an HTTP origin target"});
            }
            if (!cache.max_bytes || cache.max_bytes > 256 * 1024 * 1024 || !cache.max_object_bytes
                || cache.max_object_bytes > 4 * 1024 * 1024 || cache.max_object_bytes > cache.max_bytes
                || !cache.ttl_seconds || cache.ttl_seconds > 86400)
            {
                out.push_back(
                    {field + ".cache",
                     "expected a positive budget up to 256 MiB, objects within the budget up to 4 MiB and ttl_seconds "
                     "from 1 to 86400"}
                );
            }
        }
        const auto host = route.host.empty() && !sni ? std::optional<std::string>("")
                                                     : edge::detail::canonical_route_host(route.host, sni);
        if (!host)
        {
            out.push_back(
                {field + ".host",
                 sni ? "expected an exact DNS name for SNI" : "expected a DNS name or IP without a port"}
            );
        }
        const auto prefix = edge::detail::canonical_route_path(route.path);
        if (sni && route.path != "/")
        {
            out.push_back({field + ".path", "TLS passthrough can only match the server name"});
        }
        else if (!prefix)
        {
            out.push_back({field + ".path", "expected an absolute path with no query, fragment or ambiguous segments"});
        }
        else if (host && !seen.emplace(*host, *prefix).second)
        {
            out.push_back({field + (sni ? ".host" : ".path"), sni ? "duplicate SNI name" : "duplicate host and path"});
        }
    }
}

void check_forwarding(
    std::vector<problem>& out,
    const std::string& path,
    const inbound_config& inbound,
    const group_index& groups,
    const edge_config& config,
    bool proxy_egress,
    bool dual
)
{
    // A remote proxy may intentionally dial its own loopback on the same port. Only diagnose obvious
    // self-forwarding when all egress is local.
    const auto listen = parse_listen(inbound.listen);
    const auto loops = [&](const server_address& target)
    {
        return !proxy_egress && listen && listen->port == target.port && !target.is_domain
               && (edge::detail::same_host(listen->host, target.host)
                   || (listen->host == "0.0.0.0" && target.host.starts_with("127."))
                   || (listen->host == "::" && target.host == "::1")
                   || (dual && listen->wildcard() && (target.host.starts_with("127.") || target.host == "::1")));
    };
    const bool publishing = is_publishing_inbound(inbound) || inbound.shared_http3();
    const auto check_backend = [&](const std::string& field, std::string_view value)
    {
        const bool quic = (inbound.type == "reverse_proxy" || inbound.shared_http3())
                          && edge::detail::http_backend(value) == edge::detail::backend_protocol::h3;
        if (const auto target = check_target(out, field, value))
        {
            if (publishing && target->is_domain && !edge::detail::canonical_route_host(target->host, true))
            {
                out.push_back({field, "expected a backend DNS name or IP address with a port"});
            }
            else if (
                loops(*target)
                && ((inbound.type != "reverse_proxy" && !inbound.shared_http3()) || quic == is_udp_listener(inbound))
            )
            {
                out.push_back({field, "forwarding directly to this listener creates a loop"});
            }
        }
    };
    if (inbound.target)
    {
        check_backend(path + ".target", *inbound.target);
    }
    if (publishing)
    {
        check_publishing(out, path, inbound, config, check_backend);
        return;
    }
    if (!inbound.target && !inbound.upstream)
    {
        out.push_back({path + ".target", "tcp and udp inbounds require target or upstream"});
    }
    if (inbound.upstream)
    {
        const auto field = path + ".upstream";
        if (inbound.target)
        {
            out.push_back({field, "set only one of target and upstream"});
        }
        const auto it = groups.find(*inbound.upstream);
        if (it == groups.end())
        {
            out.push_back({field, std::format("unknown upstream \"{}\"", *inbound.upstream)});
            return;
        }
        const auto& group = it->second;
        if (group.probes && is_udp_listener(inbound))
        {
            out.push_back({field, "UDP forwarding cannot use an upstream with TCP probes"});
        }
        if (std::ranges::any_of(group.targets, loops))
        {
            out.push_back({field, "an upstream target points back to this listener and creates a loop"});
        }
    }
}
} // namespace

void check_gateway(std::vector<problem>& out, const edge_config& config)
{
    if (config.delivery)
    {
        std::set<std::pair<std::string, std::string>> instances;
        for (const auto& entry : *config.delivery)
        {
            // The operator selects the service directory. Documents can name
            // only ordinary sibling TOML files, never executable or output paths.
            constexpr std::string_view allowed = "abcdefghijklmnopqrstuvwxyz0123456789-_";
            if ((entry.service != "wave" && entry.service != "port-server" && entry.service != "port-client")
                || entry.instance.empty() || entry.instance.size() > 64
                || entry.instance.find_first_not_of(allowed) != std::string::npos || !entry.revision
                || entry.source.size() <= 5 || entry.source.size() > 128 || !entry.source.ends_with(".toml")
                || std::string_view(entry.source).substr(0, entry.source.size() - 5).find_first_not_of(allowed)
                       != std::string::npos
                || !instances.emplace(entry.service, entry.instance).second)
            {
                out.push_back(
                    {"delivery",
                     "expected a unique service and instance, positive revision and a simple TOML source name"}
                );
            }
        }
    }
    const bool proxy = has_proxy_egress(config);
    const bool tun = std::ranges::find(config.inbound, "tun", &inbound_config::type) != config.inbound.end();
    const bool vpn = config.outbound
                     && std::ranges::any_of(
                         *config.outbound,
                         [](const auto& entry) { return entry.type == "wireguard" || entry.type == "ipsec"; }
                     );
    const auto groups = check_groups(out, config, !proxy && !tun && !vpn);
    const bool override_destination = config.route && config.route->sniff_override_destination.value_or(false);
    for (std::size_t i = 0; i < config.inbound.size(); ++i)
    {
        const auto& inbound = config.inbound[i];
        const auto path = std::format("inbound[{}]", i);
        const bool publishing = is_publishing_inbound(inbound) || inbound.shared_http3();
        if (inbound.routes && !publishing)
        {
            out.push_back({path + ".routes", "requires an HTTP site or tls_passthrough"});
        }
        if (is_gateway_inbound(inbound) || inbound.shared_http3())
        {
            check_forwarding(
                out,
                path,
                inbound,
                groups,
                config,
                proxy,
                inbound.dual_stack.value_or(config.node.dual_stack)
            );
            if (!publishing && inbound.sniff_override_destination.value_or(override_destination))
            {
                out.push_back({path + ".sniff_override_destination", "set to false to preserve the forwarding target"});
            }
            continue;
        }
        if (inbound.target)
        {
            out.push_back({path + ".target", "only available for gateway inbounds"});
        }
        if (inbound.upstream)
        {
            out.push_back({path + ".upstream", "only available for tcp and udp inbounds"});
        }
    }
}
} // namespace tau::edge::config::detail
