#include <algorithm>
#include <charconv>
#include <format>
#include <iterator>
#include <set>
#include <stdexcept>

#include <edge/config/config.hpp>
#include <edge/config/detail/checks.hpp>
#include <edge/core/dns_hijack.hpp>
#include <glaze/toml.hpp>
#include <tau/proxy/address.hpp>
#include <tau/tun/device.hpp>

namespace tau::edge::config
{
namespace
{
using detail::check_duration;
using detail::contains;
using detail::join;

#if defined(TAUEDGE_GATEWAY_ONLY)
constexpr bool gateway_only = true;
#else
constexpr bool gateway_only = false;
#endif

constexpr std::string_view known_roles[] = {"client", "server", "gateway"};
constexpr std::string_view known_services[] = {"gateway", "proxy", "tun", "tunnel", "vpn", "vnet"};
constexpr std::string_view known_inbound_types[] = {
    "tcp",
    "udp",
    "reverse_proxy",
    "tls_passthrough",
    "mixed",
    "socks",
    "http",
    "vless",
    "anytls",
    "hysteria2",
    "trojan",
    "shadowsocks",
    "tuic",
    "wireguard",
    "ikev2",
    "frps",
    "tun"
};
constexpr std::string_view known_outbound_types[] =
    {"direct", "block", "socks", "http", "anytls", "vless", "hysteria2", "selector", "urltest", "wireguard", "ipsec"};
constexpr std::string_view gateway_outbound_types[] = {"direct", "block", "selector", "urltest", "wireguard", "ipsec"};
constexpr std::string_view known_dns_modes[] = {"global", "split"};
constexpr std::string_view known_managed[] = {"users", "limits", "routes"};
constexpr std::string_view known_levels[] = {"debug", "info", "warn", "error"};

std::string_view inbound_service(const inbound_config& inbound)
{
    if (is_gateway_inbound(inbound))
    {
        return "gateway";
    }
    if (inbound.type == "tun")
    {
        return "tun";
    }
    if (inbound.type == "mixed" || detail::is_proxy_protocol(inbound.type))
    {
        return "proxy";
    }
    return {}; // Legacy names for protocols the node cannot run yet.
}

void check_services(std::vector<problem>& out, const std::vector<std::string>& services)
{
    if (services.empty())
    {
        out.push_back({"node.services", std::format("at least one of: {}", join(known_services))});
    }
    std::set<std::string_view> seen;
    for (std::size_t i = 0; i < services.size(); ++i)
    {
        const auto& service = services[i];
        const auto path = std::format("node.services[{}]", i);
        if (!seen.insert(service).second)
        {
            out.push_back({path, std::format("duplicate service \"{}\"", service)});
        }
        else if (!contains(known_services, service))
        {
            out.push_back({path, std::format("unknown service \"{}\" (expected {})", service, join(known_services))});
        }
        else if (gateway_only && service != "gateway")
        {
            out.push_back({path, std::format("service \"{}\" is unavailable in the gateway-only build", service)});
        }
    }
}

/// Parses every entry as an ip_prefix (a bare address is a host prefix) and reports the bad ones.
std::vector<tau::tun::ip_prefix> check_prefixes(
    std::vector<problem>& out,
    const std::string& path,
    const std::optional<std::vector<std::string>>& values
)
{
    std::vector<tau::tun::ip_prefix> result;
    if (!values)
    {
        return result;
    }
    for (std::size_t i = 0; i < values->size(); ++i)
    {
        const auto& text = (*values)[i];
        if (auto prefix = tau::tun::ip_prefix::parse(text))
        {
            result.push_back(*prefix);
        }
        else
        {
            out.push_back(
                {std::format("{}[{}]", path, i),
                 std::format("invalid prefix \"{}\" (use e.g. 172.19.0.1/30 or fd00::1/126)", text)}
            );
        }
    }
    return result;
}

/// The TOML keys of the TUN-only fields that are set, for "only available for tun inbounds" errors.
std::vector<std::string_view> tun_fields_set(const inbound_config& inbound)
{
    std::vector<std::string_view> set;
    const auto add = [&](bool present, std::string_view name)
    {
        if (present)
        {
            set.push_back(name);
        }
    };
    add(inbound.interface_name.has_value(), "interface_name");
    add(inbound.mtu.has_value(), "mtu");
    add(inbound.address.has_value(), "address");
    add(inbound.auto_route.has_value(), "auto_route");
    add(inbound.route_address.has_value(), "route_address");
    add(inbound.route_exclude_address.has_value(), "route_exclude_address");
    add(inbound.dns_hijack.has_value(), "dns_hijack");
    add(inbound.dns_mode.has_value(), "dns_mode");
    add(inbound.dns_server.has_value(), "dns_server");
    add(inbound.dns_match_domains.has_value(), "dns_match_domains");
    add(inbound.policy_routing.has_value(), "policy_routing");
    add(inbound.stack.has_value(), "stack");
    add(inbound.workers.has_value(), "workers");
    return set;
}

void check_tun_dns(std::vector<problem>& out, const std::string& path, const inbound_config& inbound)
{
    if (inbound.dns_hijack)
    {
        for (std::size_t i = 0; i < inbound.dns_hijack->size(); ++i)
        {
            try
            {
                static_cast<void>(tau::edge::parse_dns_upstream((*inbound.dns_hijack)[i]));
            }
            catch (const std::invalid_argument&)
            {
                out.push_back(
                    {std::format("{}.dns_hijack[{}]", path, i),
                     std::format(
                         "invalid upstream \"{}\" (an IP address, optionally with :port)",
                         (*inbound.dns_hijack)[i]
                     )}
                );
            }
        }
    }
    if (inbound.dns_mode)
    {
        if (!contains(known_dns_modes, *inbound.dns_mode))
        {
            out.push_back(
                {path + ".dns_mode",
                 std::format("unknown DNS mode \"{}\" (expected {})", *inbound.dns_mode, join(known_dns_modes))}
            );
        }
        if (!inbound.dns_hijack || inbound.dns_hijack->empty())
        {
            out.push_back({path + ".dns_mode", "needs dns_hijack upstreams to answer the queries sent to the device"});
        }
        if (*inbound.dns_mode == "split" && (!inbound.dns_match_domains || inbound.dns_match_domains->empty()))
        {
            out.push_back({path + ".dns_match_domains", "split DNS needs at least one domain"});
        }
    }
    if (inbound.dns_match_domains && inbound.dns_mode != "split")
    {
        out.push_back({path + ".dns_match_domains", "only used with dns_mode = \"split\""});
    }
    if (inbound.dns_server)
    {
        if (!inbound.dns_mode)
        {
            out.push_back({path + ".dns_server", "only used with dns_mode"});
        }
        for (std::size_t i = 0; i < inbound.dns_server->size(); ++i)
        {
            if (!tau::tun::ip_address::parse((*inbound.dns_server)[i]))
            {
                out.push_back(
                    {std::format("{}.dns_server[{}]", path, i),
                     std::format("\"{}\" is not an IP address", (*inbound.dns_server)[i])}
                );
            }
        }
    }
}

void check_tun_inbound(std::vector<problem>& out, const std::string& path, const inbound_config& inbound)
{
    if (inbound.dual_stack)
    {
        out.push_back({path + ".dual_stack", "not used by tun inbounds"});
    }
    if (!inbound.listen.empty())
    {
        out.push_back({path + ".listen", "not used by tun inbounds"});
    }
    const auto addresses = check_prefixes(out, path + ".address", inbound.address);
    static_cast<void>(check_prefixes(out, path + ".route_address", inbound.route_address));
    static_cast<void>(check_prefixes(out, path + ".route_exclude_address", inbound.route_exclude_address));
    const bool has_v6 = std::ranges::any_of(
        addresses,
        [](const tau::tun::ip_prefix& prefix) { return prefix.address.version == tau::tun::ip_version::v6; }
    );
    if (inbound.mtu)
    {
        const std::uint32_t minimum = has_v6 ? 1280 : 576;
        if (*inbound.mtu < minimum || *inbound.mtu > 65535)
        {
            out.push_back(
                {path + ".mtu",
                 std::format("must be between {} and 65535{}", minimum, has_v6 ? " (IPv6 needs at least 1280)" : "")}
            );
        }
    }
    check_tun_dns(out, path, inbound);
    if (inbound.policy_routing)
    {
        const auto& policy = *inbound.policy_routing;
        // 0 means "unspecified"; 253-255 are the kernel's default, main and local tables.
        if (policy.table == 0 || (policy.table >= 253 && policy.table <= 255))
        {
            out.push_back({path + ".policy_routing.table", "must not be 0 or a reserved table (253, 254, 255)"});
        }
        if (policy.fwmark == 0)
        {
            out.push_back({path + ".policy_routing.fwmark", "must not be 0"});
        }
        if (policy.priority == 0 || policy.priority >= 32766)
        {
            out.push_back({path + ".policy_routing.priority", "must be between 1 and 32765 (before the main table)"});
        }
    }
    if (inbound.stack)
    {
        const auto& stack = *inbound.stack;
        const auto positive = [&](const std::optional<std::uint32_t>& value, std::string_view name)
        {
            if (value && *value == 0)
            {
                out.push_back({std::format("{}.stack.{}", path, name), "must be positive"});
            }
        };
        const auto buffer = [&](const std::optional<std::uint32_t>& value, std::string_view name)
        {
            if (value && *value < 4096)
            {
                out.push_back({std::format("{}.stack.{}", path, name), "must be at least 4096 bytes"});
            }
        };
        positive(stack.max_tcp_connections, "max_tcp_connections");
        positive(stack.max_udp_sessions, "max_udp_sessions");
        buffer(stack.tcp_send_buffer, "tcp_send_buffer");
        buffer(stack.tcp_receive_buffer, "tcp_receive_buffer");
        buffer(stack.max_reassembly_bytes, "max_reassembly_bytes");
    }
    if (inbound.workers && (*inbound.workers == 0 || *inbound.workers > 256))
    {
        out.push_back({path + ".workers", "must be between 1 and 256"});
    }
}

void check_outbound(std::vector<problem>& out, const std::string& path, const outbound_config& outbound)
{
    if (!contains(known_outbound_types, outbound.type))
    {
        out.push_back(
            {path + ".type",
             std::format("unknown outbound type \"{}\" (expected {})", outbound.type, join(known_outbound_types))}
        );
    }
    else if (gateway_only && !contains(gateway_outbound_types, outbound.type))
    {
        out.push_back(
            {path + ".type", std::format("{} outbounds are unavailable in the gateway-only build", outbound.type)}
        );
    }
    if (outbound.type == "wireguard" || outbound.type == "ipsec")
    {
        const auto name = outbound.bind_interface.value_or("");
        if (name.empty() || name == "none" || name == "auto" || name.size() > 15 || name.contains('\0'))
        {
            out.push_back({path + ".bind_interface", "requires a specific Linux VPN link name"});
        }
    }
    if (outbound.bind_interface && outbound.bind_interface->empty())
    {
        out.push_back({path + ".bind_interface", "an interface name, \"auto\" or \"none\""});
    }
    if (outbound.routing_mark && *outbound.routing_mark == 0)
    {
        out.push_back({path + ".routing_mark", "must not be 0"});
    }
    if (outbound.connect_timeout)
    {
        check_duration(out, path + ".connect_timeout", *outbound.connect_timeout);
    }
}
} // namespace

namespace detail
{
void require_service(std::vector<problem>& out, const node_config& node, std::string path, std::string_view service)
{
    if (node.services && std::ranges::find(*node.services, service) == node.services->end())
    {
        out.push_back({std::move(path), std::format("requires \"{}\" in node.services", service)});
    }
}

void check_duration(std::vector<problem>& out, std::string path, std::string_view value)
{
    if (!parse_duration(value))
    {
        out.push_back({std::move(path), std::format("invalid duration \"{}\" (use e.g. 500ms, 30s, 5m, 1h)", value)});
    }
}

void check_prefix_list(
    std::vector<problem>& out,
    const std::string& path,
    const std::optional<std::vector<std::string>>& values
)
{
    static_cast<void>(check_prefixes(out, path, values));
}
} // namespace detail

std::optional<std::chrono::milliseconds> parse_duration(std::string_view text)
{
    if (text.empty())
    {
        return std::nullopt;
    }
    std::chrono::milliseconds total{0};
    while (!text.empty())
    {
        std::uint64_t value = 0;
        const auto [next, error] = std::from_chars(text.data(), text.data() + text.size(), value);
        if (error != std::errc{} || next == text.data())
        {
            return std::nullopt;
        }
        text.remove_prefix(static_cast<std::size_t>(next - text.data()));
        std::uint64_t scale = 0;
        if (text.starts_with("ms"))
        {
            scale = 1;
            text.remove_prefix(2);
        }
        else if (text.starts_with("s"))
        {
            scale = 1000;
            text.remove_prefix(1);
        }
        else if (text.starts_with("m"))
        {
            scale = 60'000;
            text.remove_prefix(1);
        }
        else if (text.starts_with("h"))
        {
            scale = 3'600'000;
            text.remove_prefix(1);
        }
        else
        {
            return std::nullopt;
        }
        if (value > static_cast<std::uint64_t>((std::chrono::milliseconds::max() - total).count()) / scale)
        {
            return std::nullopt;
        }
        total += std::chrono::milliseconds(static_cast<std::chrono::milliseconds::rep>(value * scale));
    }
    return total;
}

std::expected<listen_address, std::string> parse_listen(std::string_view text)
{
    listen_address result;
    if (const auto slash = text.rfind('/'); slash != std::string_view::npos)
    {
        const auto suffix = text.substr(slash + 1);
        if (suffix == "tcp")
        {
            result.transport = transport::tcp;
        }
        else if (suffix == "udp")
        {
            result.transport = transport::udp;
        }
        else
        {
            return std::unexpected(std::format("unknown transport suffix \"/{}\" (use /tcp or /udp)", suffix));
        }
        text = text.substr(0, slash);
    }
    auto parsed = tau::proxy::parse_destination(text);
    if (!parsed)
    {
        return std::unexpected(parsed.error());
    }
    if (parsed->is_domain())
    {
        return std::unexpected("listen host must be an IP address");
    }
    if (parsed->port == 0 && !text.ends_with(":0"))
    {
        return std::unexpected("listen address needs a port (0 picks a free one)");
    }
    result.host = tau::proxy::format_host(parsed->host);
    result.port = parsed->port;
    return result;
}

std::expected<edge_config, std::vector<problem>> parse(std::string_view toml)
{
    edge_config result;
    if (const auto error = glz::read_toml(result, toml))
    {
        return std::unexpected(std::vector<problem>{{"", glz::format_error(error, toml)}});
    }
    return result;
}

bool is_gateway_inbound(const inbound_config& inbound) noexcept
{
    return inbound.type == "tcp" || inbound.type == "udp" || is_publishing_inbound(inbound);
}

bool is_publishing_inbound(const inbound_config& inbound) noexcept
{
    return inbound.type == "reverse_proxy" || inbound.type == "tls_passthrough";
}

bool is_udp_listener(const inbound_config& inbound) noexcept
{
    return inbound.type == "udp" || inbound.type == "hysteria2"
           || (inbound.type == "reverse_proxy"
               && (inbound.listen.ends_with("/udp")
                   || (inbound.tls && inbound.tls->alpn && inbound.tls->alpn->size() == 1
                       && inbound.tls->alpn->front() == "h3")));
}

std::vector<std::string> effective_services(const edge_config& config)
{
    if (config.node.services)
    {
        return *config.node.services;
    }
    std::vector<std::string> services;
    const auto add = [&](std::string_view service)
    {
        if (!service.empty() && std::ranges::find(services, service) == services.end())
        {
            services.emplace_back(service);
        }
    };
    for (const auto& inbound : config.inbound)
    {
        add(inbound_service(inbound));
        if (inbound.shared_http3())
        {
            add("gateway");
        }
    }
    if (config.upstream && !config.upstream->empty())
    {
        add("gateway");
    }
    if (config.tunnel && !config.tunnel->empty())
    {
        add("tunnel");
    }
    if (config.wireguard || config.ikev2)
    {
        add("vpn");
        add("vnet");
    }
    if (detail::has_proxy_egress(config))
    {
        add("proxy");
    }
    return services;
}

std::vector<problem> validate(const edge_config& config)
{
    std::vector<problem> out;
    if (config.node.proxy_workers && (*config.node.proxy_workers < 1 || *config.node.proxy_workers > 32))
    {
        out.push_back({"node.proxy_workers", "must be between 1 and 32"});
    }
#ifdef _WIN32
    if (config.node.proxy_workers.value_or(1) > 1)
    {
        out.push_back({"node.proxy_workers", "multiple TCP workers require POSIX"});
    }
#endif
    if (config.node.region.size() > 128
        || std::ranges::any_of(config.node.region, [](unsigned char c) { return c < 32 || c == 127; }))
    {
        out.push_back({"node.region", "expected a region name of at most 128 bytes without control characters"});
    }
    if (config.node.id.empty())
    {
        out.push_back({"node.id", "required"});
    }
    if (config.node.services)
    {
        check_services(out, *config.node.services);
    }
    else if (config.node.roles.empty())
    {
        out.push_back({"node.roles", std::format("at least one of: {}", join(known_roles))});
    }
    for (std::size_t i = 0; i < config.node.roles.size(); ++i)
    {
        if (!contains(known_roles, config.node.roles[i]))
        {
            out.push_back(
                {std::format("node.roles[{}]", i),
                 std::format("unknown role \"{}\" (expected {})", config.node.roles[i], join(known_roles))}
            );
        }
    }
    if (!contains(known_levels, config.log.level))
    {
        out.push_back(
            {"log.level", std::format("unknown level \"{}\" (expected {})", config.log.level, join(known_levels))}
        );
    }
    const auto interval = [&](std::string path, std::string_view text)
    {
        const auto parsed = parse_duration(text);
        if (!parsed || parsed->count() <= 0 || *parsed > std::chrono::days(365))
        {
            out.push_back({std::move(path), "expected a positive duration up to one year"});
        }
    };
    if (config.tunnel && !config.tunnel->empty())
    {
        if (gateway_only)
        {
            out.push_back({"tunnel", "tunnels are unavailable in the gateway-only build"});
        }
        detail::require_service(out, config.node, "tunnel", "tunnel");
        detail::check_tunnels(out, *config.tunnel);
    }
    if (config.management)
    {
        const auto& local = *config.management;
        const auto bind = parse_listen(local.listen);
        if (!bind || bind->transport == transport::udp || (bind->host != "127.0.0.1" && bind->host != "::1"))
        {
            out.push_back({"management.listen", "expected a TCP port on 127.0.0.1 or ::1"});
        }
        const auto normalized = [](const std::string& path) { return std::filesystem::path(path).lexically_normal(); };
        const auto dedicated = [&](const std::string& path)
        {
            return !path.empty() && !path.contains('\0')
                   && (!config.backend || normalized(config.backend->token_file) != normalized(path))
                   && (!config.accounting || normalized(config.accounting->state_file) != normalized(path));
        };
        if (!dedicated(local.token_file))
        {
            out.push_back({"management.token_file", "expected a dedicated local key file"});
        }
        if (const auto& reader = local.read_only_token_file;
            reader && (!dedicated(*reader) || normalized(*reader) == normalized(local.token_file)))
        {
            out.push_back({"management.read_only_token_file", "expected a separate read-only key file"});
        }
    }
    if (config.ikev2)
    {
        if (gateway_only)
        {
            out.push_back({"ikev2", "IKEv2 is unavailable in the gateway-only build"});
        }
        detail::require_service(out, config.node, "ikev2", "vpn");
        detail::require_service(out, config.node, "ikev2", "vnet");
        detail::check_ikev2(out, *config.ikev2);
    }
    if (config.wireguard)
    {
        if (gateway_only)
        {
            out.push_back({"wireguard", "WireGuard is unavailable in the gateway-only build"});
        }
        detail::require_service(out, config.node, "wireguard", "vpn");
        detail::require_service(out, config.node, "wireguard", "vnet");
        const auto& vpn = *config.wireguard;
        const auto bind = parse_listen(vpn.listen);
        if (!bind || bind->transport == transport::tcp)
        {
            out.push_back({"wireguard.listen", "expected a numeric IP address and UDP port"});
        }
        if (vpn.private_key_file.empty() || vpn.private_key_file.contains('\0'))
        {
            out.push_back({"wireguard.private_key_file", "expected a private key file"});
        }
        if (vpn.mtu < 1280 || vpn.mtu > 65507 - 32)
        {
            out.push_back({"wireguard.mtu", "expected an inner MTU between 1280 and 65475 bytes"});
        }
        if (vpn.peers.empty() || vpn.peers.size() > 256)
        {
            out.push_back({"wireguard.peers", "expected 1 to 256 peers"});
        }
        std::set<std::string_view> tags;
        for (const auto& inbound : config.inbound)
        {
            tags.insert(inbound.tag);
        }
        for (std::size_t i = 0; i < vpn.peers.size(); ++i)
        {
            const auto& peer = vpn.peers[i];
            const auto path = std::format("wireguard.peers[{}]", i);
            if (peer.account_id.empty() || peer.device_id.empty() || peer.public_key.empty()
                || peer.auto_address != peer.address.empty() || peer.address.size() > 2
                || (peer.preshared_key_file
                    && (peer.preshared_key_file->empty() || peer.preshared_key_file->contains('\0'))))
            {
                out.push_back({path, "expected account, device, key and either auto_address or one or two addresses"});
            }
            if (peer.auto_address
                && (!config.vnet || (config.vnet->ipv4_pool.empty() && config.vnet->ipv6_pool.empty())))
            {
                out.push_back({path + ".auto_address", "requires an IPv4 or IPv6 pool in [vnet]"});
            }
            if (peer.exit_via
                && (peer.exit_via->empty() || *peer.exit_via == peer.device_id || !peer.allow
                    || std::ranges::find(*peer.allow, *peer.exit_via) == peer.allow->end()))
            {
                out.push_back({path + ".exit_via", "expected another device explicitly listed in allow"});
            }
            if (peer.exit_via.has_value() != !peer.exit_routes.empty() || peer.exit_routes.size() > 32)
            {
                out.push_back({path + ".exit_routes", "exit_via requires 1 to 32 explicit destination prefixes"});
            }
            else
            {
                for (std::size_t j = 0; j < peer.exit_routes.size(); ++j)
                {
                    const auto& text = peer.exit_routes[j];
                    const auto prefix = tau::tun::ip_prefix::parse(text);
                    if (!prefix || !prefix->length || !text.contains('/') || *prefix != prefix->network())
                    {
                        out.push_back(
                            {std::format("{}.exit_routes[{}]", path, j), "expected a non-default network CIDR"}
                        );
                    }
                }
            }
            if (peer.egress_tag.has_value() != !peer.node_routes.empty() || peer.node_routes.size() > 32)
            {
                out.push_back({path + ".node_routes", "egress_tag requires 1 to 32 destination CIDRs"});
            }
            if (peer.egress_tag && (peer.egress_tag->empty() || !tags.insert(*peer.egress_tag).second))
            {
                out.push_back({path + ".egress_tag", "expected a unique inbound tag"});
            }
            for (const auto& text : peer.node_routes)
            {
                const auto prefix = tau::tun::ip_prefix::parse(text);
                if (!prefix || !text.contains('/') || *prefix != prefix->network())
                {
                    out.push_back({path + ".node_routes", "expected a network CIDR"});
                }
            }
            if (peer.subnets.size() > 32)
            {
                out.push_back({path + ".subnets", "expected at most 32 LAN prefixes"});
                continue;
            }
            for (std::size_t j = 0; j < peer.subnets.size(); ++j)
            {
                const auto& text = peer.subnets[j];
                const auto prefix = tau::tun::ip_prefix::parse(text);
                if (!prefix || !prefix->length || prefix->length == prefix->address.size() * 8
                    || *prefix != prefix->network() || text.contains("/0"))
                {
                    out.push_back(
                        {std::format("{}.subnets[{}]", path, j), "expected a network CIDR without host bits"}
                    );
                }
            }
        }
    }
    if (config.account)
    {
        std::set<std::string_view> ids;
        for (std::size_t i = 0; i < config.account->size(); ++i)
        {
            const auto& account = (*config.account)[i];
            const auto path = std::format("account[{}]", i);
            if (account.id.empty() || !ids.insert(account.id).second)
            {
                out.push_back({path + ".id", "expected a unique nonempty account ID"});
            }
            if (account.quota_bytes == 0)
            {
                out.push_back({path + ".quota_bytes", "must be positive, omit for unlimited traffic"});
            }
            if (account.max_sessions == 0)
            {
                out.push_back({path + ".max_sessions", "must be positive, omit for unlimited sessions"});
            }
        }
    }
    if (config.accounting)
    {
        if (config.node.id.size() > 255)
        {
            out.push_back({"node.id", "accounting node IDs must fit in 255 bytes"});
        }
        const auto& file = config.accounting->state_file;
        if (file.empty() || file.find('\0') != std::string::npos)
        {
            out.push_back({"accounting.state_file", "expected a state file path"});
        }
        interval("accounting.checkpoint_interval", config.accounting->checkpoint_interval);
    }
    if (config.backend)
    {
        const auto& backend = *config.backend;
        if (!backend.url.starts_with("https://") && !backend.url.starts_with("http://"))
        {
            out.push_back({"backend.url", "must be an http:// or https:// URL"});
        }
        if (backend.token_file.empty())
        {
            out.push_back({"backend.token_file", "required"});
        }
        if (backend.enabled)
        {
            if (!config.accounting)
            {
                out.push_back({"accounting.state_file", "required for durable backend reporting"});
            }
            const auto& id = config.node.id;
            if (id == "." || id == ".."
                || id.find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~")
                       != std::string::npos)
            {
                out.push_back({"node.id", "backend node IDs must be unreserved URL path segments"});
            }
            if (backend.ca_file && backend.ca_file->empty())
            {
                out.push_back({"backend.ca_file", "omit to use system roots"});
            }
            if (backend.token_file.find('\0') != std::string::npos
                || (backend.ca_file && backend.ca_file->find('\0') != std::string::npos))
            {
                out.push_back({"backend", "invalid file path"});
            }
            if (config.accounting
                && (config.accounting->state_file == backend.token_file
                    || config.accounting->state_file == backend.ca_file))
            {
                out.push_back({"accounting.state_file", "must be separate from the token and trust roots"});
            }
        }
        std::set<std::string_view> managed;
        for (std::size_t i = 0; i < backend.managed.size(); ++i)
        {
            if (!managed.insert(backend.managed[i]).second)
            {
                out.push_back({std::format("backend.managed[{}]", i), "duplicate section"});
            }
            if (!contains(known_managed, backend.managed[i]))
            {
                out.push_back(
                    {std::format("backend.managed[{}]", i),
                     std::format("unknown section \"{}\" (expected {})", backend.managed[i], join(known_managed))}
                );
            }
        }
        interval("backend.sync_interval", backend.sync_interval);
        interval("backend.report_interval", backend.report_interval);
    }
    std::set<std::string_view> tags;
    std::size_t tun_inbounds = 0;
    for (std::size_t i = 0; i < config.inbound.size(); ++i)
    {
        const auto& inbound = config.inbound[i];
        const auto path = std::format("inbound[{}]", i);
        if (inbound.tag.empty())
        {
            out.push_back({path + ".tag", "required"});
        }
        else if (!tags.insert(inbound.tag).second)
        {
            out.push_back({path + ".tag", std::format("duplicate tag \"{}\"", inbound.tag)});
        }
        const auto service = inbound_service(inbound);
        if (!contains(known_inbound_types, inbound.type))
        {
            out.push_back(
                {path + ".type",
                 std::format("unknown inbound type \"{}\" (expected {})", inbound.type, join(known_inbound_types))}
            );
        }
        else if (gateway_only && !is_gateway_inbound(inbound))
        {
            out.push_back(
                {path + ".type", std::format("{} inbounds are unavailable in the gateway-only build", inbound.type)}
            );
        }
        else if (service.empty() && config.node.services)
        {
            out.push_back({path + ".type", std::format("{} inbounds are not supported yet", inbound.type)});
        }
        else
        {
            detail::require_service(out, config.node, path + ".type", service);
            if (inbound.shared_http3())
            {
                detail::require_service(out, config.node, path + ".type", "gateway");
            }
        }
        if (inbound.type == "tun")
        {
            if (++tun_inbounds == 2)
            {
                out.push_back({path + ".type", "only one tun inbound per node"});
            }
            if (!config.node.services && std::ranges::find(config.node.roles, "client") == config.node.roles.end())
            {
                out.push_back({path + ".type", "tun inbounds need the \"client\" role in node.roles"});
            }
            check_tun_inbound(out, path, inbound);
        }
        else
        {
            if (auto listen = parse_listen(inbound.listen); !listen)
            {
                out.push_back({path + ".listen", listen.error()});
            }
            else if (
                !service.empty() && listen->transport
                && (*listen->transport == transport::udp) != is_udp_listener(inbound)
            )
            {
                out.push_back(
                    {path + ".listen",
                     std::format("{} inbounds listen on {}", inbound.type, is_udp_listener(inbound) ? "UDP" : "TCP")}
                );
            }
            for (auto field : tun_fields_set(inbound))
            {
                out.push_back({std::format("{}.{}", path, field), "only available for tun inbounds"});
            }
        }
        detail::check_proxy_inbound(out, path, inbound);
        detail::check_inbound_fields(out, path, inbound);
#if !defined(TAUEDGE_GATEWAY_ONLY)
        const bool delegated = config.backend && config.backend->enabled
                               && std::ranges::find(config.backend->managed, "users") != config.backend->managed.end();
        detail::check_protocol_inbound(out, path, inbound, delegated);
#endif
    }
    std::set<std::string_view> outbound_tags;
    const std::vector<outbound_config> no_outbounds;
    const auto& outbounds = config.outbound ? *config.outbound : no_outbounds;
    for (std::size_t i = 0; i < outbounds.size(); ++i)
    {
        const auto& outbound = outbounds[i];
        const auto path = std::format("outbound[{}]", i);
        if (outbound.tag.empty())
        {
            out.push_back({path + ".tag", "required"});
        }
        else if (!outbound_tags.insert(outbound.tag).second)
        {
            out.push_back({path + ".tag", std::format("duplicate tag \"{}\"", outbound.tag)});
        }
        check_outbound(out, path, outbound);
        if (!gateway_only && detail::is_proxy_protocol(outbound.type))
        {
            detail::require_service(out, config.node, path + ".type", "proxy");
        }
    }
    detail::check_gateway(out, config);
    detail::check_outbounds(out, config);
    detail::check_route(out, config);
    detail::check_dns(out, config);
    if (config.vnet)
    {
        if (config.vnet->per_account_prefix < 8 || config.vnet->per_account_prefix > 30)
        {
            out.push_back({"vnet.per_account_prefix", "must be between 8 and 30"});
        }
        if (config.vnet->per_account_ipv6_prefix < 8 || config.vnet->per_account_ipv6_prefix > 126)
        {
            out.push_back({"vnet.per_account_ipv6_prefix", "must be between 8 and 126"});
        }
        if (const auto& file = config.vnet->lease_file)
        {
            if (!config.wireguard || !std::ranges::any_of(config.wireguard->peers, &wireguard_peer::auto_address))
            {
                out.push_back({"vnet.lease_file", "requires an automatic WireGuard peer"});
            }
            const auto path = std::filesystem::path(*file).lexically_normal();
            auto marker = path;
            marker += ".lock";
            const auto same = [&](const std::string& name)
            {
                const auto other = std::filesystem::path(name).lexically_normal();
                return path == other || marker == other;
            };
            const auto shared = [&](const std::optional<std::string>& name) { return name && same(*name); };
            const auto wireguard_key = [&](const auto& peer) { return shared(peer.preshared_key_file); };
            const auto tunnel_file = [&](const auto& tunnel)
            {
                return same(tunnel.secret_file) || same(tunnel.token_file) || same(tunnel.certificate_path)
                       || same(tunnel.key_path) || same(tunnel.ca_file);
            };
            if (file->empty() || file->contains('\0') || path.filename().empty() || path.filename() == "."
                || path.filename() == ".."
                || (config.wireguard
                    && (same(config.wireguard->private_key_file)
                        || std::ranges::any_of(config.wireguard->peers, wireguard_key)))
                || (config.ikev2
                    && (same(config.ikev2->certificate_path) || same(config.ikev2->key_path)
                        || std::ranges::any_of(config.ikev2->peers, same, &ikev2_peer::password_file)
                        || std::ranges::any_of(config.ikev2->peers, same, &ikev2_peer::psk_file)
                        || std::ranges::any_of(config.ikev2->peers, same, &ikev2_peer::certificate_path)))
                || (config.tunnel && std::ranges::any_of(*config.tunnel, tunnel_file))
                || (config.accounting
                    && (same(config.accounting->state_file) || same(config.accounting->state_file + ".lock")))
                || (config.backend && (same(config.backend->token_file) || shared(config.backend->ca_file)))
                || (config.management
                    && (same(config.management->token_file) || shared(config.management->read_only_token_file))))
            {
                out.push_back({"vnet.lease_file", "expected a dedicated address lease file"});
            }
        }
    }
    return out;
}

std::vector<std::string> outbound_tags(const edge_config& config)
{
    std::vector<std::string> tags;
    if (!config.outbound || config.outbound->empty())
    {
        tags.emplace_back(implicit_outbound_tag);
        return tags;
    }
    for (const auto& outbound : *config.outbound)
    {
        tags.push_back(outbound.tag);
    }
    return tags;
}

std::expected<server_address, std::string> parse_server(
    std::string_view server,
    std::optional<std::uint16_t> server_port
)
{
    if (server.empty())
    {
        return std::unexpected("required");
    }
    auto parsed = tau::proxy::parse_destination(server);
    if (!parsed)
    {
        return std::unexpected(parsed.error());
    }
    server_address result{
        .host = tau::proxy::format_host(parsed->host),
        .port = parsed->port,
        .is_domain = parsed->is_domain()
    };
    if (result.host.empty())
    {
        return std::unexpected("needs a host");
    }
    if (server_port)
    {
        if (result.port != 0)
        {
            return std::unexpected("give the port in server or in server_port, not both");
        }
        if (*server_port == 0)
        {
            return std::unexpected("server_port must be between 1 and 65535");
        }
        result.port = *server_port;
    }
    else if (result.port == 0)
    {
        return std::unexpected("needs a port: \"host:port\", or set server_port");
    }
    return result;
}

std::expected<dns_server_address, std::string> parse_dns_address(std::string_view text)
{
    dns_server_address result;
    if (text == "local")
    {
        result.scheme = dns_scheme::local;
        return result;
    }
    std::string_view authority = text;
    std::uint16_t default_port = 53;
    if (const auto separator = text.find("://"); separator != std::string_view::npos)
    {
        const auto scheme = text.substr(0, separator);
        authority = text.substr(separator + 3);

        struct known
        {
            std::string_view name;
            dns_scheme value;
            std::uint16_t port;
        };

        constexpr known schemes[] = {
            {"udp", dns_scheme::udp, 53},
            {"tcp", dns_scheme::tcp, 53},
            {"tls", dns_scheme::tls, 853},
            {"https", dns_scheme::https, 443},
            {"h3", dns_scheme::h3, 443},
            {"quic", dns_scheme::quic, 853},
        };
        const auto* match = std::ranges::find(schemes, scheme, &known::name);
        if (match == std::end(schemes))
        {
            return std::unexpected(
                std::format(
                    "unknown scheme \"{}\" (expected local, an IP address, or udp://, tcp://, tls://, https://, h3://, "
                    "quic://)",
                    scheme
                )
            );
        }
        result.scheme = match->value;
        default_port = match->port;
    }
    if (const auto slash = authority.find('/'); slash != std::string_view::npos)
    {
        if (result.scheme != dns_scheme::https && result.scheme != dns_scheme::h3)
        {
            return std::unexpected("only https:// and h3:// addresses have a path");
        }
        result.path = std::string(authority.substr(slash));
        authority = authority.substr(0, slash);
    }
    else if (result.scheme == dns_scheme::https || result.scheme == dns_scheme::h3)
    {
        result.path = "/dns-query";
    }
    if (authority.empty())
    {
        return std::unexpected("needs a host");
    }
    auto parsed = tau::proxy::parse_destination(authority);
    if (!parsed)
    {
        return std::unexpected(parsed.error());
    }
    result.host = tau::proxy::format_host(parsed->host);
    result.is_domain = parsed->is_domain();
    result.port = parsed->port != 0 ? parsed->port : default_port;
    if (result.host.empty())
    {
        return std::unexpected("needs a host");
    }
    return result;
}

std::expected<port_range, std::string> parse_port_range(std::string_view text)
{
    const auto colon = text.find(':');
    if (colon == std::string_view::npos || text.find(':', colon + 1) != std::string_view::npos)
    {
        return std::unexpected(std::format("invalid port range \"{}\" (use e.g. 1000:2000, :3000 or 4000:)", text));
    }
    const auto port = [](std::string_view digits, std::uint16_t fallback) -> std::optional<std::uint16_t>
    {
        if (digits.empty())
        {
            return fallback;
        }
        unsigned value = 0;
        const auto [next, error] = std::from_chars(digits.data(), digits.data() + digits.size(), value);
        if (error != std::errc{} || next != digits.data() + digits.size() || value == 0 || value > 65535)
        {
            return std::nullopt;
        }
        return static_cast<std::uint16_t>(value);
    };
    const auto first = port(text.substr(0, colon), 1);
    const auto last = port(text.substr(colon + 1), 65535);
    if (colon == 0 && colon + 1 == text.size())
    {
        return std::unexpected("a port range needs at least one end");
    }
    if (!first || !last)
    {
        return std::unexpected(std::format("invalid port range \"{}\" (ports are 1-65535)", text));
    }
    if (*first > *last)
    {
        return std::unexpected(std::format("invalid port range \"{}\" (the first port is above the last)", text));
    }
    return port_range{.first = *first, .last = *last};
}

std::expected<std::string, std::string> to_toml(const edge_config& config)
{
    // With no listeners glaze otherwise puts `inbound = []` inside the preceding table (usually [log]).
    // Inline arrays are written before any table headers, so empty root arrays retain their scope.
    const bool inline_arrays = config.inbound.empty() || (config.upstream && config.upstream->empty())
                               || (config.outbound && config.outbound->empty())
                               || (config.account && config.account->empty())
                               || (config.tunnel && config.tunnel->empty());
    auto written = inline_arrays ? glz::write<glz::toml_opts{true}>(config) : glz::write_toml(config);
    if (!written)
    {
        return std::unexpected(glz::format_error(written.error()));
    }
    return std::move(*written);
}
} // namespace tau::edge::config
