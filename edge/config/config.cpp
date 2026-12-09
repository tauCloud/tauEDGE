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

constexpr std::string_view known_roles[] = {"client", "server", "gateway"};
constexpr std::string_view known_inbound_types[] = {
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
constexpr std::string_view known_outbound_types[] = {"direct", "block", "socks", "http", "selector", "urltest"};
constexpr std::string_view known_dns_modes[] = {"global", "split"};
constexpr std::string_view known_managed[] = {"users", "limits", "routes"};
constexpr std::string_view known_levels[] = {"debug", "info", "warn", "error"};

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
        if (value > static_cast<std::uint64_t>(std::chrono::milliseconds::max().count()) / scale)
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

std::vector<problem> validate(const edge_config& config)
{
    std::vector<problem> out;
    if (config.node.id.empty())
    {
        out.push_back({"node.id", "required"});
    }
    if (config.node.roles.empty())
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
        for (std::size_t i = 0; i < backend.managed.size(); ++i)
        {
            if (!contains(known_managed, backend.managed[i]))
            {
                out.push_back(
                    {std::format("backend.managed[{}]", i),
                     std::format("unknown section \"{}\" (expected {})", backend.managed[i], join(known_managed))}
                );
            }
        }
        check_duration(out, "backend.sync_interval", backend.sync_interval);
        check_duration(out, "backend.report_interval", backend.report_interval);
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
        if (!contains(known_inbound_types, inbound.type))
        {
            out.push_back(
                {path + ".type",
                 std::format("unknown inbound type \"{}\" (expected {})", inbound.type, join(known_inbound_types))}
            );
        }
        if (inbound.type == "tun")
        {
            if (++tun_inbounds == 2)
            {
                out.push_back({path + ".type", "only one tun inbound per node"});
            }
            if (std::ranges::find(config.node.roles, "client") == config.node.roles.end())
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
            for (auto field : tun_fields_set(inbound))
            {
                out.push_back({std::format("{}.{}", path, field), "only available for tun inbounds"});
            }
        }
        detail::check_proxy_inbound(out, path, inbound);
        if (inbound.reality && inbound.type != "vless")
        {
            out.push_back({path + ".reality", "REALITY is only available for vless inbounds"});
        }
        if (inbound.reality)
        {
            if (auto dest = tau::proxy::parse_destination(inbound.reality->dest); !dest || dest->port == 0)
            {
                out.push_back({path + ".reality.dest", "must be host:port"});
            }
            if (inbound.reality->server_names.empty())
            {
                out.push_back({path + ".reality.server_names", "at least one server name"});
            }
            if (inbound.reality->private_key_file.empty())
            {
                out.push_back({path + ".reality.private_key_file", "required"});
            }
        }
        if (inbound.obfs && inbound.type != "hysteria2")
        {
            out.push_back({path + ".obfs", "obfuscation is only available for hysteria2 inbounds"});
        }
        if (inbound.obfs && inbound.obfs->type != "salamander")
        {
            out.push_back({path + ".obfs.type", "only \"salamander\" is supported"});
        }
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
    }
    detail::check_outbounds(out, config);
    detail::check_route(out, config);
    detail::check_dns(out, config);
    if (config.vnet)
    {
        if (config.vnet->per_account_prefix < 8 || config.vnet->per_account_prefix > 30)
        {
            out.push_back({"vnet.per_account_prefix", "must be between 8 and 30"});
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
    auto written = glz::write_toml(config);
    if (!written)
    {
        return std::unexpected(glz::format_error(written.error()));
    }
    return std::move(*written);
}
} // namespace tau::edge::config
