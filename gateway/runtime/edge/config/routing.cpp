// validate() for the proxy sections: mixed/socks/http inbound fields, the outbounds' fields with their references and
// cycles, [route] and [dns]. Additional VLESS and Hysteria 2 checks live in protocols.cpp.

#include <pace/net/address.hpp>
#ifdef TAU_GATEWAY_TIDE
#include <tau/proxy/reality/reality.hpp>
#include <tau/proxy/uuid.hpp>
#endif

#include <cstddef>
#include <format>
#include <functional>
#include <map>
#include <regex>
#include <set>
#include <string>
#include <string_view>
#include <vector>

#include <edge/config/capabilities.hpp>
#include <edge/config/config.hpp>
#include <edge/config/detail/checks.hpp>
#include <edge/core/detail/route_tables.hpp>

namespace tau::edge::config::detail
{
namespace
{
constexpr std::string_view proxy_inbound_types[] = {"mixed", "socks", "http"};
constexpr std::string_view udp_inbound_types[] = {"mixed", "socks"};
constexpr std::string_view networks[] = {"tcp", "udp"};
constexpr std::string_view sniffed_protocols[] =
    {"http", "tls", "quic", "dns", "stun", "bittorrent", "dtls", "ssh", "rdp", "ntp"};
constexpr std::string_view rule_types[] = {"default", "logical"};
constexpr std::string_view logical_modes[] = {"and", "or"};
constexpr std::string_view route_actions[] = {"route", "reject", "hijack-dns"};
constexpr std::string_view dns_actions[] = {"route", "reject"};
constexpr std::string_view strategies[] = {"prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only"};
constexpr std::string_view resolve_strategies[] = {"never", "prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only"};

using tag_set = std::set<std::string, std::less<>>;

std::string in_quotes(std::string_view text)
{
    return std::format("\"{}\"", text);
}

/// An optional list is either unset or non-empty: an empty list would match nothing.
bool check_not_empty(std::vector<problem>& out, const std::string& path, const auto& list)
{
    if (list && list->empty())
    {
        out.push_back({path, "must not be empty (remove the key instead)"});
        return false;
    }
    return list.has_value();
}

void check_strings(
    std::vector<problem>& out,
    const std::string& path,
    const std::optional<std::vector<std::string>>& list,
    const std::function<std::optional<std::string>(const std::string&)>& check
)
{
    if (!check_not_empty(out, path, list))
    {
        return;
    }
    for (std::size_t i = 0; i < list->size(); ++i)
    {
        if (auto message = check((*list)[i]))
        {
            out.push_back({std::format("{}[{}]", path, i), std::move(*message)});
        }
    }
}

std::optional<std::string> non_empty(const std::string& value)
{
    return value.empty() ? std::optional<std::string>("must not be empty") : std::nullopt;
}

std::optional<std::string> valid_regex(const std::string& value)
{
    try
    {
        static_cast<void>(std::regex(value, std::regex::ECMAScript));
    }
    catch (const std::regex_error& error)
    {
        return std::format("invalid regular expression \"{}\": {}", value, error.what());
    }
    return std::nullopt;
}

std::optional<std::string> valid_port_range(const std::string& value)
{
    auto parsed = parse_port_range(value);
    return parsed ? std::nullopt : std::optional<std::string>(parsed.error());
}

template <std::size_t N>
std::function<std::optional<std::string>(const std::string&)> one_of(
    const std::string_view (&set)[N],
    std::string_view what
)
{
    return [&set, what](const std::string& value) -> std::optional<std::string>
    {
        if (contains(set, value))
        {
            return std::nullopt;
        }
        return std::format("unknown {} \"{}\" (expected {})", what, value, join(set));
    };
}

std::function<std::optional<std::string>(const std::string&)> tag_in(const tag_set& tags, std::string_view what)
{
    return [&tags, what](const std::string& value) -> std::optional<std::string>
    {
        if (tags.contains(value))
        {
            return std::nullopt;
        }
        return std::format("unknown {} {}", what, in_quotes(value));
    };
}

void check_ports(
    std::vector<problem>& out,
    const std::string& path,
    const std::optional<std::vector<std::uint16_t>>& list
)
{
    if (!check_not_empty(out, path, list))
    {
        return;
    }
    for (std::size_t i = 0; i < list->size(); ++i)
    {
        if ((*list)[i] == 0)
        {
            out.push_back({std::format("{}[{}]", path, i), "must be between 1 and 65535"});
        }
    }
}

void check_known(
    std::vector<problem>& out,
    const std::string& path,
    const std::optional<std::string>& value,
    const auto& set,
    std::string_view what
)
{
    if (value && !contains(set, *value))
    {
        out.push_back({path, std::format("unknown {} \"{}\" (expected {})", what, *value, join(set))});
    }
}

/// The domain conditions shared by route and DNS rules. Returns whether any is set.
bool check_domain_conditions(std::vector<problem>& out, const std::string& path, const auto& rule)
{
    check_strings(out, path + ".domain", rule.domain, non_empty);
    check_strings(out, path + ".domain_suffix", rule.domain_suffix, non_empty);
    check_strings(out, path + ".domain_keyword", rule.domain_keyword, non_empty);
    check_strings(out, path + ".domain_regex", rule.domain_regex, valid_regex);
    return rule.domain || rule.domain_suffix || rule.domain_keyword || rule.domain_regex;
}

struct rule_context
{
    const tag_set& inbounds;
    const tag_set& outbounds;
};

/// The condition keys of a default rule that are set, for "not used by logical rules".
std::vector<std::string_view> conditions_set(const route_rule_config& rule)
{
    std::vector<std::string_view> set;
    const auto add = [&](bool present, std::string_view name)
    {
        if (present)
        {
            set.push_back(name);
        }
    };
    add(rule.inbound.has_value(), "inbound");
    add(rule.network.has_value(), "network");
    add(rule.domain.has_value(), "domain");
    add(rule.domain_suffix.has_value(), "domain_suffix");
    add(rule.domain_keyword.has_value(), "domain_keyword");
    add(rule.domain_regex.has_value(), "domain_regex");
    add(rule.ip_cidr.has_value(), "ip_cidr");
    add(rule.source_ip_cidr.has_value(), "source_ip_cidr");
    add(rule.ip_is_private.value_or(false), "ip_is_private");
    add(rule.port.has_value(), "port");
    add(rule.port_range.has_value(), "port_range");
    add(rule.source_port.has_value(), "source_port");
    add(rule.source_port_range.has_value(), "source_port_range");
    add(rule.user.has_value(), "user");
    add(rule.account_id.has_value(), "account_id");
    add(rule.device_id.has_value(), "device_id");
    add(rule.protocol.has_value(), "protocol");
    return set;
}

// NOLINTNEXTLINE(misc-no-recursion): logical rules nest; glaze bounds the depth of what it reads.
void check_route_rule(
    std::vector<problem>& out,
    const std::string& path,
    const route_rule_config& rule,
    bool top_level,
    const rule_context& context
)
{
    const std::string_view type = rule.type ? std::string_view(*rule.type) : "default";
    check_known(out, path + ".type", rule.type, rule_types, "rule type");
    if (type == "logical")
    {
        if (!rule.mode)
        {
            out.push_back({path + ".mode", "logical rules need a mode (and, or)"});
        }
        check_known(out, path + ".mode", rule.mode, logical_modes, "mode");
        if (!rule.rules || rule.rules->empty())
        {
            out.push_back({path + ".rules", "logical rules need at least one rule"});
        }
        else
        {
            for (std::size_t i = 0; i < rule.rules->size(); ++i)
            {
                check_route_rule(out, std::format("{}.rules[{}]", path, i), (*rule.rules)[i], false, context);
            }
        }
        for (auto key : conditions_set(rule))
        {
            out.push_back(
                {std::format("{}.{}", path, key), "not used by logical rules (put the conditions in its rules)"}
            );
        }
    }
    else if (type == "default")
    {
        if (rule.mode)
        {
            out.push_back({path + ".mode", "only used by logical rules"});
        }
        if (rule.rules)
        {
            out.push_back({path + ".rules", "only used by logical rules (set type = \"logical\")"});
        }
        if (conditions_set(rule).empty())
        {
            out.push_back({path, "a rule needs at least one condition (use route.final for everything else)"});
        }
        check_strings(out, path + ".inbound", rule.inbound, tag_in(context.inbounds, "inbound"));
        check_strings(out, path + ".network", rule.network, one_of(networks, "network"));
        check_domain_conditions(out, path, rule);
        check_prefix_list(out, path + ".ip_cidr", rule.ip_cidr);
        check_not_empty(out, path + ".ip_cidr", rule.ip_cidr);
        check_prefix_list(out, path + ".source_ip_cidr", rule.source_ip_cidr);
        check_not_empty(out, path + ".source_ip_cidr", rule.source_ip_cidr);
        check_ports(out, path + ".port", rule.port);
        check_ports(out, path + ".source_port", rule.source_port);
        check_strings(out, path + ".port_range", rule.port_range, valid_port_range);
        check_strings(out, path + ".source_port_range", rule.source_port_range, valid_port_range);
        check_strings(out, path + ".user", rule.user, non_empty);
        check_strings(out, path + ".account_id", rule.account_id, non_empty);
        check_strings(out, path + ".device_id", rule.device_id, non_empty);
        check_strings(out, path + ".protocol", rule.protocol, one_of(sniffed_protocols, "protocol"));
    }

    if (!top_level)
    {
        if (rule.table || rule.lookup)
        {
            out.push_back({path, "nested conditions cannot select a route table"});
        }
        if (rule.action)
        {
            out.push_back({path + ".action", "nested rules have no action (set it on the logical rule)"});
        }
        if (rule.outbound)
        {
            out.push_back({path + ".outbound", "nested rules have no outbound (set it on the logical rule)"});
        }
        return;
    }
    const std::string_view action = rule.action ? std::string_view(*rule.action) : "route";
    if (rule.lookup)
    {
        if (rule.action || rule.outbound)
        {
            out.push_back({path + ".lookup", "lookup cannot be combined with action or outbound"});
        }
        return;
    }
    check_known(out, path + ".action", rule.action, route_actions, "action");
    if (action == "route")
    {
        if (!rule.outbound)
        {
            out.push_back({path + ".outbound", "required for action = \"route\""});
        }
        else if (!context.outbounds.contains(*rule.outbound))
        {
            out.push_back({path + ".outbound", std::format("unknown outbound {}", in_quotes(*rule.outbound))});
        }
    }
    else if (rule.outbound)
    {
        out.push_back({path + ".outbound", std::format("not used with action = \"{}\"", action)});
    }
}

/// Which outbound types use a field, for "not used by <type> outbounds".
struct field_use
{
    std::string_view key;
    bool set;
    std::vector<std::string_view> types;
};

void check_outbound_fields(std::vector<problem>& out, const std::string& path, const outbound_config& outbound)
{
    const std::vector<std::string_view> dialers =
        {"direct", "socks", "http", "anytls", "vless", "hysteria2", "wireguard", "ipsec"};
    const std::vector<std::string_view> proxies = {"socks", "http", "anytls", "vless", "hysteria2"};
    const std::vector<std::string_view> groups = {"selector", "urltest"};
    const field_use fields[] = {
        {"bind_interface", outbound.bind_interface.has_value(), {"direct", "socks", "http", "wireguard", "ipsec"}},
        {"routing_mark", outbound.routing_mark.has_value(), {"direct", "socks", "http", "wireguard", "ipsec"}},
        {"connect_timeout", outbound.connect_timeout.has_value(), dialers},
        {"server", outbound.server.has_value(), proxies},
        {"server_port", outbound.server_port.has_value(), proxies},
        {"version", outbound.version.has_value(), {"socks"}},
        {"username", outbound.username.has_value(), {"socks", "http"}},
        {"password", outbound.password.has_value(), {"socks", "http", "anytls", "hysteria2"}},
        {"tls", outbound.tls.has_value(), {"http", "anytls", "vless", "hysteria2"}},
        {"detour", outbound.detour.has_value(), proxies},
        {"uuid", outbound.uuid.has_value(), {"vless"}},
        {"flow", outbound.flow.has_value(), {"vless"}},
        {"packet_encoding", outbound.packet_encoding.has_value(), {"vless"}},
        {"idle_session_check_interval", outbound.idle_session_check_interval.has_value(), {"anytls"}},
        {"idle_session_timeout", outbound.idle_session_timeout.has_value(), {"anytls"}},
        {"min_idle_session", outbound.min_idle_session.has_value(), {"anytls"}},
        {"up_mbps", outbound.up_mbps.has_value(), {"hysteria2"}},
        {"down_mbps", outbound.down_mbps.has_value(), {"hysteria2"}},
        {"congestion_control", outbound.congestion_control.has_value(), {"hysteria2"}},
        {"quic_connections", outbound.quic_connections.has_value(), {"hysteria2"}},
        {"realm", outbound.realm.has_value(), {"hysteria2"}},
        {"obfs", outbound.obfs.has_value(), {"hysteria2"}},
        {"server_ports", outbound.server_ports.has_value(), {"hysteria2"}},
        {"hop_interval", outbound.hop_interval.has_value(), {"hysteria2"}},
        {"outbounds", outbound.outbounds.has_value(), groups},
        {"default", outbound.default_.has_value(), {"selector"}},
        {"url", outbound.url.has_value(), {"urltest"}},
        {"interval", outbound.interval.has_value(), {"urltest"}},
        {"tolerance", outbound.tolerance.has_value(), {"urltest"}},
    };
    for (const auto& field : fields)
    {
        if (field.set && std::ranges::find(field.types, outbound.type) == field.types.end())
        {
            out.push_back(
                {std::format("{}.{}", path, field.key), std::format("not used by {} outbounds", outbound.type)}
            );
        }
    }
}

void check_proxy_outbound(
    std::vector<problem>& out,
    const std::string& path,
    const outbound_config& outbound,
    const tag_set& tags
)
{
    if (!outbound.server)
    {
        out.push_back({path + ".server", "required"});
    }
    else if (auto server = parse_server(*outbound.server, outbound.server_port); !server)
    {
        out.push_back({path + ".server", server.error()});
    }
    const bool login = outbound.type == "socks" || outbound.type == "http";
    if (login && outbound.username && !outbound.password)
    {
        out.push_back({path + ".password", "required with username"});
    }
    if (login && outbound.password && !outbound.username)
    {
        out.push_back({path + ".username", "required with password"});
    }
    if (outbound.type == "socks")
    {
        const auto length = [&](const std::optional<std::string>& value, std::string_view key)
        {
            if (value && (value->empty() || value->size() > 255))
            {
                out.push_back({std::format("{}.{}", path, key), "must be 1-255 bytes (RFC 1929)"});
            }
        };
        length(outbound.username, "username");
        length(outbound.password, "password");
        if (outbound.version && *outbound.version != "5")
        {
            out.push_back({path + ".version", "only SOCKS version \"5\" is supported"});
        }
    }
#ifdef TAU_GATEWAY_TIDE
    if (outbound.type == "hysteria2")
    {
        if (outbound.congestion_control && *outbound.congestion_control != "cubic"
            && *outbound.congestion_control != "bbr")
        {
            out.push_back({path + ".congestion_control", "expected cubic or bbr"});
        }
        if (auto count = outbound.quic_connections)
        {
            if (!*count || *count > 4)
            {
                out.push_back({path + ".quic_connections", "expected 1 to 4 connections"});
            }
            else if (*count > 1 && (outbound.up_mbps.value_or(0) || outbound.down_mbps.value_or(0) || outbound.detour))
            {
                out.push_back({path + ".quic_connections", "bandwidth limits and detours require one connection"});
            }
        }
        if (outbound.obfs || outbound.realm || outbound.server_ports || outbound.hop_interval)
        {
            out.push_back({path, "gateway requires a fixed Hysteria 2 endpoint without obfs or realm"});
        }
        if (outbound.tls && outbound.tls->alpn)
        {
            out.push_back({path + ".tls.alpn", "Hysteria 2 negotiates h3 automatically"});
        }
    }
    if (outbound.type == "vless")
    {
        if (!outbound.uuid || !tau::proxy::uuid::parse(*outbound.uuid))
        {
            out.push_back({path + ".uuid", "expected a VLESS UUID"});
        }
        if (outbound.flow && !outbound.flow->empty() && *outbound.flow != "xtls-rprx-vision")
        {
            out.push_back({path + ".flow", "expected xtls-rprx-vision or empty"});
        }
        if (outbound.packet_encoding && *outbound.packet_encoding != "xudp")
        {
            out.push_back({path + ".packet_encoding", "gateway supports only xudp"});
        }
    }
#endif
    if (outbound.type == "anytls" || outbound.type == "hysteria2")
    {
        if (!outbound.password || outbound.password->empty())
        {
            out.push_back({path + ".password", "required"});
        }
    }
    if (outbound.type == "anytls")
    {
        if (outbound.idle_session_check_interval)
        {
            check_duration(out, path + ".idle_session_check_interval", *outbound.idle_session_check_interval);
        }
        if (outbound.idle_session_timeout)
        {
            check_duration(out, path + ".idle_session_timeout", *outbound.idle_session_timeout);
        }
    }
    if (outbound.tls)
    {
        const auto& tls = *outbound.tls;
        const auto tls_path = path + ".tls";
        if (tls.enabled == false
            && (outbound.type == "anytls" || outbound.type == "vless" || outbound.type == "hysteria2"))
        {
            out.push_back({tls_path + ".enabled", std::format("{} always runs over TLS", outbound.type)});
        }
        if (tls.server_name && tls.server_name->empty())
        {
            out.push_back({tls_path + ".server_name", "must not be empty (remove the key for the server's host)"});
        }
        if (tls.certificate && tls.certificate_path)
        {
            out.push_back({tls_path + ".certificate_path", "give certificate or certificate_path, not both"});
        }
#ifdef TAU_GATEWAY_TIDE
        if (outbound.type == "anytls" || outbound.type == "vless" || outbound.type == "hysteria2")
        {
            if (tls.certificate && tls.certificate->empty())
            {
                out.push_back({tls_path + ".certificate", "expected a CA certificate"});
            }
            if (tls.certificate_path && tls.certificate_path->empty())
            {
                out.push_back({tls_path + ".certificate_path", "expected a CA file path"});
            }
            if (tls.insecure.value_or(false))
            {
                out.push_back({tls_path + ".insecure", "gateway peer verification is required"});
            }
            if (tls.reality)
            {
                const auto& auth = *tls.reality;
                const auto key = tau::proxy::reality::parse_key(auth.public_key.value_or(""));
                if (outbound.type != "vless" || auth.enabled == false || !tls.server_name || tls.alpn || tls.certificate
                    || tls.certificate_path || !key || *key == tau::proxy::reality::x25519_key{}
                    || !tau::proxy::reality::parse_short_id(auth.short_id.value_or("")))
                {
                    out.push_back(
                        {tls_path + ".reality",
                         "requires VLESS, SNI, valid public key and short ID, without CA or ALPN overrides"}
                    );
                }
            }
        }
#endif
    }
    if (outbound.detour)
    {
        if (*outbound.detour == outbound.tag)
        {
            out.push_back({path + ".detour", "an outbound cannot be its own detour"});
        }
        else if (!tags.contains(*outbound.detour))
        {
            out.push_back({path + ".detour", std::format("unknown outbound {}", in_quotes(*outbound.detour))});
        }
        for (auto [key, set] :
             {std::pair{"bind_interface", outbound.bind_interface.has_value()},
              std::pair{"routing_mark", outbound.routing_mark.has_value()}})
        {
            if (set)
            {
                out.push_back({std::format("{}.{}", path, key), "not used with detour (the detour dials)"});
            }
        }
    }
}

void check_group_outbound(
    std::vector<problem>& out,
    const std::string& path,
    const outbound_config& outbound,
    const tag_set& tags
)
{
    if (!outbound.outbounds || outbound.outbounds->empty())
    {
        out.push_back({path + ".outbounds", "a group needs at least one outbound"});
    }
    else
    {
        std::set<std::string_view> seen;
        for (std::size_t i = 0; i < outbound.outbounds->size(); ++i)
        {
            const auto& member = (*outbound.outbounds)[i];
            const auto member_path = std::format("{}.outbounds[{}]", path, i);
            if (member == outbound.tag)
            {
                out.push_back({member_path, "a group cannot contain itself"});
            }
            else if (!tags.contains(member))
            {
                out.push_back({member_path, std::format("unknown outbound {}", in_quotes(member))});
            }
            if (!seen.insert(member).second)
            {
                out.push_back({member_path, std::format("duplicate outbound {}", in_quotes(member))});
            }
        }
    }
    if (outbound.default_ && outbound.outbounds
        && std::ranges::find(*outbound.outbounds, *outbound.default_) == outbound.outbounds->end())
    {
        out.push_back({path + ".default", std::format("{} is not one of outbounds", in_quotes(*outbound.default_))});
    }
    if (outbound.url && !outbound.url->starts_with("http://") && !outbound.url->starts_with("https://"))
    {
        out.push_back({path + ".url", "must be an http:// or https:// URL"});
    }
    if (outbound.interval)
    {
        const auto interval = parse_duration(*outbound.interval);
        if (!interval)
        {
            check_duration(out, path + ".interval", *outbound.interval);
        }
        else if (interval->count() == 0)
        {
            out.push_back({path + ".interval", "must be positive"});
        }
    }
}

/// Detours and group members form a graph over the outbounds; a cycle would make dialing recurse forever.
/// Reports each cycle once, at the edge that closes it.
void check_outbound_cycles(std::vector<problem>& out, const std::vector<outbound_config>& outbounds)
{
    std::map<std::string_view, std::size_t> index;
    for (std::size_t i = 0; i < outbounds.size(); ++i)
    {
        index.emplace(outbounds[i].tag, i); // the first of duplicate tags, as references resolve
    }

    struct edge
    {
        std::size_t to;
        std::string key; ///< The field of the source outbound that makes the edge.
    };

    std::vector<std::vector<edge>> edges(outbounds.size());
    for (std::size_t i = 0; i < outbounds.size(); ++i)
    {
        const auto& outbound = outbounds[i];
        const auto add = [&](const std::string& tag, std::string key)
        {
            if (auto found = index.find(tag); found != index.end() && found->second != i)
            {
                edges[i].push_back({found->second, std::move(key)});
            }
        };
        if (outbound.detour && is_proxy_protocol(outbound.type))
        {
            add(*outbound.detour, "detour");
        }
        if (outbound.outbounds && (outbound.type == "selector" || outbound.type == "urltest"))
        {
            for (std::size_t j = 0; j < outbound.outbounds->size(); ++j)
            {
                add((*outbound.outbounds)[j], std::format("outbounds[{}]", j));
            }
        }
    }
    enum class color
    {
        white,
        grey,
        black,
    };
    std::vector<color> colors(outbounds.size(), color::white);
    std::vector<std::size_t> stack;
    // NOLINTNEXTLINE(misc-no-recursion): depth is bounded by the number of outbounds.
    std::function<void(std::size_t)> visit = [&](std::size_t node)
    {
        colors[node] = color::grey;
        stack.push_back(node);
        for (const auto& [to, key] : edges[node])
        {
            if (colors[to] == color::grey)
            {
                std::string cycle;
                const auto start = std::ranges::find(stack, to);
                for (auto it = start; it != stack.end(); ++it)
                {
                    cycle += outbounds[*it].tag + " -> ";
                }
                cycle += outbounds[to].tag;
                out.push_back(
                    {std::format("outbound[{}].{}", node, key), std::format("outbounds form a cycle: {}", cycle)}
                );
            }
            else if (colors[to] == color::white)
            {
                visit(to);
            }
        }
        stack.pop_back();
        colors[node] = color::black;
    };
    for (std::size_t i = 0; i < outbounds.size(); ++i)
    {
        if (colors[i] == color::white)
        {
            visit(i);
        }
    }
}

tag_set inbound_tag_set(const edge_config& config)
{
    tag_set tags;
    for (const auto& inbound : config.inbound)
    {
        tags.insert(inbound.tag);
    }
    if (config.wireguard)
    {
        for (const auto& peer : config.wireguard->peers)
        {
            if (peer.egress_tag)
            {
                tags.insert(*peer.egress_tag);
            }
        }
    }
    return tags;
}

tag_set outbound_tag_set(const edge_config& config)
{
    tag_set tags;
    for (auto& tag : outbound_tags(config))
    {
        tags.insert(std::move(tag));
    }
    return tags;
}
} // namespace

bool is_proxy_protocol(std::string_view type) noexcept
{
    const auto caps = tau::edge::config::describe_service(type);
    return caps.dial && caps.accept && caps.stream && !caps.reverse_open;
}

bool has_proxy_egress(const edge_config& config)
{
    return config.outbound && std::ranges::any_of(*config.outbound, is_proxy_protocol, &outbound_config::type);
}

void check_proxy_inbound(std::vector<problem>& out, const std::string& path, const inbound_config& inbound)
{
    if (inbound.realm && (inbound.type != "hysteria2" || inbound.files || inbound.routes || inbound.target))
    {
        out.push_back({path + ".realm", "requires a dedicated hysteria2 listener"});
    }
    const bool proxy = contains(proxy_inbound_types, inbound.type);
    const bool server = contains(protocol_inbound_types, inbound.type);
    if (inbound.users && !proxy && !server)
    {
        out.push_back({path + ".users", "only available for mixed, socks, http, anytls, vless and hysteria2 inbounds"});
    }
    if (inbound.users && (proxy || server))
    {
        std::map<std::string_view, std::size_t> occurrences;
        if (server)
        {
            for (const auto& user : *inbound.users)
            {
                if (user.name)
                {
                    ++occurrences[*user.name];
                }
            }
        }
        for (std::size_t i = 0; i < inbound.users->size(); ++i)
        {
            const auto& user = (*inbound.users)[i];
            if (!user.max_sessions && !user.blocked && !user.account_id && !user.device_id
                && !user.uplink_bytes_per_second && !user.downlink_bytes_per_second && !user.expires_at)
            {
                continue;
            }
            const auto location = std::format("{}.users[{}]", path, i);
            if (user.expires_at && *user.expires_at <= 0)
            {
                out.push_back({location + ".expires_at", "must be positive Unix seconds, omit for no expiry"});
            }
            if (user.max_sessions == 0)
            {
                out.push_back({location + ".max_sessions", "must be positive, omit for unlimited sessions"});
            }
            if (user.account_id && user.account_id->empty())
            {
                out.push_back({location + ".account_id", "must not be empty"});
            }
            if (user.device_id && user.device_id->empty())
            {
                out.push_back({location + ".device_id", "must not be empty"});
            }
            else if (user.device_id && (!user.account_id || user.account_id->empty()))
            {
                out.push_back({location + ".device_id", "requires a nonempty account_id"});
            }
            if (user.uplink_bytes_per_second == 0)
            {
                out.push_back({location + ".uplink_bytes_per_second", "must be positive, omit for unlimited uplink"});
            }
            if (user.downlink_bytes_per_second == 0)
            {
                out.push_back(
                    {location + ".downlink_bytes_per_second", "must be positive, omit for unlimited downlink"}
                );
            }
            if (server && (!user.name || user.name->empty() || occurrences[*user.name] != 1))
            {
                out.push_back({location + ".name", "session policies require a unique, nonempty user name"});
            }
        }
    }
    if (inbound.users && proxy)
    {
        std::set<std::string_view> names;
        for (std::size_t i = 0; i < inbound.users->size(); ++i)
        {
            const auto& user = (*inbound.users)[i];
            const auto user_path = std::format("{}.users[{}]", path, i);
            const std::string_view username = user.username ? std::string_view(*user.username) : std::string_view();
            const std::string_view password = user.password ? std::string_view(*user.password) : std::string_view();
            if (username.empty() || username.size() > 255)
            {
                out.push_back({user_path + ".username", "must be 1-255 bytes"});
            }
            else if (!names.insert(username).second)
            {
                out.push_back({user_path + ".username", std::format("duplicate user {}", in_quotes(username))});
            }
            if (password.empty() || password.size() > 255)
            {
                out.push_back({user_path + ".password", "must be 1-255 bytes"});
            }
            for (auto [key, set] :
                 {std::pair{"name", user.name.has_value()},
                  std::pair{"uuid", user.uuid.has_value()},
                  std::pair{"flow", user.flow.has_value()}})
            {
                if (set)
                {
                    out.push_back(
                        {std::format("{}.{}", user_path, key), std::format("not used by {} inbounds", inbound.type)}
                    );
                }
            }
        }
    }
    if (inbound.udp && !contains(udp_inbound_types, inbound.type))
    {
        out.push_back({path + ".udp", "only available for socks and mixed inbounds"});
    }
    if (inbound.handshake_timeout)
    {
        if (!proxy && inbound.type != "anytls" && inbound.type != "vless")
        {
            out.push_back(
                {path + ".handshake_timeout", "only available for mixed, socks, http, anytls and vless inbounds"}
            );
        }
        check_duration(out, path + ".handshake_timeout", *inbound.handshake_timeout);
    }
    if (inbound.sniff_timeout && !is_publishing_inbound(inbound))
    {
        check_duration(out, path + ".sniff_timeout", *inbound.sniff_timeout);
    }
}

void check_outbounds(std::vector<problem>& out, const edge_config& config)
{
    if (!config.outbound)
    {
        return;
    }
    const auto& outbounds = *config.outbound;
    const auto tags = outbound_tag_set(config);
    for (std::size_t i = 0; i < outbounds.size(); ++i)
    {
        const auto& outbound = outbounds[i];
        const auto path = std::format("outbound[{}]", i);
        check_outbound_fields(out, path, outbound);
        if (is_proxy_protocol(outbound.type))
        {
            check_proxy_outbound(out, path, outbound, tags);
        }
        else if (outbound.type == "selector" || outbound.type == "urltest")
        {
            check_group_outbound(out, path, outbound, tags);
        }
    }
    check_outbound_cycles(out, outbounds);
}

void check_route(std::vector<problem>& out, const edge_config& config)
{
    if (!config.route)
    {
        return;
    }
    const auto& route = *config.route;
    const auto inbounds = inbound_tag_set(config);
    const auto outbounds = outbound_tag_set(config);
    const rule_context context{.inbounds = inbounds, .outbounds = outbounds};
    if (check_not_empty(out, "route.rules", route.rules))
    {
        for (std::size_t i = 0; i < route.rules->size(); ++i)
        {
            check_route_rule(out, std::format("route.rules[{}]", i), (*route.rules)[i], true, context);
        }
        try
        {
            (void)tau::edge::detail::route_tables(*route.rules);
        }
        catch (const std::invalid_argument& error)
        {
            out.push_back({"route.rules", error.what()});
        }
    }
    if (route.final && !outbounds.contains(*route.final))
    {
        out.push_back({"route.final", std::format("unknown outbound {}", in_quotes(*route.final))});
    }
    if (route.sniff_timeout)
    {
        check_duration(out, "route.sniff_timeout", *route.sniff_timeout);
    }
    check_known(out, "route.resolve_strategy", route.resolve_strategy, resolve_strategies, "strategy");
}

void check_dns(std::vector<problem>& out, const edge_config& config)
{
    if (!config.dns)
    {
        return;
    }
    const auto& dns = *config.dns;
    const auto inbounds = inbound_tag_set(config);
    const auto outbounds = outbound_tag_set(config);
    tag_set servers;
    std::map<std::string_view, std::size_t> server_index;
    const std::vector<dns_server_config> none;
    const auto& list = dns.servers ? *dns.servers : none;
    check_not_empty(out, "dns.servers", dns.servers);
    for (std::size_t i = 0; i < list.size(); ++i)
    {
        if (list[i].tag.empty())
        {
            out.push_back({std::format("dns.servers[{}].tag", i), "required"});
        }
        else if (!servers.insert(list[i].tag).second)
        {
            out.push_back(
                {std::format("dns.servers[{}].tag", i), std::format("duplicate tag {}", in_quotes(list[i].tag))}
            );
        }
        server_index.emplace(list[i].tag, i);
    }
    for (std::size_t i = 0; i < list.size(); ++i)
    {
        const auto& server = list[i];
        const auto path = std::format("dns.servers[{}]", i);
        auto address = parse_dns_address(server.address);
        if (!address)
        {
            out.push_back({path + ".address", address.error()});
        }
        else if (address->is_domain && !server.address_resolver && !server.bootstrap)
        {
            out.push_back(
                {path + ".bootstrap",
                 std::format(
                     "required: the address names a domain ({}); give its numeric addresses (or address_resolver)",
                     address->host
                 )}
            );
        }
        else if (address && !address->is_domain && server.bootstrap)
        {
            out.push_back({path + ".bootstrap", "only used when the address names a domain"});
        }
        if (server.bootstrap)
        {
            check_strings(
                out,
                path + ".bootstrap",
                server.bootstrap,
                [](const std::string& value) -> std::optional<std::string>
                {
                    if (pace::net::ip_address::parse(value))
                    {
                        return std::nullopt;
                    }
                    return std::format("\"{}\" is not an IP address", value);
                }
            );
        }
        if (server.address_resolver)
        {
            if (*server.address_resolver == server.tag)
            {
                out.push_back({path + ".address_resolver", "a server cannot resolve its own address"});
            }
            else if (!servers.contains(*server.address_resolver))
            {
                out.push_back(
                    {path + ".address_resolver",
                     std::format("unknown DNS server {}", in_quotes(*server.address_resolver))}
                );
            }
        }
        if (server.detour && !outbounds.contains(*server.detour))
        {
            out.push_back({path + ".detour", std::format("unknown outbound {}", in_quotes(*server.detour))});
        }
        else if (server.detour && address)
        {
            if (address->scheme == dns_scheme::local || address->scheme == dns_scheme::h3)
            {
                out.push_back({path + ".detour", "detours require UDP, TCP, TLS, HTTPS over HTTP/2 or QUIC"});
            }
            else if (address->is_domain && server.address_resolver && !server.bootstrap)
            {
                out.push_back({path + ".bootstrap", "a detoured DNS server needs numeric bootstrap addresses"});
            }
        }
        check_known(out, path + ".strategy", server.strategy, strategies, "strategy");
    }
    // address_resolver chains: each server has at most one, so a cycle is a walk that comes back.
    std::set<std::size_t> reported;
    for (std::size_t i = 0; i < list.size(); ++i)
    {
        std::vector<std::size_t> walk{i};
        std::size_t current = i;
        while (list[current].address_resolver)
        {
            const auto next = server_index.find(*list[current].address_resolver);
            if (next == server_index.end() || next->second == current)
            {
                break;
            }
            current = next->second;
            if (const auto seen = std::ranges::find(walk, current); seen != walk.end())
            {
                if (seen == walk.begin() && !reported.contains(i))
                {
                    std::string cycle;
                    for (auto at : walk)
                    {
                        reported.insert(at);
                        cycle += list[at].tag + " -> ";
                    }
                    cycle += list[i].tag;
                    out.push_back(
                        {std::format("dns.servers[{}].address_resolver", i),
                         std::format("address resolvers form a cycle: {}", cycle)}
                    );
                }
                break;
            }
            walk.push_back(current);
        }
    }

    if (check_not_empty(out, "dns.rules", dns.rules))
    {
        for (std::size_t i = 0; i < dns.rules->size(); ++i)
        {
            const auto& rule = (*dns.rules)[i];
            const auto path = std::format("dns.rules[{}]", i);
            check_strings(out, path + ".inbound", rule.inbound, tag_in(inbounds, "inbound"));
            const bool domains = check_domain_conditions(out, path, rule);
            if (!domains && !rule.inbound)
            {
                out.push_back({path, "a rule needs at least one condition (use dns.final for everything else)"});
            }
            const std::string_view action = rule.action ? std::string_view(*rule.action) : "route";
            check_known(out, path + ".action", rule.action, dns_actions, "action");
            if (action == "route")
            {
                if (!rule.server)
                {
                    out.push_back({path + ".server", "required for action = \"route\""});
                }
                else if (!servers.contains(*rule.server))
                {
                    out.push_back({path + ".server", std::format("unknown DNS server {}", in_quotes(*rule.server))});
                }
            }
            else if (rule.server)
            {
                out.push_back({path + ".server", std::format("not used with action = \"{}\"", action)});
            }
        }
    }
    if (dns.final && !servers.contains(*dns.final))
    {
        out.push_back({"dns.final", std::format("unknown DNS server {}", in_quotes(*dns.final))});
    }
    check_known(out, "dns.strategy", dns.strategy, strategies, "strategy");
    if (dns.cache && dns.cache->enabled && dns.cache->size == 0)
    {
        out.push_back({"dns.cache.size", "must be positive"});
    }
}
} // namespace tau::edge::config::detail
