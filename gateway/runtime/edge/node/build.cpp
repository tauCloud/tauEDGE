#include <format>
#include <stdexcept>
#include <utility>

#include <edge/core/version.hpp>
#include <edge/node/build.hpp>

namespace tau::edge::node
{
namespace
{
std::vector<std::string> list_or_empty(const std::optional<std::vector<std::string>>& list)
{
    return list.value_or(std::vector<std::string>{});
}

edge::network parse_network(const std::string& text)
{
    if (text == "tcp")
    {
        return edge::network::tcp;
    }
    if (text == "udp")
    {
        return edge::network::udp;
    }
    throw std::invalid_argument(std::format("unknown network \"{}\"", text));
}

#ifdef TAU_GATEWAY_TIDE
target make_target(const config::outbound_config& outbound)
{
    if (!outbound.server)
    {
        throw std::invalid_argument(std::format("outbound \"{}\": server is required", outbound.tag));
    }
    auto server = config::parse_server(*outbound.server, outbound.server_port);
    if (!server)
    {
        throw std::invalid_argument(std::format("outbound \"{}\": {}", outbound.tag, server.error()));
    }
    return target{.host = std::move(server->host), .port = server->port};
}

#endif

std::optional<query_strategy> strategy_of(const std::optional<std::string>& text)
{
    if (!text)
    {
        return std::nullopt;
    }
    auto strategy = parse_query_strategy(*text);
    if (!strategy)
    {
        throw std::invalid_argument(std::format("unknown strategy \"{}\"", *text));
    }
    return strategy;
}
} // namespace

bool is_protocol_inbound(const config::inbound_config& inbound) noexcept
{
    return inbound.type == "anytls" || inbound.type == "vless" || inbound.type == "hysteria2";
}

bool is_listener_inbound(const config::inbound_config& inbound) noexcept
{
    return config::is_gateway_inbound(inbound) || is_proxy_inbound(inbound) || is_protocol_inbound(inbound);
}

bool is_proxy_inbound(const config::inbound_config& inbound) noexcept
{
    return inbound.type == "mixed" || inbound.type == "socks" || inbound.type == "http";
}

std::chrono::milliseconds duration_or(const std::optional<std::string>& text, std::chrono::milliseconds fallback)
{
    if (!text)
    {
        return fallback;
    }
    const auto parsed = config::parse_duration(*text);
    if (!parsed)
    {
        throw std::invalid_argument(std::format("invalid duration \"{}\"", *text));
    }
    return *parsed;
}

// NOLINTNEXTLINE(misc-no-recursion): logical rules nest; glaze bounds the depth of what it reads.
route::rule_condition make_rule_condition(const config::route_rule_config& rule)
{
    route::rule_condition condition;
    condition.invert = rule.invert.value_or(false);
    const std::string_view type = rule.type ? std::string_view(*rule.type) : "default";
    if (type == "logical")
    {
        const std::string_view mode = rule.mode ? std::string_view(*rule.mode) : "";
        if (mode == "and")
        {
            condition.logical = route::logical_mode::all;
        }
        else if (mode == "or")
        {
            condition.logical = route::logical_mode::any;
        }
        else
        {
            throw std::invalid_argument(std::format("unknown logical mode \"{}\"", mode));
        }
        for (const auto& nested : rule.rules.value_or(std::vector<config::route_rule_config>{}))
        {
            condition.rules.push_back(make_rule_condition(nested));
        }
        return condition;
    }
    if (type != "default")
    {
        throw std::invalid_argument(std::format("unknown rule type \"{}\"", type));
    }
    condition.inbound = list_or_empty(rule.inbound);
    for (const auto& network : list_or_empty(rule.network))
    {
        condition.network.push_back(parse_network(network));
    }
    condition.domain = list_or_empty(rule.domain);
    condition.domain_suffix = list_or_empty(rule.domain_suffix);
    condition.domain_keyword = list_or_empty(rule.domain_keyword);
    condition.domain_regex = list_or_empty(rule.domain_regex);
    condition.ip_cidr = list_or_empty(rule.ip_cidr);
    condition.ip_is_private = rule.ip_is_private.value_or(false);
    condition.source_ip_cidr = list_or_empty(rule.source_ip_cidr);
    condition.port = rule.port.value_or(std::vector<std::uint16_t>{});
    condition.port_range = list_or_empty(rule.port_range);
    condition.source_port = rule.source_port.value_or(std::vector<std::uint16_t>{});
    condition.source_port_range = list_or_empty(rule.source_port_range);
    condition.user = list_or_empty(rule.user);
    condition.account_id = list_or_empty(rule.account_id);
    condition.device_id = list_or_empty(rule.device_id);
    condition.protocol = list_or_empty(rule.protocol);
    return condition;
}

route::route_rule make_route_rule(const config::route_rule_config& rule)
{
    route::route_rule result{.condition = make_rule_condition(rule), .table = rule.table, .lookup = rule.lookup};
    if (rule.lookup)
    {
        if (rule.action || rule.outbound)
        {
            throw std::invalid_argument("lookup cannot be combined with action or outbound");
        }
        return result;
    }
    const std::string_view action = rule.action ? std::string_view(*rule.action) : "route";
    if (action == "route")
    {
        result.action.type = route::action_type::route;
        result.action.outbound = rule.outbound.value_or("");
    }
    else if (action == "reject")
    {
        result.action.type = route::action_type::reject;
    }
    else if (action == "hijack-dns")
    {
        result.action.type = route::action_type::hijack_dns;
    }
    else
    {
        throw std::invalid_argument(std::format("unknown action \"{}\"", action));
    }
    return result;
}

route::sniff_options make_sniff_options(const config::edge_config& config, const config::inbound_config* inbound)
{
    const config::route_config defaults = config.route.value_or(config::route_config{});
    const auto pick_bool = [&](const std::optional<bool>& own, const std::optional<bool>& shared)
    { return own ? *own : shared.value_or(false); };
    const auto& timeout = inbound && inbound->sniff_timeout ? inbound->sniff_timeout : defaults.sniff_timeout;
    return route::sniff_options{
        .enabled = pick_bool(inbound ? inbound->sniff : std::nullopt, defaults.sniff),
        .timeout = duration_or(timeout, std::chrono::milliseconds(300)),
        .override_destination = pick_bool(
            inbound ? inbound->sniff_override_destination : std::nullopt,
            defaults.sniff_override_destination
        ),
    };
}

route::router_options make_router_options(const config::edge_config& config)
{
    route::router_options options;
    const config::route_config route = config.route.value_or(config::route_config{});
    for (const auto& rule : route.rules.value_or(std::vector<config::route_rule_config>{}))
    {
        options.rules.push_back(make_route_rule(rule));
    }
    if (route.final)
    {
        options.final_outbound = *route.final;
    }
    else
    {
        options.final_outbound = config::outbound_tags(config).front();
    }
    options.sniff = make_sniff_options(config, nullptr);
    for (const auto& inbound : config.inbound)
    {
        options.inbound_sniff.emplace(
            inbound.tag,
            config::is_publishing_inbound(inbound) ? route::sniff_options{} : make_sniff_options(config, &inbound)
        );
    }
    if (route.resolve_strategy && *route.resolve_strategy != "never")
    {
        options.resolve_destination = true;
        options.resolve_strategy = strategy_of(route.resolve_strategy);
    }
    return options;
}

route::dns_rule make_dns_rule(const config::dns_rule_config& rule)
{
    route::dns_rule result;
    result.condition.inbound = list_or_empty(rule.inbound);
    result.condition.domain = list_or_empty(rule.domain);
    result.condition.domain_suffix = list_or_empty(rule.domain_suffix);
    result.condition.domain_keyword = list_or_empty(rule.domain_keyword);
    result.condition.domain_regex = list_or_empty(rule.domain_regex);
    result.condition.invert = rule.invert.value_or(false);
    const std::string_view action = rule.action ? std::string_view(*rule.action) : "route";
    if (action == "reject")
    {
        result.reject = true;
    }
    else if (action == "route")
    {
        result.server = rule.server.value_or("");
    }
    else
    {
        throw std::invalid_argument(std::format("unknown action \"{}\"", action));
    }
    return result;
}

route::dns_server make_dns_server(
    const config::dns_server_config& server,
    const std::function<outbound*(std::string_view)>& detour
)
{
    route::dns_server result{
        .tag = server.tag,
        .address = server.address,
        .strategy = strategy_of(server.strategy),
        .bootstrap = list_or_empty(server.bootstrap),
    };
    if (server.detour)
    {
        result.detour = detour(*server.detour);
        if (!result.detour)
        {
            throw std::invalid_argument(std::format("unknown outbound \"{}\"", *server.detour));
        }
    }
    return result;
}

std::optional<route::dns_client_options> make_dns_options(
    const config::edge_config& config,
    const std::function<outbound*(std::string_view)>& detour,
    outbound* default_detour
)
{
    if (!config.dns || !config.dns->servers || config.dns->servers->empty())
    {
        return std::nullopt;
    }
    const auto& dns = *config.dns;
    route::dns_client_options options;
    for (const auto& server : *dns.servers)
    {
        options.servers.push_back(make_dns_server(server, detour));
    }
    for (const auto& rule : dns.rules.value_or(std::vector<config::dns_rule_config>{}))
    {
        options.rules.push_back(make_dns_rule(rule));
    }
    options.final_server = dns.final.value_or("");
    options.strategy = strategy_of(dns.strategy).value_or(query_strategy::prefer_ipv4);
    options.default_detour = default_detour;
    const config::dns_cache_config cache = dns.cache.value_or(config::dns_cache_config{});
    options.disable_cache = !cache.enabled;
    options.cache_capacity = cache.size;
    return options;
}

#ifdef TAU_GATEWAY_TIDE
outbound_tls_options make_outbound_tls(const config::outbound_config& outbound)
{
    outbound_tls_options options;
    if (outbound.tls)
    {
        const auto& tls = *outbound.tls;
        options.enabled = tls.enabled.value_or(false);
        options.server_name = tls.server_name.value_or("");
        options.insecure = tls.insecure.value_or(false);
        options.alpn = tls.alpn.value_or(std::vector<std::string>{});
        options.certificate_path = tls.certificate_path.value_or("");
        options.certificate_pem = tls.certificate.value_or("");
    }
    return options;
}

hysteria2_options make_hysteria2_options(const config::outbound_config& outbound)
{
    hysteria2_options options;
    options.server = make_target(outbound);
    options.password = outbound.password.value_or("");
    options.tls = make_outbound_tls(outbound);
    options.tls.enabled = true;
    options.up = std::uint64_t{outbound.up_mbps.value_or(0)} * 125000;
    options.down = std::uint64_t{outbound.down_mbps.value_or(0)} * 125000;
    options.connections = outbound.quic_connections.value_or(4);
    options.use_cubic = outbound.congestion_control.value_or("cubic") == "cubic";
    options.connect_timeout = duration_or(outbound.connect_timeout, options.connect_timeout);
    return options;
}

vless_options make_vless_options(const config::outbound_config& outbound)
{
    vless_options options;
    options.server = make_target(outbound);
    options.id = tau::proxy::uuid::parse(outbound.uuid.value()).value();
    options.flow = outbound.flow.value_or("");
    if (outbound.tls && outbound.tls->reality)
    {
        const auto& auth = *outbound.tls->reality;
        options.reality = tau::proxy::reality::client_options{
            tau::proxy::reality::parse_key(auth.public_key.value()).value(),
            tau::proxy::reality::parse_short_id(auth.short_id.value_or("")).value()
        };
    }
    options.tls = make_outbound_tls(outbound);
    options.tls.enabled = true;
    options.connect_timeout = duration_or(outbound.connect_timeout, options.connect_timeout);
    return options;
}

anytls_options make_anytls_options(const config::outbound_config& outbound)
{
    anytls_options options;
    options.server = make_target(outbound);
    options.password = outbound.password.value_or("");
    options.tls = make_outbound_tls(outbound);
    options.tls.enabled = true;
    options.idle_session_check_interval =
        duration_or(outbound.idle_session_check_interval, options.idle_session_check_interval);
    options.idle_session_timeout = duration_or(outbound.idle_session_timeout, options.idle_session_timeout);
    options.min_idle_sessions = outbound.min_idle_session.value_or(0);
    options.client_name = std::format("{}/{}", product, version);
    options.connect_timeout = duration_or(outbound.connect_timeout, options.connect_timeout);
    return options;
}
#endif

urltest_options make_urltest_options(const config::outbound_config& outbound)
{
    urltest_options options;
    if (outbound.url)
    {
        options.url = *outbound.url;
    }
    options.interval = duration_or(outbound.interval, options.interval);
    if (outbound.tolerance)
    {
        options.tolerance = std::chrono::milliseconds(*outbound.tolerance);
    }
    return options;
}

std::vector<std::string> outbound_uses(const config::outbound_config& outbound)
{
    std::vector<std::string> uses;
    const bool reaches_server = outbound.type == "socks" || outbound.type == "http" || outbound.type == "anytls"
                                || outbound.type == "vless" || outbound.type == "hysteria2";
    if (reaches_server && outbound.detour)
    {
        uses.push_back(*outbound.detour);
    }
    if ((outbound.type == "selector" || outbound.type == "urltest") && outbound.outbounds)
    {
        uses.insert(uses.end(), outbound.outbounds->begin(), outbound.outbounds->end());
    }
    return uses;
}
} // namespace tau::edge::node
