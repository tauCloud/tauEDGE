#include <algorithm>
#include <exception>
#include <format>
#include <stdexcept>
#include <utility>
#include <vector>

#include <edge/core/detail/session_text.hpp>
#include <edge/core/log.hpp>
#include <edge/core/outbound/block.hpp>
#include <edge/core/outbound/selector.hpp>
#include <edge/core/outbound/urltest.hpp>
#include <edge/core/outbound/vpn.hpp>
#include <edge/node/build.hpp>
#include <edge/node/pipeline.hpp>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <iphlpapi.h>
#include <windows.h>

#include <netioapi.h>
#include <ws2ipdef.h>
#else
#include <net/if.h>
#endif

namespace tau::edge::node
{
/// One debug line per session, so a node's log shows what entered it (the end-to-end tests rely on it).
class pipeline::session_logger final : public session_handler
{
public:
    explicit session_logger(session_handler& inner)
        : inner_(inner)
    {
    }

    pace::task<void> handle_stream(session_meta session, std::unique_ptr<stream> client) override
    {
        log_session(session);
        return inner_.handle_stream(std::move(session), std::move(client));
    }

    pace::task<void> handle_datagram(session_meta session, std::unique_ptr<datagram_session> client) override
    {
        log_session(session);
        return inner_.handle_datagram(std::move(session), std::move(client));
    }

private:
    static void log_session(const session_meta& session)
    {
        log::debug(
            "[{}] {} {} {} -> {}",
            session.id,
            session.inbound_tag,
            detail::network_name(session.transport),
            detail::format_target(session.source),
            detail::format_target(session.destination)
        );
    }

    session_handler& inner_;
};

/// Problems collected while building for check_pipeline(); without it the first one throws.
struct pipeline::problems
{
    std::vector<config::problem> list;
};

namespace
{
/// Runs `work`. An exception becomes a problem at `path` when collecting, else std::invalid_argument
/// "<path>: <reason>". Returns whether `work` succeeded.
template <class Work>
bool attempt(std::vector<config::problem>* found, const std::string& path, Work&& work)
{
    try
    {
        std::forward<Work>(work)();
        return true;
    }
    catch (const std::exception& error)
    {
        if (found)
        {
            found->push_back({path, error.what()});
            return false;
        }
        throw std::invalid_argument(
            path.empty() ? std::string(error.what()) : std::format("{}: {}", path, error.what())
        );
    }
}

/// Every protocol named by a rule's `protocol`, nested rules included, with its path.
// NOLINTNEXTLINE(misc-no-recursion): logical rules nest; glaze bounds the depth of what it reads.
void collect_protocols(
    const config::route_rule_config& rule,
    const std::string& path,
    std::vector<std::pair<std::string, std::string>>& out
)
{
    if (rule.protocol)
    {
        for (std::size_t i = 0; i < rule.protocol->size(); ++i)
        {
            out.emplace_back(std::format("{}.protocol[{}]", path, i), (*rule.protocol)[i]);
        }
    }
    if (rule.rules)
    {
        for (std::size_t i = 0; i < rule.rules->size(); ++i)
        {
            collect_protocols((*rule.rules)[i], std::format("{}.rules[{}]", path, i), out);
        }
    }
}

bool has_dns_servers(const config::edge_config& config)
{
    return config.dns && config.dns->servers && !config.dns->servers->empty();
}

#ifndef TAUEDGE_GATEWAY_ONLY
/// A handler for servers that are only constructed to check their options.
class refusing_handler final : public tau::proxy::server_handler
{
public:
    pace::task<void> handle_stream(
        std::unique_ptr<tau::proxy::stream> client,
        tau::proxy::destination,
        std::string
    ) override
    {
        client->close();
        co_return;
    }

    pace::task<void> handle_datagram(std::unique_ptr<tau::proxy::datagram_session> session, std::string) override
    {
        session->close();
        co_return;
    }
};

/// Maps a protocol server's configuration and constructs its tau_proxy server without binding anything, so that
/// unreadable files, invalid certificates and keys surface as problems.
void probe_protocol_inbound(const config::inbound_config& inbound)
{
    refusing_handler handler;
    if (inbound.type == "anytls")
    {
        auto options = make_anytls_inbound_options(inbound);
        const tau::proxy::anytls::server probe(std::move(options.server), handler);
    }
    else if (inbound.type == "vless")
    {
        auto options = make_vless_inbound_options(inbound);
        if (options.reality)
        {
            const tau::proxy::reality::server probe(std::move(*options.reality));
        }
    }
    else if (inbound.type == "hysteria2")
    {
        auto options = make_hysteria2_inbound_options(inbound);
        const tau::proxy::hysteria2::server probe(std::move(options.server), handler);
    }
}
#endif
} // namespace

std::optional<std::size_t> find_tun_inbound(const config::edge_config& config) noexcept
{
    for (std::size_t i = 0; i < config.inbound.size(); ++i)
    {
        if (config.inbound[i].type == "tun")
        {
            return i;
        }
    }
    return std::nullopt;
}

config::outbound_config primary_direct(const config::edge_config& config)
{
    if (config.outbound)
    {
        for (const auto& outbound : *config.outbound)
        {
            if (outbound.type == "direct")
            {
                return outbound;
            }
        }
    }
    config::outbound_config direct;
    direct.tag = config::implicit_outbound_tag;
    direct.type = "direct";
    return direct;
}

direct_settings make_direct_settings(
    const config::edge_config& config,
    const config::outbound_config& outbound,
    bool system_vpn
)
{
    if (outbound.type != "direct")
    {
        throw std::invalid_argument(
            std::format("outbound \"{}\": unsupported type \"{}\"", outbound.tag, outbound.type)
        );
    }
    direct_settings settings;
    if (!outbound.tag.empty())
    {
        settings.tag = outbound.tag;
    }
    if (outbound.connect_timeout)
    {
        const auto timeout = config::parse_duration(*outbound.connect_timeout);
        if (!timeout || timeout->count() <= 0)
        {
            throw std::invalid_argument(
                std::format("outbound \"{}\": invalid connect_timeout \"{}\"", settings.tag, *outbound.connect_timeout)
            );
        }
        settings.options.connect_timeout = *timeout;
    }

    const auto tun_index = find_tun_inbound(config);
    const config::inbound_config* tun = tun_index ? &config.inbound[*tun_index] : nullptr;
    bool policy_mark = false;
    if (outbound.routing_mark)
    {
        settings.options.egress.mark = *outbound.routing_mark;
    }
    else if (tun && tun->policy_routing && !system_vpn)
    {
        settings.options.egress.mark = tun->policy_routing->fwmark;
        policy_mark = true;
    }

    const auto bind = outbound.bind_interface.value_or("");
    if (bind == "none")
    {
        settings.egress = egress_mode::none;
    }
    else if (bind == "auto" || bind.empty())
    {
        // The system's VPN framework (Android protect(), iOS Network Extension) keeps the node's sockets out of the
        // tunnel itself, and default_interface() is not available there.
        const bool wanted = !system_vpn && (bind == "auto" || (tun && !policy_mark));
        settings.egress = wanted ? egress_mode::follow_default : egress_mode::none;
    }
    else
    {
        settings.egress = egress_mode::fixed;
        settings.interface_name = bind;
    }
    return settings;
}

std::optional<unsigned> find_interface_index(const std::string& name)
{
    unsigned index = 0;
#ifdef _WIN32
    const int length = ::MultiByteToWideChar(CP_UTF8, 0, name.c_str(), -1, nullptr, 0);
    if (length > 0)
    {
        std::wstring wide(static_cast<std::size_t>(length), L'\0');
        ::MultiByteToWideChar(CP_UTF8, 0, name.c_str(), -1, wide.data(), length);
        NET_LUID luid{};
        NET_IFINDEX found = 0;
        if (::ConvertInterfaceAliasToLuid(wide.c_str(), &luid) == NO_ERROR
            && ::ConvertInterfaceLuidToIndex(&luid, &found) == NO_ERROR)
        {
            index = found;
        }
    }
    if (index == 0)
    {
        index = ::if_nametoindex(name.c_str());
    }
#else
    index = ::if_nametoindex(name.c_str());
#endif
    if (index == 0)
    {
        return std::nullopt;
    }
    return index;
}

pipeline::pipeline(std::shared_ptr<const config::edge_config> config, pipeline_options options)
    : pipeline(std::move(config), std::move(options), nullptr)
{
}

pipeline::pipeline(std::shared_ptr<const config::edge_config> config, pipeline_options options, problems* found)
    : config_(std::move(config))
    , options_(std::move(options))
{
    if (!config_)
    {
        throw std::invalid_argument("pipeline: no configuration");
    }
    build(found);
    options_.previous = nullptr; // only read while building
}

pipeline::~pipeline() = default;

void pipeline::build(problems* found)
{
    auto* list = found ? &found->list : nullptr;
    const auto& config = *config_;
    const auto primary = primary_direct(config);

    // ---- outbounds, in dependency order ------------------------------------------------------------------------
    const std::vector<config::outbound_config> implicit{primary};
    const auto& outbounds = config.outbound && !config.outbound->empty() ? *config.outbound : implicit;
    const bool primary_listed =
        std::ranges::any_of(outbounds, [](const config::outbound_config& entry) { return entry.type == "direct"; });
    const auto path_of = [&](std::size_t index)
    { return config.outbound && !config.outbound->empty() ? std::format("outbound[{}]", index) : std::string(); };

    const auto make_direct = [&](const config::outbound_config& entry,
                                 bool primary_candidate = true) -> std::unique_ptr<direct_outbound>
    {
        auto settings = make_direct_settings(config, entry, options_.system_vpn);
        settings.options.egress.protect = options_.protect;
        if (settings.egress == egress_mode::fixed)
        {
            const auto index = find_interface_index(settings.interface_name);
            if (!index && options_.require_interfaces)
            {
                throw std::invalid_argument(
                    std::format("no interface named \"{}\" (bind_interface)", settings.interface_name)
                );
            }
            settings.options.egress.interface_index = index;
        }
        auto options = settings.options;
        if (settings.egress == egress_mode::follow_default)
        {
            options.egress.interface_index = options_.default_interface;
        }
        auto made = std::make_unique<direct_outbound>(settings.tag, std::move(options));
        direct_entry entry_info{.outbound = made.get(), .settings = std::move(settings)};
        if (primary_candidate && entry.tag == primary.tag)
        {
            directs_.insert(directs_.begin(), std::move(entry_info));
        }
        else
        {
            directs_.push_back(std::move(entry_info));
        }
        return made;
    };

    // Checking: when the primary direct outbound cannot be built, a default one stands in for the others to use.
    const auto fallback_direct = [&]
    {
        if (directs_.empty())
        {
            implicit_direct_ = std::make_unique<direct_outbound>(primary.tag);
            directs_.push_back({.outbound = implicit_direct_.get(), .settings = {}});
        }
    };
    if (!primary_listed)
    {
        attempt(list, "", [&] { implicit_direct_ = make_direct(primary); });
        fallback_direct();
    }

    std::vector<outbound_dependencies> dependencies;
    for (const auto& entry : outbounds)
    {
        auto uses = outbound_uses(entry);
        // Proxies without a detour dial through the primary direct outbound: build it first.
        const bool dials = entry.type == "socks" || entry.type == "http" || entry.type == "anytls"
                           || entry.type == "vless" || (entry.type == "hysteria2" && options_.protect);
        if (dials && !entry.detour && primary_listed)
        {
            uses.push_back(primary.tag);
        }
        dependencies.push_back({.tag = entry.tag, .uses = std::move(uses)});
    }
    std::vector<std::size_t> order;
    if (!attempt(list, "outbound", [&] { order = build_order(dependencies); }))
    {
        return; // validate() reports duplicate tags and cycles
    }

    const auto member_list = [&](const config::outbound_config& entry)
    {
        std::vector<outbound*> members;
        for (const auto& tag : entry.outbounds.value_or(std::vector<std::string>{}))
        {
            members.push_back(&outbounds_.at(tag));
        }
        return members;
    };
#ifndef TAUEDGE_GATEWAY_ONLY
    const auto detour_of = [&](const config::outbound_config& entry) -> outbound*
    {
        if (entry.detour)
        {
            return &outbounds_.at(*entry.detour);
        }
        if (!entry.bind_interface && !entry.routing_mark)
        {
            return &direct();
        }
        // A per-proxy binding must not change the primary outbound shared by DNS and other proxies.
        auto dialer = primary;
        dialer.tag = entry.tag;
        if (entry.bind_interface)
        {
            dialer.bind_interface = entry.bind_interface;
        }
        if (entry.routing_mark)
        {
            dialer.routing_mark = entry.routing_mark;
        }
        proxy_directs_.push_back(make_direct(dialer, false));
        return proxy_directs_.back().get();
    };

#endif
    for (const auto index : order)
    {
        const auto& entry = outbounds[index];
        const bool built = attempt(
            list,
            path_of(index),
            [&]
            {
                if (entry.type == "direct")
                {
                    outbounds_.add(make_direct(entry));
                }
                else if (entry.type == "block")
                {
                    outbounds_.emplace<block_outbound>(entry.tag);
                }
#ifndef TAUEDGE_GATEWAY_ONLY
                else if (entry.type == "wireguard" || entry.type == "ipsec")
                {
                    auto options = vpn_options(entry.type, entry.bind_interface.value_or(""), !list);
                    if (entry.connect_timeout)
                    {
                        options.connect_timeout = config::parse_duration(*entry.connect_timeout).value();
                    }
                    options.egress.mark = entry.routing_mark;
                    outbounds_.emplace<direct_outbound>(entry.tag, std::move(options));
                }
                else if (entry.type == "socks")
                {
                    outbounds_.emplace<socks_outbound>(entry.tag, make_socks_options(entry), detour_of(entry));
                }
                else if (entry.type == "http")
                {
                    outbounds_.emplace<http_outbound>(entry.tag, make_http_options(entry), detour_of(entry));
                }
                else if (entry.type == "anytls")
                {
                    auto& client =
                        outbounds_.emplace<anytls_outbound>(entry.tag, make_anytls_options(entry), detour_of(entry));
                    retire_clients_.emplace_back([&client] { return client.try_retire(); });
                }
                else if (entry.type == "vless")
                {
                    outbounds_.emplace<vless_outbound>(entry.tag, make_vless_options(entry), detour_of(entry));
                }
                else if (entry.type == "hysteria2")
                {
                    // Without a detour Hysteria 2 keeps its own UDP socket (port hopping, path MTU). Where sockets
                    // must be protected from the system's VPN (Android), that socket would not be: its QUIC then
                    // goes through the direct outbound. Port hopping cannot use that path.
                    outbound* detour = entry.detour ? &outbounds_.at(*entry.detour) : nullptr;
                    if (!detour && options_.protect)
                    {
                        if (entry.server_ports)
                        {
                            throw std::invalid_argument("server_ports needs a socket that cannot be protected");
                        }
                        detour = &direct();
                    }
                    auto& client =
                        outbounds_.emplace<hysteria2_outbound>(entry.tag, make_hysteria2_options(entry), detour);
                    retire_clients_.emplace_back([&client] { return client.try_retire(); });
                }
#endif
                else if (entry.type == "selector")
                {
                    auto& made = outbounds_.emplace<selector_outbound>(
                        entry.tag,
                        member_list(entry),
                        entry.default_.value_or("")
                    );
                    // The previous generation's choice survives when the selector itself did not change.
                    if (const auto* previous = options_.previous)
                    {
                        const auto& before = previous->configuration().outbound;
                        const bool same = before
                                          && std::ranges::any_of(
                                              *before,
                                              [&](const config::outbound_config& old) { return old == entry; }
                                          );
                        auto* old = dynamic_cast<selector_outbound*>(previous->outbounds_.find(entry.tag));
                        if (same && old)
                        {
                            made.select(old->selected_tag());
                        }
                    }
                }
                else if (entry.type == "urltest")
                {
                    auto& group = outbounds_.emplace<urltest_outbound>(
                        entry.tag,
                        member_list(entry),
                        make_urltest_options(entry)
                    );
                    probes_.push_back(&group);
                }
                else
                {
                    throw std::invalid_argument(std::format("unsupported outbound type \"{}\"", entry.type));
                }
            }
        );
        if (!built)
        {
            // Checking: a stand-in keeps the outbounds that reference this one buildable.
            if (entry.type == "direct" && entry.tag == primary.tag)
            {
                fallback_direct();
            }
            if (!outbounds_.find(entry.tag))
            {
                outbounds_.emplace<block_outbound>(entry.tag);
            }
        }
    }

    // ---- DNS ---------------------------------------------------------------------------------------------------
    const auto lookup = [this](std::string_view tag) -> outbound* { return outbounds_.find(tag); };
    if (has_dns_servers(config))
    {
        const auto& dns = *config.dns;
        bool parts_ok = true;
        if (list)
        {
            // Locate what the client would reject: each server alone, each rule's condition.
            for (std::size_t i = 0; i < dns.servers->size(); ++i)
            {
                parts_ok &= attempt(
                    list,
                    std::format("dns.servers[{}]", i),
                    [&]
                    {
                        route::dns_client_options single;
                        single.servers.push_back(make_dns_server((*dns.servers)[i], lookup));
                        single.default_detour = &direct();
                        route::dns_client probe(std::move(single));
                    }
                );
            }
            const auto rules = dns.rules.value_or(std::vector<config::dns_rule_config>{});
            for (std::size_t i = 0; i < rules.size(); ++i)
            {
                parts_ok &= attempt(
                    list,
                    std::format("dns.rules[{}]", i),
                    [&] { route::rule_matcher probe(make_dns_rule(rules[i]).condition); }
                );
            }
        }
        if (parts_ok)
        {
            attempt(
                list,
                "dns",
                [&]
                {
                    auto options = make_dns_options(config, lookup, &direct());
                    if (options_.protect)
                    {
                        // On a VPN platform every socket must pass through the protection callback.
                        // Plain queries already use the default direct outbound.
                        for (auto& server : options->servers)
                        {
                            if (!server.detour)
                            {
                                server.detour = &direct();
                            }
                        }
                    }
                    dns_ = std::make_unique<route::dns_client>(std::move(*options));
                }
            );
        }
        for (auto& entry : directs_)
        {
            entry.outbound->set_name_resolver(dns_.get());
        }
#ifndef TAUEDGE_GATEWAY_ONLY
        for (auto* entry : outbounds_.all())
        {
            if (auto* vpn = dynamic_cast<direct_outbound*>(entry); vpn && vpn->options().require_configured_dns)
            {
                vpn->set_name_resolver(dns_.get());
            }
            if (auto* hysteria2 = dynamic_cast<hysteria2_outbound*>(entry))
            {
                hysteria2->set_name_resolver(dns_.get());
            }
        }
#endif
    }

    // ---- the TUN inbound's dns_hijack upstreams ----------------------------------------------------------------
    if (const auto tun = find_tun_inbound(config))
    {
        const auto& inbound = config.inbound[*tun];
        if (inbound.dns_hijack && !inbound.dns_hijack->empty())
        {
            attempt(
                list,
                std::format("inbound[{}].dns_hijack", *tun),
                [&]
                {
                    dns_forwarder_options forward;
                    for (const auto& upstream : *inbound.dns_hijack)
                    {
                        forward.upstreams.push_back(parse_dns_upstream(upstream));
                    }
                    tun_forwarder_ = std::make_unique<dns_forwarder>(direct(), std::move(forward));
                }
            );
        }
    }

    // ---- router ------------------------------------------------------------------------------------------------
    route::router_options routing;
    if (!attempt(list, "route", [&] { routing = make_router_options(config); }))
    {
        return;
    }
    bool rules_ok = true;
    if (list)
    {
        for (std::size_t i = 0; i < routing.rules.size(); ++i)
        {
            rules_ok &= attempt(
                list,
                std::format("route.rules[{}]", i),
                [&] { route::rule_matcher probe(routing.rules[i].condition); }
            );
        }
    }
    if (!rules_ok)
    {
        return;
    }
    dns_query_handler* answers = dns_ ? static_cast<dns_query_handler*>(dns_.get()) : tun_forwarder_.get();
    if (!attempt(
            list,
            "route",
            [&] { router_ = std::make_unique<route::router>(std::move(routing), lookup, dns_.get(), answers); }
        ))
    {
        return;
    }

    // ---- handler chains ----------------------------------------------------------------------------------------
    session_handler* tun_inner = router_.get();
    if (tun_forwarder_)
    {
        tun_hijack_ = std::make_unique<dns_hijack>(*router_, *tun_forwarder_);
        tun_inner = tun_hijack_.get();
    }
    logger_ = std::make_unique<session_logger>(*router_);
    tun_logger_ = std::make_unique<session_logger>(*tun_inner);
}

bool pipeline::requires_shutdown() const noexcept
{
    return dns_ || !probes_.empty() || !retire_clients_.empty();
}

bool pipeline::try_retire() noexcept
{
    // A probe can start both a DNS query and a connection. Stop every loop before inspecting their dependencies.
    bool joined = true;
    for (auto* probe : probes_)
    {
        joined = probe->try_retire() && joined;
    }
    if (!joined || (dns_ && !dns_->idle()))
    {
        return false;
    }
    // Encrypted DNS can keep streams or QUIC paths on the proxy clients. Close just those resolvers first,
    // leaving the others alive until the clients that borrow them have drained.
    if (dns_ && !dns_->drain_detours())
    {
        return false;
    }
    // Build order puts a detour before its users. Drain in reverse, keeping each dependency until all of its
    // users' context-local destructors have returned, even when they run on other workers.
    for (auto it = retire_clients_.rbegin(); it != retire_clients_.rend(); ++it)
    {
        if (!(*it)())
        {
            return false;
        }
    }
    return !dns_ || dns_->try_retire();
}

session_handler& pipeline::handler() noexcept
{
    return *logger_;
}

session_handler& pipeline::tun_handler() noexcept
{
    return *tun_logger_;
}

direct_outbound& pipeline::direct() noexcept
{
    return *directs_.front().outbound;
}

std::span<const direct_entry> pipeline::directs() const noexcept
{
    return directs_;
}

void pipeline::set_default_interface(std::optional<unsigned> index)
{
    for (const auto& entry : directs_)
    {
        if (entry.settings.egress == egress_mode::follow_default)
        {
            auto egress = entry.settings.options.egress;
            egress.interface_index = index;
            entry.outbound->set_egress(std::move(egress));
        }
    }
}

outbound_registry& pipeline::outbounds() noexcept
{
    return outbounds_;
}

route::router& pipeline::router() noexcept
{
    return *router_;
}

route::dns_client* pipeline::dns() noexcept
{
    return dns_.get();
}

bool pipeline::hijacks_dns() const noexcept
{
    return tun_hijack_ != nullptr;
}

const config::edge_config& pipeline::configuration() const noexcept
{
    return *config_;
}

const std::shared_ptr<const config::edge_config>& pipeline::configuration_ptr() const noexcept
{
    return config_;
}

std::vector<config::problem> check_pipeline(const config::edge_config& config)
{
    pipeline::problems found;
    auto& list = found.list;
    const auto tun = find_tun_inbound(config);

    // What the schema accepts but the node does not do (yet).
    if (config.dns && config.dns->servers)
    {
        const auto& servers = *config.dns->servers;
        for (std::size_t i = 0; i < servers.size(); ++i)
        {
            const auto& server = servers[i];
            const auto path = std::format("dns.servers[{}]", i);
            if (server.address_resolver && !server.bootstrap)
            {
                list.push_back(
                    {path + ".address_resolver",
                     "not supported by the DNS client yet: list the server's numeric addresses in bootstrap"}
                );
            }
            const auto address = config::parse_dns_address(server.address);
            if (address && address->is_domain && !server.bootstrap && tun
                && (address->scheme == config::dns_scheme::https || address->scheme == config::dns_scheme::h3))
            {
                list.push_back(
                    {path + ".bootstrap",
                     std::format(
                         "required with a tun inbound: {} would be resolved by the system, whose DNS goes into the "
                         "device (a loop); list its numeric addresses",
                         address->host
                     )}
                );
            }
        }
    }
    if (config.route)
    {
        const auto& route = *config.route;
        if (route.resolve_strategy && *route.resolve_strategy != "never" && !has_dns_servers(config))
        {
            list.push_back({"route.resolve_strategy", "needs [dns] servers to resolve with (or set it to \"never\")"});
        }
        const bool tun_hijack = tun && config.inbound[*tun].dns_hijack && !config.inbound[*tun].dns_hijack->empty();
        const auto rules = route.rules.value_or(std::vector<config::route_rule_config>{});
        for (std::size_t i = 0; i < rules.size(); ++i)
        {
            const auto path = std::format("route.rules[{}]", i);
            if (rules[i].action == "hijack-dns" && !has_dns_servers(config) && !tun_hijack)
            {
                list.push_back({path + ".action", "hijack-dns needs [dns] servers (or a tun inbound's dns_hijack)"});
            }
            std::vector<std::pair<std::string, std::string>> protocols;
            collect_protocols(rules[i], path, protocols);
            for (const auto& [at, protocol] : protocols)
            {
                if (std::ranges::find(sniffed_protocols, protocol) == std::end(sniffed_protocols))
                {
                    list.push_back({at, std::format("\"{}\" is not detected yet (tls, http, quic, dns)", protocol)});
                }
            }
        }
    }
    for (std::size_t i = 0; i < config.inbound.size(); ++i)
    {
        const auto& inbound = config.inbound[i];
        if (inbound.type != "tun" && !is_listener_inbound(inbound))
        {
            list.push_back(
                {std::format("inbound[{}].type", i), std::format("{} inbounds are not implemented", inbound.type)}
            );
        }
        if (!is_proxy_inbound(inbound) || !inbound.users)
        {
            continue;
        }
        for (std::size_t j = 0; j < inbound.users->size(); ++j)
        {
            if ((*inbound.users)[j].username.value_or("").find(':') != std::string::npos)
            {
                list.push_back(
                    {std::format("inbound[{}].users[{}].username", i, j), "must not contain ':' (HTTP Basic)"}
                );
            }
        }
    }

#ifndef TAUEDGE_GATEWAY_ONLY
    // The protocol servers: what their option mappers (files, PEM, keys) and tau_proxy's constructors reject.
    for (std::size_t i = 0; i < config.inbound.size(); ++i)
    {
        const auto& inbound = config.inbound[i];
        if (is_protocol_inbound(inbound))
        {
            attempt(&list, std::format("inbound[{}]", i), [&] { probe_protocol_inbound(inbound); });
        }
    }

#endif
    // What the constructors reject.
    const pipeline built(
        std::make_shared<const config::edge_config>(config),
        pipeline_options{.require_interfaces = false},
        &found
    );
    return std::move(found.list);
}
} // namespace tau::edge::node
