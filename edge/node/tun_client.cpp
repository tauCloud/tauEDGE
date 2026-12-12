#include <algorithm>
#include <chrono>
#include <exception>
#include <format>
#include <stdexcept>
#include <system_error>
#include <utility>

#include <edge/core/log.hpp>
#include <edge/core/tun/packet_io.hpp>
#include <edge/core/tun/tun_inbound.hpp>
#include <edge/node/build.hpp>
#include <edge/node/tun_client.hpp>

namespace tau::edge::node
{
namespace
{
using tau::tun::ip_address;
using tau::tun::ip_prefix;
using tau::tun::ip_version;

constexpr std::uint16_t default_tun_mtu = 9000; // PLAN §6.1

tau::tun::stack_config apply_stack_limits(const config::inbound_config& inbound, tau::tun::stack_config base)
{
    if (!inbound.stack)
    {
        return base;
    }
    const auto& limits = *inbound.stack;
    if (limits.max_tcp_connections)
    {
        base.tcp.max_connections = *limits.max_tcp_connections;
    }
    if (limits.max_udp_sessions)
    {
        base.udp.max_sessions = *limits.max_udp_sessions;
    }
    if (limits.tcp_send_buffer)
    {
        base.tcp.send_buffer = *limits.tcp_send_buffer;
    }
    if (limits.tcp_receive_buffer)
    {
        base.tcp.receive_buffer = *limits.tcp_receive_buffer;
    }
    if (limits.max_reassembly_bytes)
    {
        base.max_reassembly_bytes = *limits.max_reassembly_bytes;
    }
    return base;
}

std::vector<ip_prefix> parse_prefixes(const std::optional<std::vector<std::string>>& values)
{
    std::vector<ip_prefix> result;
    for (const auto& text : values.value_or(std::vector<std::string>{}))
    {
        if (auto prefix = ip_prefix::parse(text))
        {
            result.push_back(*prefix); // validate() reported the others
        }
    }
    return result;
}

/// `address` plus one, or nothing on overflow.
std::optional<ip_address> increment(ip_address address)
{
    for (std::size_t i = address.size(); i-- > 0;)
    {
        if (++address.bytes[i] != 0)
        {
            return address;
        }
    }
    return std::nullopt;
}

/// The address after the interface address, as sing-box picks its tun DNS server: 172.19.0.2 for 172.19.0.1/30.
/// Nothing when that leaves the prefix or is the IPv4 broadcast address.
std::optional<ip_address> next_in_prefix(const ip_prefix& prefix)
{
    const auto next = increment(prefix.address);
    if (!next || !prefix.contains(*next))
    {
        return std::nullopt;
    }
    if (prefix.address.version == ip_version::v4 && prefix.length < 31)
    {
        const auto after = increment(*next);
        if (!after || !prefix.contains(*after))
        {
            return std::nullopt; // broadcast
        }
    }
    return next;
}

ip_prefix host_prefix(const ip_address& address)
{
    return ip_prefix{address, static_cast<std::uint8_t>(address.version == ip_version::v4 ? 32 : 128)};
}

std::string describe_device_error(std::error_code error)
{
    if (error == std::errc::operation_not_permitted || error == std::errc::permission_denied)
    {
#if defined(_WIN32)
        return std::format(
            "creating the TUN device needs administrator rights: run tauedge as administrator ({})",
            error.message()
        );
#elif defined(__linux__)
        return std::format(
            "creating the TUN device needs root or CAP_NET_ADMIN: run tauedge with sudo, or grant it "
            "with `setcap cap_net_admin+ep` ({})",
            error.message()
        );
#else
        return std::format("creating the TUN device needs root: run tauedge with sudo ({})", error.message());
#endif
    }
#ifdef _WIN32
    if (error.category() == std::system_category() && error.value() == ERROR_MOD_NOT_FOUND)
    {
        return "wintun.dll was not found: put it next to tauedge.exe (https://www.wintun.net, amd64 or arm64 build)";
    }
#endif
    return std::format("creating the TUN device failed: {}", error.message());
}

std::string join_problems(const std::vector<config::problem>& problems)
{
    std::string message;
    for (const auto& problem : problems)
    {
        if (!message.empty())
        {
            message += '\n';
        }
        message += problem.path.empty() ? problem.message : std::format("{}: {}", problem.path, problem.message);
    }
    return message;
}

void add_statistics(tun_client_statistics& out, const tun::tun_inbound_statistics& engine)
{
    out.packets_read += engine.packets_read;
    out.packets_written += engine.packets_written;
    out.tcp_sessions += engine.tcp_sessions;
    out.udp_sessions += engine.udp_sessions;
}
} // namespace

std::vector<ip_prefix> bypass_prefixes(const config::edge_config& config)
{
    std::vector<ip_prefix> result;
    for (const auto& outbound : config.outbound.value_or(std::vector<config::outbound_config>{}))
    {
        const bool reaches_server = outbound.type == "socks" || outbound.type == "http" || outbound.type == "anytls"
                                    || outbound.type == "vless" || outbound.type == "hysteria2";
        if (!reaches_server || !outbound.server || outbound.detour)
        {
            continue;
        }
        const auto server = config::parse_server(*outbound.server, outbound.server_port);
        if (!server || server->is_domain)
        {
            continue;
        }
        if (const auto address = ip_address::parse(server->host))
        {
            const auto prefix = host_prefix(*address);
            if (std::ranges::find(result, prefix) == result.end())
            {
                result.push_back(prefix);
            }
        }
    }
    return result;
}

std::expected<tun_plan, std::vector<config::problem>> plan_tun(const config::edge_config& config, std::size_t index)
{
    std::vector<config::problem> problems;
    const auto& inbound = config.inbound.at(index);
    const auto path = std::format("inbound[{}]", index);
    tun_plan plan;
    plan.inbound_index = index;
    plan.tag = inbound.tag;

    auto& device = plan.device;
    device.name = inbound.interface_name.value_or("");
#if defined(__linux__)
    if (device.name.empty())
    {
        device.name = "tauedge%d";
    }
#endif
    device.mtu = static_cast<std::uint16_t>(inbound.mtu.value_or(default_tun_mtu));
    device.addresses = parse_prefixes(inbound.address);
    if (device.addresses.empty())
    {
        problems.push_back({path + ".address", "a TUN device needs at least one address, e.g. \"172.19.0.1/30\""});
    }
    const auto has_family = [&](ip_version version)
    {
        return std::ranges::any_of(
            device.addresses,
            [version](const ip_prefix& prefix) { return prefix.address.version == version; }
        );
    };

    device.routes = parse_prefixes(inbound.route_address);
    if (inbound.auto_route.value_or(false))
    {
        if (has_family(ip_version::v4))
        {
            device.routes.push_back(ip_prefix{ip_address{ip_version::v4, {}}, 0});
        }
        if (has_family(ip_version::v6))
        {
            device.routes.push_back(ip_prefix{ip_address{ip_version::v6, {}}, 0});
        }
    }
    device.excluded_routes = parse_prefixes(inbound.route_exclude_address);
    for (const auto& prefix : bypass_prefixes(config))
    {
        device.excluded_routes.push_back(prefix);
    }

    if (inbound.policy_routing)
    {
#if defined(__linux__)
        device.policy_routing = tau::tun::linux_policy_routing{
            .table = inbound.policy_routing->table,
            .fwmark = inbound.policy_routing->fwmark,
            .priority = inbound.policy_routing->priority,
        };
#else
        problems.push_back({path + ".policy_routing", "Linux only"});
#endif
    }

    if (inbound.dns_mode)
    {
        tau::tun::dns_settings dns;
        if (inbound.dns_server)
        {
            for (const auto& text : *inbound.dns_server)
            {
                if (auto address = ip_address::parse(text))
                {
                    dns.servers.push_back(*address);
                }
            }
        }
        else
        {
            for (auto version : {ip_version::v4, ip_version::v6})
            {
                const auto first = std::ranges::find_if(
                    device.addresses,
                    [version](const ip_prefix& prefix) { return prefix.address.version == version; }
                );
                if (first == device.addresses.end())
                {
                    continue;
                }
                if (auto next = next_in_prefix(*first))
                {
                    dns.servers.push_back(*next);
                }
            }
            if (dns.servers.empty() && !device.addresses.empty())
            {
                problems.push_back(
                    {path + ".dns_server", "no free address after the interface address in its prefix: set dns_server"}
                );
            }
        }
        // The system sends its queries to these addresses; the hijack answers them in the stack.
        for (const auto& server : dns.servers)
        {
            const bool routed =
                std::ranges::any_of(device.routes, [&](const ip_prefix& route) { return route.contains(server); });
            if (!routed)
            {
                device.routes.push_back(host_prefix(server));
            }
            if (std::ranges::any_of(
                    device.excluded_routes,
                    [&](const ip_prefix& excluded) { return excluded.contains(server); }
                ))
            {
                problems.push_back(
                    {path + ".route_exclude_address",
                     std::format("excludes the DNS server {} the system is pointed at", server.to_string())}
                );
            }
        }
        if (*inbound.dns_mode == "split")
        {
            dns.match_domains = inbound.dns_match_domains.value_or(std::vector<std::string>{});
        }
#if defined(__APPLE__)
        if (*inbound.dns_mode == "global")
        {
            // PLAN §6.2: no global resolver change on macOS (it would outlive a crash). The system's own resolvers
            // reach the hijack through the routes.
            plan.notes.push_back(
                std::format(
                    "{}: dns_mode = \"global\" leaves macOS's DNS settings alone; queries reach dns_hijack only when "
                    "the "
                    "system's resolvers are routed into the device{}",
                    path,
                    inbound.auto_route.value_or(false)
                        ? " (resolvers on the local network keep their on-link route and stay outside)"
                        : ", and auto_route is off"
                )
            );
        }
        else
        {
            device.dns = std::move(dns);
        }
#elif defined(__FreeBSD__)
        if (*inbound.dns_mode == "split")
        {
            problems.push_back({path + ".dns_mode", "split DNS is not available on FreeBSD (resolvconf)"});
        }
        device.dns = std::move(dns);
#else
        device.dns = std::move(dns);
#endif
    }

    if (device.routes.empty())
    {
        plan.notes.push_back(
            std::format("{}: nothing is routed into the device: set auto_route = true or route_address", path)
        );
    }

    plan.workers = inbound.workers.value_or(1);
#if !defined(__linux__)
    if (plan.workers > 1)
    {
        plan.notes.push_back(
            std::format("{}.workers: several engines need a Linux multi-queue device; running one", path)
        );
        plan.workers = 1;
    }
#endif
    plan.stack = apply_stack_limits(inbound, tun::default_stack_config());
    plan.hijacks_dns = inbound.dns_hijack && !inbound.dns_hijack->empty();
    try
    {
        plan.direct = make_direct_settings(config, primary_direct(config));
        plan.follow_default = plan.direct.egress == egress_mode::follow_default;
        for (const auto& outbound : config.outbound.value_or(std::vector<config::outbound_config>{}))
        {
            if (outbound.type == "direct")
            {
                plan.follow_default |= make_direct_settings(config, outbound).egress == egress_mode::follow_default;
            }
            else if (outbound.bind_interface == "auto")
            {
                plan.follow_default = true;
            }
        }
    }
    catch (const std::invalid_argument&)
    {
        // check_pipeline() reports it at the outbound's path.
    }
    if (!problems.empty())
    {
        return std::unexpected(std::move(problems));
    }
    return plan;
}

tun_client::tun_client(tun_plan plan, tau::tun::device device)
    : plan_(std::move(plan))
    , device_(std::move(device))
{
}

tun_client::~tun_client()
{
#if defined(__linux__)
    queues_.reset(); // before the device closes
#endif
    const auto name = device_.name();
    device_.close();
    log::info("{}: device {} closed; its routes and DNS settings are gone", plan_.tag, name);
}

std::expected<std::unique_ptr<tun_client>, std::string> tun_client::create(const config::edge_config& config)
{
    const auto index = find_tun_inbound(config);
    if (!index)
    {
        return std::unexpected("the configuration has no [[inbound]] with type = \"tun\"");
    }
    auto plan = plan_tun(config, *index);
    if (!plan)
    {
        return std::unexpected(join_problems(plan.error()));
    }
    for (const auto& note : plan->notes)
    {
        log::warn("{}", note);
    }
    auto device = tau::tun::device::create(plan->device);
    if (!device)
    {
        return std::unexpected(describe_device_error(device.error()));
    }
    log::info(
        "{}: device {} up, MTU {}, {} address(es), {} route(s) installed, {} excluded{}{}",
        plan->tag,
        device->name(),
        device->mtu(),
        plan->device.addresses.size(),
        device->installed_routes().size(),
        plan->device.excluded_routes.size(),
        plan->device.dns ? (plan->device.dns->match_domains.empty() ? ", system DNS: global" : ", system DNS: split")
                         : "",
        plan->hijacks_dns ? ", DNS hijacked" : ""
    );
    for (const auto& route : device->installed_routes())
    {
        log::debug("{}: route {} -> {}", plan->tag, route.to_string(), device->name());
    }

    std::unique_ptr<tun_client> client(new tun_client(std::move(*plan), std::move(*device)));
    if (client->plan_.follow_default)
    {
        client->refresh_egress(false);
    }
    return client;
}

std::optional<unsigned> tun_client::egress_interface() const noexcept
{
    if (!egress_)
    {
        return std::nullopt;
    }
    return egress_->index;
}

void tun_client::refresh_egress(bool update_device)
{
    const auto self = device_.index();
    const auto lookup = [self]() -> std::optional<tau::tun::egress_interface>
    {
        // One binding serves both families; IPv4's default interface wins when they differ.
        if (auto found = tau::tun::default_interface(ip_version::v4, self))
        {
            return *found;
        }
        if (auto found = tau::tun::default_interface(ip_version::v6, self))
        {
            return *found;
        }
        return std::nullopt;
    };
    auto found = lookup();
    if (!found)
    {
        // Keep the old binding: unbound sockets would follow the device's routes back into it.
        log::warn("{}: no default route; direct connections fail until the network is back", plan_.tag);
        egress_.reset();
        if (on_egress_)
        {
            on_egress_(std::nullopt);
        }
        return;
    }
    if (egress_ && egress_->index == found->index && egress_->gateway == found->gateway)
    {
        return; // a change elsewhere (often our own routes)
    }
    if (update_device)
    {
        // macOS: move the scoped default route IP_BOUND_IF needs to the new interface, then look again.
        if (const auto error = device_.update_egress())
        {
            log::warn("{}: updating the egress route failed: {}", plan_.tag, error.message());
        }
        if (auto again = lookup())
        {
            found = std::move(again);
        }
        ++statistics_.egress_changes;
    }
    egress_ = *found;
    if (on_egress_)
    {
        on_egress_(found->index);
    }
    log::info(
        "{}: direct sockets leave through {} (index {}{})",
        plan_.tag,
        found->name,
        found->index,
        found->gateway ? ", gateway " + found->gateway->to_string() : std::string()
    );
}

void tun_client::stop() noexcept
{
    stopping_.store(true, std::memory_order_relaxed);
    stop_.request_cancellation();
}

pace::task<void> tun_client::run(pace::runtime& workers, session_handler& handler, egress_callback on_egress)
{
    on_egress_ = std::move(on_egress);
    try
    {
        co_await pace::with_cancellation(
            stop_.token(),
            [this, &workers, &handler]() { return serve(workers, handler); }
        );
    }
    catch (const std::system_error& error)
    {
        if (error.code() != std::errc::operation_canceled || !stopping_.load(std::memory_order_relaxed))
        {
            throw;
        }
    }
    log::info(
        "{}: stopped after {} packets in, {} out, {} TCP and {} UDP sessions",
        plan_.tag,
        statistics_.packets_read,
        statistics_.packets_written,
        statistics_.tcp_sessions,
        statistics_.udp_sessions
    );
}

pace::task<void> tun_client::serve(pace::runtime& workers, session_handler& handler)
{
    co_await pace::with_task_group(
        [this, &workers, &handler](pace::task_group& group) -> pace::task<void>
        {
            if (plan_.follow_default)
            {
                (void)group.spawn(watch_network(workers.context(0)));
            }
            co_await run_engines(workers, handler);
            group.cancel();
        }
    );
}

pace::task<void> tun_client::run_engines(pace::runtime& workers, session_handler& handler)
{
    std::exception_ptr failure;
#if defined(__linux__)
    if (plan_.workers > 1 && workers.size() > 1)
    {
        auto queues = tun::open_device_queues(workers, device_);
        if (!queues)
        {
            throw std::system_error(queues.error(), "opening the TUN device's queues");
        }
        queues_ = std::move(*queues);
        tun::tun_inbound_group group(plan_.tag, plan_.stack, handler);
        for (auto& io : queues_->io)
        {
            group.add(*io);
        }
        log::info("{}: {} engines, one per device queue and thread", plan_.tag, group.size());
        try
        {
            co_await group.run();
        }
        catch (...)
        {
            failure = std::current_exception();
        }
        for (std::size_t i = 0; i < group.size(); ++i)
        {
            add_statistics(statistics_, group.engine(i).statistics());
        }
        if (failure)
        {
            std::rethrow_exception(failure);
        }
        co_return;
    }
#endif
    tun::device_packet_io packets(workers.context(0), device_);
    tun::tun_inbound engine(packets, plan_.tag, plan_.stack, handler);
    try
    {
        co_await engine.run();
    }
    catch (...)
    {
        failure = std::current_exception();
    }
    add_statistics(statistics_, engine.statistics());
    if (failure)
    {
        std::rethrow_exception(failure);
    }
}

pace::task<void> tun_client::watch_network(pace::io_context& io)
{
    auto monitor = tau::tun::route_monitor::create();
    if (!monitor)
    {
        log::warn(
            "{}: no route monitor ({}): direct sockets stay on {} after network changes",
            plan_.tag,
            monitor.error().message(),
            egress_ ? egress_->name : std::string("no interface")
        );
        co_return;
    }
    const auto handle = monitor->wait_handle();

    struct release
    {
        pace::io_context& io;
        tau::tun::native_handle handle;

        ~release()
        {
#ifndef _WIN32
            io.release_socket(handle);
#endif
        }
    } guard{io, handle};

    for (;;)
    {
#ifdef _WIN32
        co_await io.wait_handle(handle);
#else
        co_await io.wait_readable(handle);
#endif
        if (!monitor->drain())
        {
            continue;
        }
        // Changes come in bursts (a link going down takes its addresses and routes along): let them settle.
        co_await pace::sleep_for(std::chrono::milliseconds(250));
        static_cast<void>(monitor->drain());
        refresh_egress(true);
    }
}
} // namespace tau::edge::node
