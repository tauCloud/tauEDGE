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
#include <edge/node/tun_client.hpp>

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
namespace
{
using tau::tun::ip_address;
using tau::tun::ip_prefix;
using tau::tun::ip_version;

constexpr std::uint16_t default_tun_mtu = 9000; // PLAN §6.1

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

/// The index of the interface called `name` (Windows: its alias, as tau::tun::egress_interface::name), or 0.
unsigned interface_index(const std::string& name)
{
#ifdef _WIN32
    const int length = ::MultiByteToWideChar(CP_UTF8, 0, name.c_str(), -1, nullptr, 0);
    if (length > 0)
    {
        std::wstring wide(static_cast<std::size_t>(length), L'\0');
        ::MultiByteToWideChar(CP_UTF8, 0, name.c_str(), -1, wide.data(), length);
        NET_LUID luid{};
        NET_IFINDEX index = 0;
        if (::ConvertInterfaceAliasToLuid(wide.c_str(), &luid) == NO_ERROR
            && ::ConvertInterfaceLuidToIndex(&luid, &index) == NO_ERROR)
        {
            return index;
        }
    }
    return ::if_nametoindex(name.c_str());
#else
    return ::if_nametoindex(name.c_str());
#endif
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

std::vector<ip_prefix> bypass_prefixes(const config::edge_config&)
{
    // Proxy outbounds (M2/M5) add their servers' numeric addresses here; a server given as a name is resolved
    // before the device is created.
    return {};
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
    try
    {
        plan.direct = make_direct_settings(config, default_outbound(config));
    }
    catch (const std::invalid_argument& error)
    {
        problems.push_back({config.outbound ? "outbound[0]" : "", error.what()});
    }
    if (!problems.empty())
    {
        return std::unexpected(std::move(problems));
    }
    return plan;
}

std::vector<config::problem> check(const config::edge_config& config)
{
    std::vector<config::problem> problems;
#if !defined(__linux__)
    if (config.outbound)
    {
        for (std::size_t i = 0; i < config.outbound->size(); ++i)
        {
            if ((*config.outbound)[i].routing_mark)
            {
                problems.push_back({std::format("outbound[{}].routing_mark", i), "Linux only"});
            }
        }
    }
#endif
    if (const auto index = find_tun_inbound(config))
    {
        if (auto plan = plan_tun(config, *index); !plan)
        {
            problems.insert(problems.end(), plan.error().begin(), plan.error().end());
        }
    }
    return problems;
}

tun_client::tun_client(tun_plan plan, tau::tun::device device, std::unique_ptr<pipeline> sessions)
    : plan_(std::move(plan))
    , device_(std::move(device))
    , pipeline_(std::move(sessions))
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
    std::optional<unsigned> fixed_interface;
    if (plan->direct.egress == egress_mode::fixed)
    {
        const auto found = interface_index(plan->direct.interface_name);
        if (found == 0)
        {
            return std::unexpected(
                std::format(
                    "outbound \"{}\": no interface named \"{}\" (bind_interface)",
                    plan->direct.tag,
                    plan->direct.interface_name
                )
            );
        }
        fixed_interface = found;
    }
    std::unique_ptr<pipeline> sessions;
    try
    {
        sessions = std::make_unique<pipeline>(&config.inbound[*index], plan->direct);
    }
    catch (const std::exception& error)
    {
        return std::unexpected(std::format("inbound[{}]: {}", *index, error.what()));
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
        sessions->hijacks_dns() ? ", DNS hijacked" : ""
    );
    for (const auto& route : device->installed_routes())
    {
        log::debug("{}: route {} -> {}", plan->tag, route.to_string(), device->name());
    }

    std::unique_ptr<tun_client> client(new tun_client(std::move(*plan), std::move(*device), std::move(sessions)));
    switch (client->plan_.direct.egress)
    {
        case egress_mode::follow_default:
            client->refresh_egress(false);
            break;
        case egress_mode::fixed:
            client->apply_egress(fixed_interface);
            log::info("{}: direct sockets bound to {}", client->plan_.tag, client->plan_.direct.interface_name);
            break;
        case egress_mode::none:
            break;
    }
    return client;
}

void tun_client::apply_egress(std::optional<unsigned> interface_index)
{
    egress_binding binding;
    binding.interface_index = interface_index;
    binding.mark = plan_.direct.options.egress.mark;
    pipeline_->direct().set_egress(std::move(binding));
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
    apply_egress(found->index);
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

pace::task<void> tun_client::run(pace::runtime& workers)
{
    try
    {
        co_await pace::with_cancellation(stop_.token(), [this, &workers]() { return serve(workers); });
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

pace::task<void> tun_client::serve(pace::runtime& workers)
{
    co_await pace::with_task_group(
        [this, &workers](pace::task_group& group) -> pace::task<void>
        {
            if (plan_.direct.egress == egress_mode::follow_default)
            {
                (void)group.spawn(watch_network(workers.context(0)));
            }
            co_await run_engines(workers);
            group.cancel();
        }
    );
}

pace::task<void> tun_client::run_engines(pace::runtime& workers)
{
    auto& handler = pipeline_->handler();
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
