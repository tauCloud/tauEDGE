#include <pace/crypto/primitives.hpp>
#include <pace/runtime/this_context.hpp>

#include <algorithm>
#include <array>
#include <fstream>
#include <memory>
#include <span>
#include <stdexcept>
#include <utility>

#include <edge/core/log.hpp>
#include <edge/node/node.hpp>
#include <edge/node/wireguard.hpp>
#include <edge/services/vnet/addressing.hpp>
#include <edge/services/vnet/leases.hpp>
#include <edge/services/vpn/wireguard.hpp>
#include <glaze/base64/base64.hpp>
#include <tau/tun/device.hpp>

namespace tau::edge::node
{
namespace
{
namespace wg = tau::vpn::wireguard;
using services::vnet::lease_file;
using services::vpn::wireguard;

struct wipe_on_exit
{
    std::span<std::byte> bytes;

    ~wipe_on_exit()
    {
        pace::crypto::erase(bytes);
    }
};

struct key_material
{
    wg::key bytes{};

    ~key_material()
    {
        pace::crypto::erase(bytes);
    }

    void decode(std::string_view text)
    {
        if (text.size() != 44 || text.back() != '='
            || text.substr(0, 43).find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")
                   != std::string_view::npos)
        {
            throw std::invalid_argument("WireGuard keys require 32 bytes in standard Base64");
        }
        auto decoded = glz::read_base64(text);
        const wipe_on_exit clear{std::as_writable_bytes(std::span(decoded))};
        if (decoded.size() != bytes.size() || glz::write_base64(decoded) != text)
        {
            throw std::invalid_argument("invalid WireGuard key encoding");
        }
        std::ranges::copy(std::as_bytes(std::span(decoded)), bytes.begin());
        if (std::ranges::all_of(bytes, [](auto byte) { return byte == std::byte{}; }))
        {
            throw std::invalid_argument("all-zero WireGuard key");
        }
    }

    void read(const std::string& path)
    {
        std::ifstream file(path, std::ios::binary);
        std::array<char, 47> input{};
        const wipe_on_exit clear{std::as_writable_bytes(std::span(input))};
        file.read(input.data(), input.size());
        if (!file.eof() || file.bad())
        {
            throw std::invalid_argument("invalid or unreadable WireGuard key file");
        }
        auto value = std::string_view(input.data(), static_cast<std::size_t>(file.gcount()));
        if (value.ends_with('\n'))
        {
            value.remove_suffix(1);
        }
        if (value.ends_with('\r'))
        {
            value.remove_suffix(1);
        }
        decode(value);
    }
};

std::shared_ptr<lease_file> read_leases(const config::edge_config& config)
{
    if (config.vnet && config.vnet->lease_file)
    {
        return std::make_shared<lease_file>(*config.vnet->lease_file, lease_file::mode::read);
    }
    return {};
}

std::vector<services::vnet::device> plan(const config::edge_config& config, lease_file* leases)
{
    std::vector<services::vnet::device> ports;
    if (!config.wireguard)
    {
        return ports;
    }
    bool automatic = false;
    for (const auto& peer : config.wireguard->peers)
    {
        if (peer.auto_address != peer.address.empty())
        {
            throw std::invalid_argument("WireGuard requires either explicit or automatic addresses");
        }
        automatic |= peer.auto_address;
        auto& port = ports.emplace_back(services::vnet::device{peer.account_id, peer.device_id, {}, peer.allow});
        port.exit_via = peer.exit_via;
        for (const auto& text : peer.node_routes)
        {
            port.node_routes.push_back(tau::tun::ip_prefix::parse(text).value());
        }
        for (const auto& text : peer.exit_routes)
        {
            const auto prefix = tau::tun::ip_prefix::parse(text);
            if (!prefix || !text.contains('/'))
            {
                throw std::invalid_argument("WireGuard exit routes require explicit CIDRs");
            }
            port.exit_routes.push_back(*prefix);
        }
        for (const auto& text : peer.address)
        {
            const auto ip = tau::tun::ip_address::parse(text);
            if (!ip)
            {
                throw std::invalid_argument("expected a numeric virtual IP address without a prefix");
            }
            if (config.vnet)
            {
                const auto& pool = ip->size() == 4 ? config.vnet->ipv4_pool : config.vnet->ipv6_pool;
                const auto prefix = tau::tun::ip_prefix::parse(pool);
                if (!prefix || !prefix->contains(*ip))
                {
                    throw std::invalid_argument("WireGuard address outside configured virtual network pool");
                }
            }
            port.addresses.push_back(*ip);
        }
        for (const auto& text : peer.subnets)
        {
            const auto subnet = tau::tun::ip_prefix::parse(text);
            if (!subnet || text.contains("/0"))
            {
                throw std::invalid_argument("WireGuard requires a numeric subnet CIDR");
            }
            port.subnets.push_back(*subnet);
        }
    }
    if (automatic)
    {
        std::vector<services::vnet::address_pool> pools;
        const auto add_pool = [&](const std::string& text, tau::tun::ip_version family, std::uint8_t length)
        {
            if (text.empty())
            {
                return;
            }
            const auto network = tau::tun::ip_prefix::parse(text);
            if (!network || network->address.version != family || text.contains("/0"))
            {
                throw std::invalid_argument("WireGuard address pool has an invalid CIDR or address family");
            }
            pools.push_back({*network, length});
        };
        if (config.vnet)
        {
            add_pool(config.vnet->ipv4_pool, tau::tun::ip_version::v4, config.vnet->per_account_prefix);
            add_pool(config.vnet->ipv6_pool, tau::tun::ip_version::v6, config.vnet->per_account_ipv6_prefix);
        }
        if (leases)
        {
            leases->assign(config.node.id, ports, pools);
        }
        else
        {
            services::vnet::assign_addresses(ports, pools);
        }
    }
    return ports;
}
} // namespace

std::vector<services::vnet::device> wireguard_devices(const config::edge_config& config)
{
    const auto leases = read_leases(config);
    return plan(config, leases.get());
}

std::size_t update_wireguard_leases(const config::edge_config& config, bool initialize)
{
    if (!config.wireguard || !config.vnet || !config.vnet->lease_file)
    {
        throw std::invalid_argument("leases requires [wireguard] and [vnet].lease_file");
    }
    const auto require_valid = [](const std::vector<config::problem>& problems)
    {
        if (!problems.empty())
        {
            throw std::invalid_argument(problems.front().path + ": " + problems.front().message);
        }
    };
    require_valid(config::validate(config));
    lease_file leases(*config.vnet->lease_file, initialize ? lease_file::mode::initialize : lease_file::mode::refresh);
    const auto devices = plan(config, &leases);
    // Check keys, routing, ACLs and all other services against the proposed addresses. Do not
    // reopen a missing or exclusively locked file while validating the candidate.
    auto candidate = config;
    candidate.vnet->lease_file.reset();
    for (std::size_t i = 0; i < devices.size(); ++i)
    {
        auto& peer = candidate.wireguard->peers[i];
        if (peer.auto_address)
        {
            peer.auto_address = false;
            for (const auto& ip : devices[i].addresses)
            {
                peer.address.push_back(ip.to_string());
            }
        }
    }
    require_valid(check(candidate));
    return leases.commit();
}

bool same_wireguard_topology(const config::edge_config& current, const config::edge_config& next)
{
    if (!current.wireguard || !next.wireguard)
    {
        return !current.wireguard && !next.wireguard;
    }
    const auto& old = *current.wireguard;
    const auto& fresh = *next.wireguard;
    if (current.vnet != next.vnet || old.listen != fresh.listen || old.mtu != fresh.mtu
        || old.peers.size() != fresh.peers.size())
    {
        return false;
    }
    // Keep new configuration fields restart-only unless explicitly approved here.
    if (old == fresh)
    {
        return true;
    }
    auto rotated = old;
    rotated.private_key_file = fresh.private_key_file;
    for (std::size_t i = 0; i < rotated.peers.size(); ++i)
    {
        rotated.peers[i].public_key = fresh.peers[i].public_key;
        rotated.peers[i].preshared_key_file = fresh.peers[i].preshared_key_file;
    }
    return rotated == fresh;
}

std::shared_ptr<wireguard> prepare_wireguard(const config::edge_config& config, const wireguard* running)
{
    const auto& settings = config.wireguard.value();
    auto leases = read_leases(config);
    const auto devices = plan(config, leases.get());
    wireguard::address_plan addresses;
    if (leases)
    {
        for (const auto& device : devices)
        {
            auto& row = addresses.emplace_back();
            for (const auto& ip : device.addresses)
            {
                row.push_back(ip.to_string());
            }
        }
    }
    if (running && addresses != running->leased_addresses())
    {
        throw std::invalid_argument("restart required to change WireGuard address leases");
    }
    auto table = std::make_shared<services::vnet::switch_table>(devices);
    key_material secret;
    secret.read(settings.private_key_file);
    auto service = std::make_shared<wireguard>(
        secret.bytes,
        settings.mtu,
        // Hold the shared lease lock for the switch's lifetime, including key-only reloads.
        [table, leases = std::move(leases)](std::size_t sender, std::span<const std::byte> ip)
        { return table->forward(sender, ip); },
        std::move(addresses)
    );
    for (const auto& peer : settings.peers)
    {
        key_material public_key, psk;
        public_key.decode(peer.public_key);
        if (peer.preshared_key_file)
        {
            psk.read(*peer.preshared_key_file);
        }
        service->add_peer(public_key.bytes, psk.bytes);
        if (peer.egress_tag)
        {
            service->enable_egress(
                *peer.egress_tag,
                peer.device_id,
                [table](std::size_t i, std::span<const std::byte> ip, bool reverse)
                { return table->node_egress(i, ip, reverse); }
            );
        }
    }
    return service;
}

namespace
{
pace::task<void> serve(std::shared_ptr<wireguard> service, pace::udp::socket socket, session_handler& handler)
{
    co_await service->run(std::move(socket), &handler);
}
} // namespace

void check_wireguard(const config::edge_config& config, std::vector<config::problem>& errors)
{
    if (!config.wireguard)
    {
        return;
    }
    try
    {
        (void)prepare_wireguard(config);
    }
    catch (const std::exception& error)
    {
        errors.push_back({"wireguard", error.what()});
    }
}

std::shared_ptr<wireguard> start_wireguard(
    const config::edge_config& config,
    pace::task_group& tasks,
    session_handler& handler
)
{
    if (!config.wireguard)
    {
        return {};
    }
    auto service = prepare_wireguard(config);
    const auto bind = config::parse_listen(config.wireguard->listen).value();
    const bool dual = config.wireguard->dual_stack.value_or(config.node.dual_stack) && bind.wildcard();
    pace::udp::socket socket(pace::this_context(), {dual ? "::" : bind.host, bind.port}, {.ipv6_only = !dual});
    log::info(
        "WireGuard listening on {} port {} for {} peers",
        dual ? "IPv4+IPv6" : bind.host,
        socket.local_endpoint().port,
        config.wireguard->peers.size()
    );
    (void)tasks.spawn(serve(service, std::move(socket), handler));
    return service;
}
} // namespace tau::edge::node
