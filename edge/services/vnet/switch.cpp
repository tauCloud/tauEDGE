#include <algorithm>
#include <stdexcept>
#include <utility>

#include <edge/services/vnet/addressing.hpp>
#include <edge/services/vnet/switch.hpp>
#include <tau/tun/packet.hpp>

namespace tau::edge::services::vnet
{
namespace
{
using namespace tau::tun;

bool unicast(const ip_address& address)
{
    const auto& bytes = address.bytes;
    if (address.version == ip_version::v4)
    {
        return bytes[0] && bytes[0] != 127 && bytes[0] < 224 && !(bytes[0] == 169 && bytes[1] == 254)
               && std::all_of(bytes.begin() + 4, bytes.end(), [](auto x) { return x == 0; });
    }
    // Exclude loopback, unspecified, IPv4-mapped, link-local and multicast addresses.
    return address.version == ip_version::v6 && bytes[0] != 0xff && !(bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80)
           && !std::all_of(bytes.begin(), bytes.begin() + 10, [](auto x) { return x == 0; });
}

std::size_t bit_at(const ip_address& ip, std::size_t bit)
{
    return (ip.bytes[bit / 8] >> (7 - bit % 8)) & 1;
}

bool overlaps(const ip_prefix& a, const ip_prefix& b)
{
    return a.contains(b.address) || b.contains(a.address);
}

bool external_prefix(const ip_prefix& prefix)
{
    if (!prefix.length || prefix.length > prefix.address.size() * 8 || prefix != prefix.network())
    {
        return false;
    }
    if (prefix.address.version == ip_version::v6)
    {
        return prefix.length >= 3 && (prefix.address.bytes[0] & 0xe0) == 0x20;
    }
    // Keep LAN ownership and special-use destinations outside exit routing.
    static constexpr ip_prefix excluded[]{
        {ip_address::v4(0, 0, 0, 0), 8},
        {ip_address::v4(10, 0, 0, 0), 8},
        {ip_address::v4(100, 64, 0, 0), 10},
        {ip_address::v4(127, 0, 0, 0), 8},
        {ip_address::v4(169, 254, 0, 0), 16},
        {ip_address::v4(172, 16, 0, 0), 12},
        {ip_address::v4(192, 168, 0, 0), 16},
        {ip_address::v4(224, 0, 0, 0), 3}
    };
    return unicast(prefix.address)
           && std::ranges::none_of(excluded, [&](const auto& reserved) { return overlaps(prefix, reserved); });
}
} // namespace

switch_table::switch_table(const std::vector<device>& devices)
{
    std::map<std::string, std::size_t> accounts;
    std::map<std::pair<std::size_t, std::string>, std::size_t> names;
    for (const auto& device : devices)
    {
        const auto index = ports_.size();
        const auto account = accounts.try_emplace(device.account, accounts.size()).first->second;
        if (device.account.empty() || device.id.empty() || device.addresses.empty()
            || !names.emplace(std::pair{account, device.id}, index).second)
        {
            throw std::invalid_argument("vnet: expected a unique device ID and address within a named account");
        }
        std::set<ip_version> families;
        for (const auto& ip : device.addresses)
        {
            if (!unicast(ip) || !families.insert(ip.version).second
                || !routes_.emplace(std::pair{account, ip}, index).second)
            {
                throw std::invalid_argument("vnet: one unique unicast address per device and family is required");
            }
        }
        if (device.subnets.size() > 32)
        {
            throw std::invalid_argument("vnet: expected at most 32 subnets per device");
        }
        for (const auto& subnet : device.subnets)
        {
            if (!families.contains(subnet.address.version) || !detail::private_network(subnet))
            {
                throw std::invalid_argument("vnet: expected a private LAN subnet matching a device address family");
            }
            add_subnet(account, subnet, index);
        }
        auto& port = ports_.emplace_back(account, std::nullopt);
        for (const auto& network : device.node_routes)
        {
            if (port.node_routes.size() >= 32 || !families.contains(network.address.version)
                || network != network.network()
                || (network.length && !external_prefix(network) && !detail::private_network(network))
                || std::ranges::any_of(port.node_routes, [&](const auto& prior) { return overlaps(network, prior); }))
            {
                throw std::invalid_argument(
                    "vnet: node routes require disjoint external, private or default prefixes matching a device "
                    "address family"
                );
            }
            port.node_routes.push_back(network);
        }
    }
    for (std::size_t i = 0; i < devices.size(); ++i)
    {
        if (const auto& allow = devices[i].allow)
        {
            auto& peers = ports_[i].allowed.emplace();
            for (const auto& id : *allow)
            {
                const auto found = names.find({ports_[i].account, id});
                if (found == names.end() || found->second == i || !peers.insert(found->second).second)
                {
                    throw std::invalid_argument("vnet: allow must name distinct other devices within this account");
                }
            }
        }
    }
    // Resolve exits only after both peers' allowlists have been resolved.
    for (std::size_t i = 0; i < devices.size(); ++i)
    {
        const auto& client = devices[i];
        if (!client.exit_via && client.exit_routes.empty())
        {
            continue;
        }
        if (!client.exit_via || client.exit_routes.empty() || client.exit_routes.size() > 32)
        {
            throw std::invalid_argument("vnet: exit_via requires 1 to 32 explicit routes");
        }
        auto& origin = ports_[i];
        const auto via = names.find({origin.account, *client.exit_via});
        if (via == names.end() || !origin.allowed || !origin.allowed->contains(via->second)
            || !ports_[via->second].allowed || !ports_[via->second].allowed->contains(i))
        {
            throw std::invalid_argument("vnet: exit peers require mutual allow within one account");
        }
        origin.exit_via = via->second;
        for (const auto& prefix : client.exit_routes)
        {
            const auto family = [&](const ip_address& ip) { return ip.version == prefix.address.version; };
            if (!external_prefix(prefix) || !std::ranges::any_of(client.addresses, family)
                || !std::ranges::any_of(devices[via->second].addresses, family)
                || std::ranges::any_of(origin.exit_routes, [&](const auto& route) { return overlaps(route, prefix); }))
            {
                throw std::invalid_argument("vnet: expected disjoint external exit routes matching both peers");
            }
            for (const auto& [key, owner] : routes_)
            {
                if (key.first == origin.account && prefix.contains(key.second))
                {
                    throw std::invalid_argument("vnet: exit route overlaps a virtual device address");
                }
            }
            origin.exit_routes.push_back(prefix);
        }
    }
}

bool switch_table::port::uses_exit_for(const ip_address& ip) const
{
    return std::ranges::any_of(exit_routes, [&](const auto& prefix) { return prefix.contains(ip); });
}

void switch_table::add_subnet(std::size_t account, const ip_prefix& prefix, std::size_t index)
{
    const auto [root, inserted] = roots_.try_emplace({account, prefix.address.version}, branches_.size());
    if (inserted)
    {
        branches_.emplace_back();
    }
    auto current = root->second;
    for (std::size_t bit = 0; bit < prefix.length; ++bit)
    {
        const auto direction = bit_at(prefix.address, bit);
        if (!branches_[current].children[direction])
        {
            // Zero is reserved for an absent child. The first root already owns index zero.
            branches_[current].children[direction] = branches_.size();
            branches_.emplace_back();
        }
        current = branches_[current].children[direction];
    }
    auto& owner = branches_[current].owner;
    if (owner)
    {
        throw std::invalid_argument("vnet: duplicate subnet in account");
    }
    owner = index;
}

std::optional<switch_table::match> switch_table::lookup(std::size_t account, const ip_address& ip) const
{
    if (const auto direct = routes_.find({account, ip}); direct != routes_.end())
    {
        return match{direct->second, false};
    }
    const auto root = roots_.find({account, ip.version});
    if (root == roots_.end())
    {
        return {};
    }
    auto current = root->second;
    std::optional<std::size_t> owner;
    unsigned length = 0;
    for (unsigned bit = 0; bit < ip.size() * 8; ++bit)
    {
        current = branches_[current].children[bit_at(ip, bit)];
        if (!current)
        {
            break;
        }
        if (branches_[current].owner)
        {
            owner = branches_[current].owner;
            length = bit + 1;
        }
    }
    if (!owner || detail::reserved_host(ip, length))
    {
        return {};
    }
    return match{*owner, true};
}

bool switch_table::node_egress(std::size_t sender, std::span<const std::byte> packet, bool reverse) const
{
    if (sender >= ports_.size() || ports_[sender].node_routes.empty())
    {
        return false;
    }
    const auto ip = tau::tun::parse_ip(packet);
    if (!ip || !ip->hop_limit || ip->fragment
        || tau::tun::ip_header_size(ip->version) + ip->payload.size() != packet.size()
        || (ip->protocol != ip_protocol::tcp && ip->protocol != ip_protocol::udp))
    {
        return false;
    }
    const auto& port = ports_[sender];
    const auto& local = reverse ? ip->destination : ip->source;
    const auto& remote = reverse ? ip->source : ip->destination;
    const auto owner = lookup(port.account, local);
    // A denied virtual peer, LAN or selected exit must never fall through to a host socket.
    if (!owner || owner->owner != sender || owner->routed || lookup(port.account, remote) || port.uses_exit_for(remote)
        || !unicast(remote))
    {
        return false;
    }
    // A default Internet grant never authorizes private or special-use addresses.
    const bool external = external_prefix({remote, static_cast<std::uint8_t>(remote.size() * 8)});
    return std::ranges::any_of(
        port.node_routes,
        [&](const auto& grant) { return grant.contains(remote) && (external || detail::private_network(grant)); }
    );
}

std::optional<std::size_t> switch_table::forward(std::size_t sender, std::span<const std::byte> packet) const
{
    if (sender >= ports_.size())
    {
        return {};
    }
    const auto ip = tau::tun::parse_ip(packet);
    // Only simple unfragmented IP headers. In particular do not admit routing options or hidden suffixes.
    if (!ip || !ip->hop_limit || ip->fragment
        || tau::tun::ip_header_size(ip->version) + ip->payload.size() != packet.size())
    {
        return {};
    }
    const auto& source = ports_[sender];
    // Resolve source and destination with identical precedence. Neither spoofing a more-specific
    // network nor falling back to a less-specific grant when the selected route is denied is valid.
    const auto from = lookup(source.account, ip->source);
    const auto to = lookup(source.account, ip->destination);
    if (!from)
    {
        // A trusted exit may originate traffic only from the client's granted
        // prefixes, and only to that client's own address, never a routed LAN.
        if (to && !to->routed && ports_[to->owner].exit_via == sender && ports_[to->owner].uses_exit_for(ip->source))
        {
            return to->owner;
        }
        return {};
    }
    if (from->owner != sender)
    {
        return {};
    }
    if (!to && !from->routed && source.uses_exit_for(ip->destination))
    {
        return source.exit_via;
    }
    if (!to || to->owner == sender
        || (source.allowed ? !source.allowed->contains(to->owner) : (from->routed || to->routed)))
    {
        return {};
    }
    return to->owner;
}
} // namespace tau::edge::services::vnet
