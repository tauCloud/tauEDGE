#include <cstdint>
#include <map>
#include <set>
#include <stdexcept>
#include <string_view>

#include <edge/services/vnet/addressing.hpp>

namespace tau::edge::services::vnet
{
namespace
{
using namespace tau::tun;

// FNV-1a is a portable starting position, not a credential. Collisions are resolved in ID order.
std::uint64_t position(std::string_view id)
{
    std::uint64_t hash = 14695981039346656037ull;
    for (const auto c : id)
    {
        hash ^= static_cast<unsigned char>(c);
        hash *= 1099511628211ull;
    }
    return hash;
}

// Insert the low bits of n between the canonical network prefix and the requested prefix length.
ip_address slot(const ip_prefix& network, unsigned end, std::uint64_t n)
{
    auto ip = network.address;
    while (end > network.length && n)
    {
        --end;
        ip.bytes[end / 8] |= static_cast<std::uint8_t>((n & 1) << (7 - end % 8));
        n >>= 1;
    }
    return ip;
}

ip_address allocate(const ip_prefix& prefix, unsigned end, std::string_view id, std::set<ip_address>& taken)
{
    const bool host = end == prefix.address.size() * 8;
    const auto first = position(id);
    // At most two reserved host values. Bound work by the number of peers, even for a /64.
    for (std::size_t i = 0; i <= taken.size() + 2; ++i)
    {
        const auto candidate = slot(prefix, end, first + i);
        if ((!host || !detail::reserved_host(candidate, prefix.length)) && taken.insert(candidate).second)
        {
            return candidate;
        }
    }
    throw std::invalid_argument(host ? "vnet: account address space exhausted" : "vnet: account prefix pool exhausted");
}
} // namespace

bool detail::private_network(const ip_prefix& prefix) noexcept
{
    if (prefix != prefix.network() || prefix.length >= prefix.address.size() * 8)
    {
        return false;
    }
    const auto& b = prefix.address.bytes;
    if (prefix.address.version == ip_version::v6)
    {
        return prefix.length >= 8 && b[0] == 0xfd;
    }
    return prefix.address.version == ip_version::v4
           && ((prefix.length >= 8 && b[0] == 10) || (prefix.length >= 10 && b[0] == 100 && (b[1] & 0xc0) == 64)
               || (prefix.length >= 12 && b[0] == 172 && (b[1] & 0xf0) == 16)
               || (prefix.length >= 16 && b[0] == 192 && b[1] == 168));
}

bool detail::reserved_host(const ip_address& ip, unsigned length) noexcept
{
    const auto width = ip.size() * 8;
    if (length + 1 >= width)
    {
        return false; // Both addresses on a point-to-point subnet are usable.
    }
    bool zero = true;
    bool broadcast = ip.version == ip_version::v4;
    for (auto bit = length; bit < width && (zero || broadcast); ++bit)
    {
        const bool set = (ip.bytes[bit / 8] & (0x80 >> (bit % 8))) != 0;
        zero &= !set;
        broadcast &= set;
    }
    return zero || broadcast;
}

void assign_addresses(
    std::vector<device>& devices,
    std::span<const address_pool> pools,
    std::span<const device> previous
)
{
    std::map<std::string_view, std::map<std::string_view, device*>> pending;
    std::map<std::string_view, std::set<ip_address>> used;
    for (auto& peer : devices)
    {
        if (peer.addresses.empty())
        {
            if (!pending[peer.account].emplace(peer.id, &peer).second)
            {
                throw std::invalid_argument("vnet: duplicate device ID in account");
            }
        }
        else
        {
            used[peer.account].insert(peer.addresses.begin(), peer.addresses.end());
        }
    }
    if (!pending.empty() && pools.empty())
    {
        throw std::invalid_argument("vnet: automatic addresses require a pool");
    }
    std::set<std::pair<std::string_view, std::string_view>> identities;
    for (const auto& lease : previous)
    {
        if (lease.account.empty() || lease.id.empty() || lease.addresses.size() != pools.size()
            || !identities.emplace(lease.account, lease.id).second)
        {
            throw std::invalid_argument("vnet: invalid or duplicate device lease");
        }
    }
    std::set<ip_version> families;
    for (std::size_t i = 0; i < pools.size(); ++i)
    {
        const auto& [network, length] = pools[i];
        const auto width = static_cast<unsigned>(network.address.size() * 8);
        if (!detail::private_network(network) || network.length > length || length > width - 2
            || !families.insert(network.address.version).second)
        {
            throw std::invalid_argument("vnet: expected a private network pool containing the account prefix");
        }
        // Validate even retired leases before releasing them. Reserve every surviving address
        // before probing for new ones, including IDs that sort before the established devices.
        std::map<std::string_view, ip_address> prefixes;
        std::set<ip_address> allocated, hosts;
        for (const auto& lease : previous)
        {
            const auto& ip = lease.addresses[i];
            if (!network.contains(ip) || detail::reserved_host(ip, length) || !hosts.insert(ip).second)
            {
                throw std::invalid_argument("vnet: invalid or duplicate leased address");
            }
            const auto prefix = ip_prefix{ip, length}.network().address;
            const auto [owner, inserted] = prefixes.emplace(lease.account, prefix);
            if (owner->second != prefix || (inserted && !allocated.insert(prefix).second))
            {
                throw std::invalid_argument("vnet: invalid address or account prefix in lease file");
            }
            const auto account = pending.find(lease.account);
            if (account == pending.end())
            {
                continue;
            }
            const auto member = account->second.find(lease.id);
            if (member != account->second.end())
            {
                if (!used[lease.account].insert(ip).second)
                {
                    throw std::invalid_argument("vnet: explicit address conflicts with an existing lease");
                }
                member->second->addresses.push_back(ip);
            }
        }
        for (const auto& [name, prefix] : prefixes)
        {
            if (!pending.contains(name))
            {
                allocated.erase(prefix);
            }
        }
        for (const auto& [name, members] : pending)
        {
            const auto existing = prefixes.find(name);
            const auto address =
                existing != prefixes.end() ? existing->second : allocate(network, length, name, allocated);
            const ip_prefix account{address, length};
            auto& occupied = used[name];
            for (const auto& [id, peer] : members)
            {
                if (peer->addresses.size() == i)
                {
                    peer->addresses.push_back(allocate(account, width, id, occupied));
                }
            }
        }
    }
}
} // namespace tau::edge::services::vnet
