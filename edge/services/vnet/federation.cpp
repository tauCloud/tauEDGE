#include <algorithm>
#include <set>
#include <stdexcept>

#include <edge/services/vnet/addressing.hpp>
#include <edge/services/vnet/federation.hpp>

namespace tau::edge::services::vnet
{
namespace
{
void require(bool ok, const char* message)
{
    if (!ok)
    {
        throw std::invalid_argument(message);
    }
}

bool identifier(const std::string& id)
{
    return !id.empty() && id.size() <= 128
           && std::ranges::none_of(id, [](unsigned char ch) { return ch < 32 || ch == 127; });
}

// Length-prefix each identifier. Host sets are canonicalized so JSON order does not affect authentication.
std::string field(const std::string& value)
{
    return std::to_string(value.size()) + ":" + value;
}

std::string side(const std::string& node, const std::set<unsigned>& hosts)
{
    std::string value = field(node);
    for (const auto host : hosts)
    {
        value += "," + std::to_string(host);
    }
    return value + "/";
}

std::set<unsigned> validate_hosts(const std::vector<unsigned>& values)
{
    require(!values.empty() && values.size() <= 244, "vnet link requires 1 to 244 fixed hosts on each side");
    std::set<unsigned> result;
    for (auto host : values)
    {
        require(host >= 11 && host < 255 && result.insert(host).second, "invalid or duplicate vnet link host");
    }
    return result;
}
} // namespace

federation::federation(
    const link_options& options,
    const std::vector<membership>& accounts,
    const std::vector<device>& local
)
    : local_count_(local.size())
    , routes_(extend(options, accounts, local))
{
}

std::vector<device> federation::extend(
    const link_options& options,
    const std::vector<membership>& accounts,
    const std::vector<device>& local
)
{
    require(local.size() <= 256 && options.links.size() <= 32, "vnet supports at most 256 local slots and 32 links");
    require(options.links.empty() || identifier(options.node_id), "expected vnet node_id with links");
    std::vector<device> devices = local;
    std::set<std::pair<std::string, std::string>> peers;
    for (std::size_t i = 0; i < options.links.size(); ++i)
    {
        const auto& link = options.links[i];
        require(
            identifier(link.peer) && link.peer != options.node_id && identifier(link.account)
                && peers.emplace(link.peer, link.account).second,
            "expected one vnet link per remote node and account"
        );
        require(link.token.size() >= 32 && link.token.size() <= 256, "invalid vnet link token");
        auto distinct = [&](const auto& token)
        { require(!pace::crypto::constant_time_equal(link.token, token), "vnet link requires a distinct token"); };
        for (std::size_t j = 0; j < i; ++j)
        {
            distinct(options.links[j].token);
        }
        for (const auto& account : accounts)
        {
            distinct(account.token);
            for (const auto& identity : account.devices)
            {
                distinct(identity.token);
            }
        }

        const auto exported = validate_hosts(link.local_hosts);
        const auto imported = validate_hosts(link.remote_hosts);
        auto& map = mappings_.emplace_back();
        if (link.directory)
        {
            map.directory.emplace(imported, lease);
        }
        const auto remote = link.remote_subnet.value_or(options.pool);
        require(
            remote.length == 24 && remote.address.size() == 4 && detail::private_network(remote),
            "expected a private IPv4 /24 for remote_subnet"
        );
        const auto origin = field(options.pool.to_string()) + side(options.node_id, exported);
        const auto peer = field(remote.to_string()) + side(link.peer, imported);
        map.binding = field(link.account) + (link.dial ? origin + peer : peer + origin);
        const auto account = std::ranges::find(accounts, link.account, &membership::account);
        require(account != accounts.end(), "unknown vnet link account");
        for (std::size_t j = 0; j < local.size(); ++j)
        {
            const auto& entry = local[j];
            if (entry.account != link.account || entry.addresses.size() != 1
                || !options.pool.contains(entry.addresses.front()))
            {
                continue;
            }
            const auto host = entry.addresses.front().bytes[3];
            if (exported.contains(host)
                && std::ranges::find(account->devices, host, &credential::host) != account->devices.end())
            {
                map.local.set(j);
            }
        }
        require(map.local.count() == exported.size(), "vnet local_hosts must name fixed devices in this account");
        for (auto host : imported)
        {
            auto address = remote.address;
            address.bytes[3] = static_cast<std::uint8_t>(host);
            map.remote[host] = devices.size();
            owners_.push_back(i);
            // switch_table rejects collisions against both local and previously imported addresses.
            devices.push_back({link.account, "remote/" + address.to_string(), {address}, std::nullopt});
        }
    }
    return devices;
}

const std::string& federation::binding(std::size_t link) const
{
    return mappings_.at(link).binding;
}

federation::hosts& federation::directory(std::size_t link)
{
    return mappings_.at(link).directory.value();
}

bool federation::exports(std::size_t link, std::size_t local) const
{
    return mappings_.at(link).local.test(local);
}

std::optional<federation::target> federation::from_device(std::size_t index, std::span<const std::byte> data) const
{
    if (index < local_count_)
    {
        if (auto dst = routes_.forward(index, data))
        {
            if (*dst < local_count_)
            {
                return target{*dst, false};
            }
            const auto link = owners_[*dst - local_count_];
            const auto& map = mappings_[link];
            // The switch has already verified the full IPv4 header, source and destination.
            if (map.local.test(index)
                && (!map.directory || map.directory->contains(std::to_integer<unsigned>(data[19]))))
            {
                return target{link, true};
            }
        }
    }
    return {};
}

std::optional<std::size_t> federation::from_peer(std::size_t link, std::span<const std::byte> data) const
{
    if (link >= mappings_.size() || data.size() < 20)
    {
        return {};
    }
    const auto& map = mappings_[link];
    // Index only by the low byte of the IPv4 source. The switch validates the complete IP header,
    // full source address, account and destination against this authenticated virtual port.
    const auto host = std::to_integer<unsigned>(data[15]);
    if (map.directory && !map.directory->contains(host))
    {
        return {};
    }
    if (auto sender = map.remote[host])
    {
        auto dst = routes_.forward(*sender, data);
        if (dst && *dst < local_count_ && map.local.test(*dst))
        {
            return dst;
        }
    }
    return {};
}
} // namespace tau::edge::services::vnet
