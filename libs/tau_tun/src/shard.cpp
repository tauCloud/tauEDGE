// flow_shard(): which stack instance handles a flow.
#include <tau/tun/packet.hpp>
#include <tau/tun/stack.hpp>

#include <cstring>

namespace tau::tun
{
namespace
{
std::uint64_t mix(std::uint64_t h, std::uint64_t value) noexcept
{
    // splitmix64 finaliser over the running state.
    h ^= value + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
    h ^= h >> 30;
    h *= 0xbf58476d1ce4e5b9ULL;
    h ^= h >> 27;
    h *= 0x94d049bb133111ebULL;
    h ^= h >> 31;
    return h;
}

std::uint64_t mix_address(std::uint64_t h, const ip_address& address) noexcept
{
    std::uint64_t high = 0;
    std::uint64_t low = 0;
    std::memcpy(&high, address.bytes.data(), 8);
    std::memcpy(&low, address.bytes.data() + 8, 8);
    return mix(mix(h, high), low ^ static_cast<std::uint64_t>(address.version));
}

std::size_t reduce(std::uint64_t h, std::size_t count) noexcept
{
    return count <= 1 ? 0 : static_cast<std::size_t>(h % count);
}

std::size_t by_addresses(const ip_address& device_side, const ip_address& remote, std::size_t count) noexcept
{
    return reduce(mix_address(mix_address(1, device_side), remote), count);
}

std::uint16_t read16(const std::byte* at) noexcept
{
    return static_cast<std::uint16_t>((std::to_integer<unsigned>(at[0]) << 8) | std::to_integer<unsigned>(at[1]));
}

// The flow an ICMP error quotes: the invoking packet went from the stack (as `remote`) to the device.
std::size_t quoted(ip_version version, std::span<const std::byte> body, std::size_t count) noexcept
{
    if (body.size() < 4)
    {
        return 0;
    }
    const auto inner = body.subspan(4);
    ip_address source;
    ip_address destination;
    source.version = destination.version = version;
    std::size_t header = 0;
    std::uint8_t protocol = 0;
    if (version == ip_version::v4)
    {
        if (inner.size() < 20)
        {
            return 0;
        }
        header = (std::to_integer<std::size_t>(inner[0]) & 0x0f) * 4;
        protocol = std::to_integer<std::uint8_t>(inner[9]);
        std::memcpy(source.bytes.data(), inner.data() + 12, 4);
        std::memcpy(destination.bytes.data(), inner.data() + 16, 4);
        const bool fragment = (read16(inner.data() + 6) & 0x3fff) != 0;
        if (fragment)
        {
            return by_addresses(destination, source, count);
        }
    }
    else
    {
        if (inner.size() < 40)
        {
            return 0;
        }
        header = 40;
        protocol = std::to_integer<std::uint8_t>(inner[6]);
        std::memcpy(source.bytes.data(), inner.data() + 8, 16);
        std::memcpy(destination.bytes.data(), inner.data() + 24, 16);
    }
    if (protocol != ip_protocol::tcp || inner.size() < header + 4)
    {
        return by_addresses(destination, source, count);
    }
    const endpoint remote{source, read16(inner.data() + header)};
    const endpoint device_side{destination, read16(inner.data() + header + 2)};
    return flow_shard(protocol, device_side, remote, count);
}
} // namespace

std::size_t flow_shard(std::uint8_t protocol, const endpoint& device_side, const endpoint& remote,
                       std::size_t count) noexcept
{
    if (protocol != ip_protocol::tcp)
    {
        return by_addresses(device_side.address, remote.address, count);
    }
    std::uint64_t h = mix_address(mix_address(2, device_side.address), remote.address);
    h = mix(h, (static_cast<std::uint64_t>(device_side.port) << 16) | remote.port);
    return reduce(h, count);
}

std::size_t flow_shard(std::span<const std::byte> packet, std::size_t count) noexcept
{
    if (count <= 1)
    {
        return 0;
    }
    const auto ip = parse_ip(packet);
    if (!ip)
    {
        return 0;
    }
    if (ip->fragment)
    {
        return by_addresses(ip->source, ip->destination, count);
    }
    const auto& payload = ip->payload;
    if (ip->protocol == ip_protocol::tcp && payload.size() >= 4)
    {
        return flow_shard(ip_protocol::tcp, {ip->source, read16(payload.data())}, {ip->destination, read16(payload.data() + 2)},
                          count);
    }
    const bool icmp = ip->protocol == (ip->version == ip_version::v4 ? ip_protocol::icmp : ip_protocol::icmpv6);
    if (icmp && !payload.empty())
    {
        const auto type = std::to_integer<std::uint8_t>(payload[0]);
        const bool error = ip->version == ip_version::v4 ? (type == 3 || type == 11 || type == 12)
                                                         : (type >= 1 && type <= 4);
        if (error)
        {
            return quoted(ip->version, payload.subspan(4), count);
        }
    }
    return by_addresses(ip->source, ip->destination, count);
}
} // namespace tau::tun
