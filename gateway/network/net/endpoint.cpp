#include <pace/net/address.hpp>

#include <algorithm>
#include <stdexcept>

#include <tau/net/endpoint.hpp>

namespace tau::net
{
std::string format_address(std::span<const std::byte> bytes)
{
    const auto address = pace::net::ip_address::from_bytes(bytes);
    if (!address)
    {
        throw std::invalid_argument("invalid IP address width");
    }
    return address->to_string();
}

std::string format_host(const host& value)
{
    if (const auto* v4 = std::get_if<ipv4_address>(&value))
    {
        return pace::net::ip_address::from_bytes(v4->bytes)->to_string();
    }
    if (const auto* v6 = std::get_if<ipv6_address>(&value))
    {
        return pace::net::ip_address::from_bytes(v6->bytes)->to_string();
    }
    return std::get<std::string>(value);
}

std::string destination::to_string() const
{
    return pace::net::host_port{format_host(host), port}.to_string();
}

std::expected<destination, std::string> parse_destination(std::string_view text)
{
    // Bare literals and names are valid when the caller supplies a separate port.
    std::string name;
    std::uint16_t port = 0;
    if (auto endpoint = pace::net::host_port::parse(text, pace::net::port_policy::allow_zero))
    {
        name = std::move(endpoint->host);
        port = endpoint->port;
    }
    else if (pace::net::ip_address::parse(text))
    {
        name = text;
    }
    else
    {
        auto bare = pace::net::host_port::parse(std::string(text) + ":1");
        if (!bare)
        {
            return std::unexpected("invalid host or port");
        }
        name = std::move(bare->host);
    }
    if (auto ip = pace::net::ip_address::parse(name))
    {
        if (ip->family() == pace::address_family::ipv4)
        {
            ipv4_address addr;
            std::ranges::copy(ip->bytes(), addr.bytes.begin());
            return destination{addr, port};
        }
        ipv6_address addr;
        std::ranges::copy(ip->bytes(), addr.bytes.begin());
        return destination{addr, port};
    }
    return destination{std::move(name), port};
}
} // namespace tau::net
