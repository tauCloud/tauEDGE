#include <pace/net/address.hpp>

#include <algorithm>
#include <array>
#include <stdexcept>

#include <tau/net/endpoint.hpp>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

namespace tau::net
{
// PACE 1.3.8 accepts text input only. DNS RDATA and the optional TIDE wire codec
// already have network-order octets, so these two callers need a binary formatter.
std::string format_address(std::span<const std::byte> bytes)
{
    if (bytes.size() != 4 && bytes.size() != 16)
    {
        throw std::invalid_argument("invalid IP address width");
    }
    std::array<char, INET6_ADDRSTRLEN> text{};
    if (!::inet_ntop(bytes.size() == 4 ? AF_INET : AF_INET6, bytes.data(), text.data(), text.size()))
    {
        throw std::runtime_error("cannot format IP address");
    }
    return text.data();
}

std::string format_host(const host& value)
{
    if (const auto* v4 = std::get_if<ipv4_address>(&value))
    {
        return format_address(std::as_bytes(std::span(v4->bytes)));
    }
    if (const auto* v6 = std::get_if<ipv6_address>(&value))
    {
        return format_address(std::as_bytes(std::span(v6->bytes)));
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
