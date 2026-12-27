#include <pace/net/address.hpp>

#include <algorithm>

#include <tau/net/normalize.hpp>

namespace tau::net
{
std::string unmap_ipv4(std::string address)
{
    if (address.contains(':'))
    {
        if (auto ip = pace::net::ip_address::parse(address);
            ip && ip->unmapped().family() == pace::address_family::ipv4)
        {
            return ip->unmapped().to_string();
        }
    }
    return address;
}

bool is_unspecified_host(std::string_view host)
{
    if (host.empty())
    {
        return true;
    }
    const auto address = pace::net::ip_address::parse(host);
    return address && std::ranges::all_of(address->unmapped().bytes(), [](std::uint8_t byte) { return byte == 0; });
}

bool same_host(std::string_view a, std::string_view b)
{
    if (a == b)
    {
        return true;
    }
    const auto left = pace::net::ip_address::parse(a);
    const auto right = pace::net::ip_address::parse(b);
    return left && right && left->unmapped() == right->unmapped();
}

bool is_numeric_host(std::string_view host)
{
    return pace::net::ip_address::parse(host).has_value();
}
} // namespace tau::net
