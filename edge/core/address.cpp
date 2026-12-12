#include <algorithm>
#include <array>
#include <cstdint>
#include <optional>

#include <edge/core/detail/address.hpp>
#include <tau/tun/address.hpp>

namespace tau::edge::detail
{
namespace
{
/// IPv4-mapped IPv6 addresses as plain IPv4, so both spellings compare equal.
std::optional<tau::tun::ip_address> parse_normalized(std::string_view host)
{
    auto address = tau::tun::ip_address::parse(host);
    if (address && address->version == tau::tun::ip_version::v6)
    {
        constexpr std::array<std::uint8_t, 12> mapped{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
        if (std::equal(mapped.begin(), mapped.end(), address->bytes.begin()))
        {
            return tau::tun::ip_address::v4(
                address->bytes[12],
                address->bytes[13],
                address->bytes[14],
                address->bytes[15]
            );
        }
    }
    return address;
}
} // namespace

std::string unmap_ipv4(std::string address)
{
    constexpr std::string_view prefix = "::ffff:";
    if (address.size() > prefix.size() && address.starts_with(prefix)
        && address.find('.', prefix.size()) != std::string::npos)
    {
        address.erase(0, prefix.size());
    }
    return address;
}

bool is_unspecified_host(std::string_view host)
{
    if (host.empty())
    {
        return true;
    }
    const auto address = parse_normalized(host);
    return address && std::ranges::all_of(address->view(), [](std::uint8_t byte) { return byte == 0; });
}

bool same_host(std::string_view a, std::string_view b)
{
    const auto left = parse_normalized(a);
    const auto right = parse_normalized(b);
    if (left && right)
    {
        return *left == *right;
    }
    return !left && !right && a == b;
}

bool is_numeric_host(std::string_view host)
{
    return tau::tun::ip_address::parse(host).has_value();
}
} // namespace tau::edge::detail
