#include "device_impl.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cstdint>
#include <format>
#include <optional>
#include <string>
#include <string_view>

namespace tau::tun
{
namespace detail
{
std::array<std::uint8_t, 16> prefix_mask(ip_version version, std::uint8_t length) noexcept
{
    std::array<std::uint8_t, 16> mask{};
    const std::size_t bits = std::min<std::size_t>(length, version == ip_version::v4 ? 32 : 128);
    for (std::size_t i = 0; i < bits / 8; ++i)
    {
        mask[i] = 0xff;
    }
    if (bits % 8)
    {
        mask[bits / 8] = static_cast<std::uint8_t>(0xff << (8 - bits % 8));
    }
    return mask;
}
} // namespace detail

std::optional<ip_prefix> ip_prefix::parse(std::string_view text)
{
    const auto slash = text.find('/');
    auto address = ip_address::parse(text.substr(0, slash));
    if (!address)
    {
        return std::nullopt;
    }
    const unsigned maximum = address->version == ip_version::v4 ? 32 : 128;
    unsigned length = maximum;
    if (slash != std::string_view::npos)
    {
        const auto digits = text.substr(slash + 1);
        const auto [next, error] = std::from_chars(digits.data(), digits.data() + digits.size(), length);
        if (digits.empty() || error != std::errc{} || next != digits.data() + digits.size() || length > maximum)
        {
            return std::nullopt;
        }
    }
    return ip_prefix{*address, static_cast<std::uint8_t>(length)};
}

std::string ip_prefix::to_string() const
{
    return std::format("{}/{}", address.to_string(), length);
}

ip_prefix ip_prefix::network() const noexcept
{
    const auto mask = detail::prefix_mask(address.version, length);
    ip_prefix result = *this;
    for (std::size_t i = 0; i < 16; ++i)
    {
        result.address.bytes[i] &= mask[i];
    }
    return result;
}

bool ip_prefix::contains(const ip_address& other) const noexcept
{
    if (other.version != address.version)
    {
        return false;
    }
    const auto mask = detail::prefix_mask(address.version, length);
    for (std::size_t i = 0; i < 16; ++i)
    {
        if ((other.bytes[i] & mask[i]) != (address.bytes[i] & mask[i]))
        {
            return false;
        }
    }
    return true;
}

} // namespace tau::tun
