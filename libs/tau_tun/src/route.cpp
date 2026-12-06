// Platform-independent parts of route.hpp: prefix subtraction and the route_monitor handle.

#include "route_impl.hpp"

#include <algorithm>

namespace tau::tun
{
namespace
{
std::uint8_t max_length(ip_version version) noexcept
{
    return version == ip_version::v4 ? 32 : 128;
}

bool covers(const ip_prefix& outer, const ip_prefix& inner) noexcept
{
    return outer.address.version == inner.address.version && outer.length <= inner.length &&
           outer.contains(inner.address);
}

/// The two halves of a prefix one bit longer.
std::pair<ip_prefix, ip_prefix> split(const ip_prefix& prefix) noexcept
{
    ip_prefix low = prefix;
    low.length = static_cast<std::uint8_t>(prefix.length + 1);
    ip_prefix high = low;
    high.address.bytes[prefix.length / 8] |= static_cast<std::uint8_t>(0x80u >> (prefix.length % 8));
    return {low, high};
}

void subtract(const ip_prefix& prefix, std::span<const ip_prefix> exclude, std::vector<ip_prefix>& out)
{
    bool overlaps = false;
    for (const auto& e : exclude)
    {
        if (covers(e, prefix))
        {
            return; // entirely excluded
        }
        overlaps = overlaps || covers(prefix, e);
    }
    if (!overlaps)
    {
        out.push_back(prefix);
        return;
    }
    // Some exclusion lies strictly inside: keep the halves that it does not cover. Depth is bounded by the
    // prefix length, so this recursion is at most 128 deep.
    const auto [low, high] = split(prefix);
    subtract(low, exclude, out);
    subtract(high, exclude, out);
}

/// Host bits cleared, lengths clamped, prefixes inside others removed, sorted.
std::vector<ip_prefix> normalize(std::span<const ip_prefix> prefixes)
{
    std::vector<ip_prefix> list;
    list.reserve(prefixes.size());
    for (auto prefix : prefixes)
    {
        prefix.length = std::min(prefix.length, max_length(prefix.address.version));
        list.push_back(prefix.network());
    }
    // Shorter prefixes first within one address, so a covering prefix precedes what it covers.
    std::ranges::sort(list, [](const ip_prefix& a, const ip_prefix& b) {
        if (a.address != b.address)
        {
            return a.address < b.address;
        }
        return a.length < b.length;
    });
    std::vector<ip_prefix> out;
    for (const auto& prefix : list)
    {
        if (out.empty() || !covers(out.back(), prefix))
        {
            out.push_back(prefix);
        }
    }
    return out;
}
} // namespace

std::vector<ip_prefix> subtract_prefixes(std::span<const ip_prefix> include, std::span<const ip_prefix> exclude)
{
    const auto included = normalize(include);
    const auto excluded = normalize(exclude);
    std::vector<ip_prefix> out;
    for (const auto& prefix : included)
    {
        subtract(prefix, excluded, out);
    }
    std::ranges::sort(out);
    return out;
}

namespace detail
{
std::vector<ip_prefix> device_routes(const device_config& config)
{
    auto routes = subtract_prefixes(config.routes, config.excluded_routes);
    if (config.policy_routing)
    {
        return routes; // a table of their own: /0 is fine
    }
    std::vector<ip_prefix> out;
    out.reserve(routes.size() + 2);
    for (const auto& prefix : routes)
    {
        if (prefix.length == 0)
        {
            const auto [low, high] = split(prefix);
            out.push_back(low);
            out.push_back(high);
        }
        else
        {
            out.push_back(prefix);
        }
    }
    return out;
}
} // namespace detail

route_monitor::route_monitor(std::unique_ptr<implementation> impl) noexcept
    : impl_(std::move(impl))
{
}

route_monitor::route_monitor(route_monitor&&) noexcept = default;
route_monitor& route_monitor::operator=(route_monitor&&) noexcept = default;
route_monitor::~route_monitor() = default;

std::expected<route_monitor, std::error_code> route_monitor::create()
{
    auto impl = detail::create_route_monitor();
    if (!impl)
    {
        return std::unexpected(impl.error());
    }
    return route_monitor(std::move(*impl));
}

native_handle route_monitor::wait_handle() const noexcept
{
    return impl_->handle;
}

bool route_monitor::drain() noexcept
{
    return impl_ && detail::drain_monitor(*impl_);
}
} // namespace tau::tun
