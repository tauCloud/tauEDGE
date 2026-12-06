#pragma once

// Internal: interface routes through a PF_ROUTE socket (macOS and FreeBSD), the same messages
// `route add -net <prefix> -interface <ifname>` sends.

#if defined(__APPLE__) || defined(__FreeBSD__)

#include "device_impl.hpp"

#include <cerrno>
#include <expected>
#include <optional>
#include <cstring>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/route.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

namespace tau::tun::detail
{
inline void fill_sockaddr(const ip_address& address, sockaddr_storage& out, socklen_t& length)
{
    std::memset(&out, 0, sizeof(out));
    if (address.version == ip_version::v4)
    {
        auto* in = reinterpret_cast<sockaddr_in*>(&out);
        in->sin_len = sizeof(sockaddr_in);
        in->sin_family = AF_INET;
        std::memcpy(&in->sin_addr, address.bytes.data(), 4);
        length = sizeof(sockaddr_in);
    }
    else
    {
        auto* in6 = reinterpret_cast<sockaddr_in6*>(&out);
        in6->sin6_len = sizeof(sockaddr_in6);
        in6->sin6_family = AF_INET6;
        std::memcpy(&in6->sin6_addr, address.bytes.data(), 16);
        length = sizeof(sockaddr_in6);
    }
}

/// One PF_ROUTE request for `prefix`: through `gateway` when given (RTF_GATEWAY unless it is a link address),
/// otherwise through interface `index`. `scoped` adds RTF_IFSCOPE with `index` as the scope (macOS).
inline std::error_code route_request(int type, const ip_prefix& prefix, std::uint32_t index,
                                     const sockaddr_storage* gateway, bool scoped)
{
#if defined(__APPLE__)
    constexpr std::size_t align = sizeof(std::uint32_t); // Darwin aligns route sockaddrs to 32 bits
#else
    constexpr std::size_t align = sizeof(long);
#endif
    const auto round_up = [](std::size_t size) { return size > 0 ? 1 + ((size - 1) | (align - 1)) : align; };

    const auto network = prefix.network();
    sockaddr_storage destination{};
    sockaddr_storage netmask{};
    socklen_t destination_length = 0;
    socklen_t netmask_length = 0;
    fill_sockaddr(network.address, destination, destination_length);
    ip_address mask;
    mask.version = network.address.version;
    mask.bytes = prefix_mask(network.address.version, network.length);
    fill_sockaddr(mask, netmask, netmask_length);
    sockaddr_storage next_hop{};
    if (gateway)
    {
        next_hop = *gateway;
    }
    else
    {
        auto* link = reinterpret_cast<sockaddr_dl*>(&next_hop);
        link->sdl_len = sizeof(sockaddr_dl);
        link->sdl_family = AF_LINK;
        link->sdl_index = static_cast<unsigned short>(index);
    }
    const std::size_t next_hop_length = reinterpret_cast<const sockaddr*>(&next_hop)->sa_len;

    alignas(rt_msghdr) std::byte buffer[sizeof(rt_msghdr) + 3 * sizeof(sockaddr_storage)]{};
    auto* header = reinterpret_cast<rt_msghdr*>(buffer);
    header->rtm_version = RTM_VERSION;
    header->rtm_type = static_cast<unsigned char>(type);
    header->rtm_flags = RTF_UP | RTF_STATIC;
    if (gateway && next_hop.ss_family != AF_LINK)
    {
        header->rtm_flags |= RTF_GATEWAY;
    }
#if defined(__APPLE__)
    if (scoped)
    {
        header->rtm_flags |= RTF_IFSCOPE;
        header->rtm_index = static_cast<unsigned short>(index);
    }
#else
    (void)scoped;
#endif
    header->rtm_addrs = RTA_DST | RTA_GATEWAY | RTA_NETMASK;
    header->rtm_seq = 1;
    std::size_t offset = sizeof(rt_msghdr);
    std::memcpy(buffer + offset, &destination, destination_length);
    offset += round_up(destination_length);
    std::memcpy(buffer + offset, &next_hop, next_hop_length);
    offset += round_up(next_hop_length);
    std::memcpy(buffer + offset, &netmask, netmask_length);
    offset += round_up(netmask_length);
    header->rtm_msglen = static_cast<unsigned short>(offset);

    const int fd = ::socket(PF_ROUTE, SOCK_RAW, AF_UNSPEC);
    if (fd < 0)
    {
        return {errno, std::generic_category()};
    }
    std::error_code result;
    if (::write(fd, buffer, offset) < 0)
    {
        result = {errno, std::generic_category()};
    }
    ::close(fd);
    return result;
}

inline std::error_code add_interface_route(const ip_prefix& prefix, std::uint32_t index)
{
    auto error = route_request(RTM_ADD, prefix, index, nullptr, false);
    return error == std::errc::file_exists ? std::error_code{} : error;
}

inline std::error_code delete_interface_route(const ip_prefix& prefix, std::uint32_t index)
{
    auto error = route_request(RTM_DELETE, prefix, index, nullptr, false);
    return error == std::errc::no_such_process ? std::error_code{} : error; // ESRCH: already gone
}

/// device::set_routes() for interface routes through `index`.
inline std::error_code change_interface_routes(std::uint32_t index, const std::vector<ip_prefix>& add,
                                               const std::vector<ip_prefix>& remove)
{
    for (const auto& prefix : add)
    {
        if (auto error = add_interface_route(prefix, index))
        {
            return error;
        }
    }
    for (const auto& prefix : remove)
    {
        if (auto error = delete_interface_route(prefix, index))
        {
            return error;
        }
    }
    return {};
}

/// The system's (unscoped) default route: its interface and raw next hop, with a link-local IPv6 gateway
/// still carrying the kernel's embedded scope. Implemented in route_bsd.cpp.
struct bsd_default_route
{
    std::uint32_t index = 0;
    std::optional<sockaddr_storage> gateway;
};
std::expected<bsd_default_route, std::error_code> find_default_route(ip_version version, std::uint32_t exclude_index);
} // namespace tau::tun::detail

#endif
