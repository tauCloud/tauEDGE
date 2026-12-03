#pragma once

// Internal: interface routes through a PF_ROUTE socket (macOS and FreeBSD), the same messages
// `route add -net <prefix> -interface <ifname>` sends.

#if defined(__APPLE__) || defined(__FreeBSD__)

#include "device_impl.hpp"

#include <cerrno>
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

inline std::error_code add_interface_route(const ip_prefix& prefix, std::uint32_t index)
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
    sockaddr_dl gateway{};
    gateway.sdl_len = sizeof(sockaddr_dl);
    gateway.sdl_family = AF_LINK;
    gateway.sdl_index = static_cast<unsigned short>(index);

    alignas(rt_msghdr) std::byte buffer[sizeof(rt_msghdr) + 3 * sizeof(sockaddr_storage)]{};
    auto* header = reinterpret_cast<rt_msghdr*>(buffer);
    header->rtm_version = RTM_VERSION;
    header->rtm_type = RTM_ADD;
    header->rtm_flags = RTF_UP | RTF_STATIC;
    header->rtm_addrs = RTA_DST | RTA_GATEWAY | RTA_NETMASK;
    header->rtm_seq = 1;
    std::size_t offset = sizeof(rt_msghdr);
    std::memcpy(buffer + offset, &destination, destination_length);
    offset += round_up(destination_length);
    std::memcpy(buffer + offset, &gateway, sizeof(gateway));
    offset += round_up(sizeof(gateway));
    std::memcpy(buffer + offset, &netmask, netmask_length);
    offset += round_up(netmask_length);
    header->rtm_msglen = static_cast<unsigned short>(offset);

    const int fd = ::socket(PF_ROUTE, SOCK_RAW, AF_UNSPEC);
    if (fd < 0)
    {
        return {errno, std::generic_category()};
    }
    std::error_code result;
    if (::write(fd, buffer, offset) < 0 && errno != EEXIST)
    {
        result = {errno, std::generic_category()};
    }
    ::close(fd);
    return result;
}
} // namespace tau::tun::detail

#endif
