// Linux: default route lookup and change monitoring over rtnetlink, SO_BINDTODEVICE and SO_MARK.
// Android: VpnService.protect() keeps the tunnel's sockets out of the tunnel, and apps may not bind rtnetlink
// sockets, so only the socket options are offered there.
#if defined(__linux__)

#include "route_impl.hpp"

#ifndef __ANDROID__
#include "netlink_linux.hpp"
#endif

#include <net/if.h>

#include <cerrno>
#include <cstring>
#include <limits>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <sys/socket.h>
#include <unistd.h>

namespace tau::tun
{
namespace
{
std::error_code os_error(int value = errno) noexcept
{
    return {value, std::generic_category()};
}
} // namespace

std::expected<egress_interface, std::error_code> default_interface(ip_version version, std::uint32_t exclude_index)
{
#ifdef __ANDROID__
    (void)version;
    (void)exclude_index;
    return std::unexpected(std::make_error_code(std::errc::operation_not_supported));
#else
    detail::netlink nl;
    if (!nl.valid())
    {
        return std::unexpected(os_error());
    }
    const int family = version == ip_version::v4 ? AF_INET : AF_INET6;
    rtmsg query{};
    query.rtm_family = static_cast<unsigned char>(family);
    detail::netlink::message request(RTM_GETROUTE, NLM_F_DUMP, &query, sizeof(query));

    std::optional<egress_interface> best;
    std::uint32_t best_metric = std::numeric_limits<std::uint32_t>::max();
    const auto error = nl.dump(request, [&](const nlmsghdr& message) {
        if (message.nlmsg_type != RTM_NEWROUTE)
        {
            return;
        }
        const auto* route = static_cast<const rtmsg*>(NLMSG_DATA(&message));
        if (route->rtm_family != family || route->rtm_dst_len != 0 || route->rtm_type != RTN_UNICAST ||
            (route->rtm_flags & (RTNH_F_DEAD | RTNH_F_LINKDOWN)))
        {
            return;
        }
        std::uint32_t table = route->rtm_table;
        std::uint32_t index = 0;
        std::uint32_t metric = 0;
        std::optional<ip_address> gateway;
        const auto read_gateway = [&](const rtattr& attribute) {
            const auto size = static_cast<std::size_t>(RTA_PAYLOAD(&attribute));
            if (size == (version == ip_version::v4 ? 4u : 16u))
            {
                ip_address address;
                address.version = version;
                std::memcpy(address.bytes.data(), RTA_DATA(&attribute), size);
                gateway = address;
            }
        };
        detail::for_each_attribute(message, sizeof(rtmsg), [&](const rtattr& attribute) {
            switch (attribute.rta_type)
            {
            case RTA_TABLE:
                std::memcpy(&table, RTA_DATA(&attribute), sizeof(table));
                break;
            case RTA_OIF:
                std::memcpy(&index, RTA_DATA(&attribute), sizeof(index));
                break;
            case RTA_PRIORITY:
                std::memcpy(&metric, RTA_DATA(&attribute), sizeof(metric));
                break;
            case RTA_GATEWAY:
                read_gateway(attribute);
                break;
            case RTA_MULTIPATH: {
                // ECMP default route: use its first next hop.
                if (index != 0 || static_cast<std::size_t>(RTA_PAYLOAD(&attribute)) < sizeof(rtnexthop))
                {
                    break;
                }
                const auto* hop = static_cast<const rtnexthop*>(RTA_DATA(&attribute));
                index = static_cast<std::uint32_t>(hop->rtnh_ifindex);
                int remaining = static_cast<int>(hop->rtnh_len) - static_cast<int>(RTNH_LENGTH(0));
                for (auto* inner = reinterpret_cast<const rtattr*>(RTNH_DATA(hop)); RTA_OK(inner, remaining);
                     inner = RTA_NEXT(inner, remaining))
                {
                    if (inner->rta_type == RTA_GATEWAY)
                    {
                        read_gateway(*inner);
                    }
                }
                break;
            }
            default:
                break;
            }
        });
        if (table != RT_TABLE_MAIN || index == 0 || index == exclude_index || metric >= best_metric)
        {
            return;
        }
        char name[IF_NAMESIZE] = {};
        if (!::if_indextoname(index, name))
        {
            return;
        }
        best_metric = metric;
        best = egress_interface{name, index, gateway};
    });
    if (error)
    {
        return std::unexpected(error);
    }
    if (!best)
    {
        return std::unexpected(std::make_error_code(std::errc::network_unreachable));
    }
    return *best;
#endif
}

std::error_code bind_to_interface(native_socket socket, ip_version, std::uint32_t interface_index)
{
    char name[IF_NAMESIZE] = {};
    if (!::if_indextoname(interface_index, name))
    {
        return os_error();
    }
    if (::setsockopt(socket, SOL_SOCKET, SO_BINDTODEVICE, name, static_cast<socklen_t>(std::strlen(name))) < 0)
    {
        return os_error();
    }
    return {};
}

std::error_code set_socket_mark(native_socket socket, std::uint32_t mark)
{
    if (::setsockopt(socket, SOL_SOCKET, SO_MARK, &mark, sizeof(mark)) < 0)
    {
        return os_error();
    }
    return {};
}

route_monitor::implementation::~implementation()
{
    if (handle >= 0)
    {
        ::close(handle);
    }
}

namespace detail
{
std::expected<std::unique_ptr<route_monitor::implementation>, std::error_code> create_route_monitor()
{
#ifdef __ANDROID__
    return std::unexpected(std::make_error_code(std::errc::operation_not_supported));
#else
    auto impl = std::make_unique<route_monitor::implementation>();
    impl->handle = ::socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (impl->handle < 0)
    {
        return std::unexpected(os_error());
    }
    sockaddr_nl local{};
    local.nl_family = AF_NETLINK;
    local.nl_groups = RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR | RTMGRP_IPV4_ROUTE | RTMGRP_IPV6_ROUTE;
    if (::bind(impl->handle, reinterpret_cast<sockaddr*>(&local), sizeof(local)) < 0)
    {
        return std::unexpected(os_error());
    }
    return impl;
#endif
}

bool drain_monitor(route_monitor::implementation& impl) noexcept
{
    bool changed = false;
    alignas(nlmsghdr) std::byte buffer[16384];
    for (;;)
    {
        const ssize_t received = ::recv(impl.handle, buffer, sizeof(buffer), MSG_DONTWAIT);
        if (received > 0)
        {
            changed = true;
            continue;
        }
        if (received < 0 && errno == EINTR)
        {
            continue;
        }
        if (received < 0 && errno == ENOBUFS)
        {
            changed = true; // notifications were lost: assume everything changed
            continue;
        }
        return changed;
    }
}
} // namespace detail
} // namespace tau::tun

#endif
