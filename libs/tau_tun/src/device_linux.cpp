// Linux TUN devices: /dev/net/tun plus rtnetlink for MTU, link state, addresses and routes.
// Android shares the descriptor I/O and open_queue(), but its interface is created by VpnService.
#if defined(__linux__)

#include "device_impl.hpp"
#include "netlink_linux.hpp"

// <net/if.h> before the kernel headers so glibc's libc-compat suppresses duplicate definitions.
#include <net/if.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <linux/fib_rules.h>
#include <linux/if_tun.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <sys/ioctl.h>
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

std::expected<int, std::error_code> open_tun_queue(std::string& name, bool multi_queue)
{
    const int fd = ::open("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0)
    {
        return std::unexpected(os_error());
    }
    ifreq request{};
    request.ifr_flags = static_cast<short>(IFF_TUN | IFF_NO_PI | (multi_queue ? IFF_MULTI_QUEUE : 0));
    std::strncpy(request.ifr_name, name.empty() ? "tau%d" : name.c_str(), IFNAMSIZ - 1);
    if (::ioctl(fd, TUNSETIFF, &request) < 0)
    {
        const auto error = os_error();
        ::close(fd);
        return std::unexpected(error);
    }
    name = request.ifr_name;
    return fd;
}

#ifndef __ANDROID__
using detail::netlink;

int address_family(ip_version version) noexcept
{
    return version == ip_version::v4 ? AF_INET : AF_INET6;
}

// The two rules of linux_policy_routing: "lookup main suppress_prefixlength 0" at `priority`, then
// "not fwmark <mark> lookup <table>" at `priority + 1`. The same message adds and deletes a rule.
netlink::message policy_rule(std::uint16_t type, int family, const linux_policy_routing& policy, bool suppress)
{
    const std::uint32_t table = suppress ? RT_TABLE_MAIN : policy.table;
    fib_rule_hdr header{};
    header.family = static_cast<std::uint8_t>(family);
    header.action = FR_ACT_TO_TBL;
    header.table = static_cast<std::uint8_t>(table < 256 ? table : RT_TABLE_UNSPEC);
    header.flags = suppress ? 0 : FIB_RULE_INVERT;
    netlink::message message(type, type == RTM_NEWRULE ? NLM_F_CREATE | NLM_F_EXCL : 0, &header, sizeof(header));
    message.attribute_u32(FRA_PRIORITY, policy.priority + (suppress ? 0 : 1));
    message.attribute_u32(FRA_TABLE, table);
    if (suppress)
    {
        message.attribute_u32(FRA_SUPPRESS_PREFIXLEN, 0);
    }
    else
    {
        message.attribute_u32(FRA_FWMARK, policy.fwmark);
        message.attribute_u32(FRA_FWMASK, 0xffffffff);
    }
    return message;
}

// Removes this policy's rules for both families, including duplicates left by processes that crashed.
void remove_policy_rules(const linux_policy_routing& policy) noexcept
{
    netlink nl;
    if (!nl.valid())
    {
        return;
    }
    for (int family : {AF_INET, AF_INET6})
    {
        for (bool suppress : {true, false})
        {
            for (int attempt = 0; attempt < 64; ++attempt) // stops at ENOENT (or EAFNOSUPPORT without IPv6)
            {
                auto message = policy_rule(RTM_DELRULE, family, policy, suppress);
                if (nl.request(message))
                {
                    break;
                }
            }
        }
    }
}

std::error_code add_policy_rules(const linux_policy_routing& policy, const std::vector<ip_prefix>& routes)
{
    netlink nl;
    if (!nl.valid())
    {
        return os_error();
    }
    for (auto version : {ip_version::v4, ip_version::v6})
    {
        const bool used = std::ranges::any_of(routes, [&](const ip_prefix& p) { return p.address.version == version; });
        if (!used)
        {
            continue;
        }
        for (bool suppress : {true, false})
        {
            auto message = policy_rule(RTM_NEWRULE, address_family(version), policy, suppress);
            if (auto error = nl.request(message))
            {
                return error;
            }
        }
    }
    return {};
}

std::error_code configure(const device_config& config, std::uint32_t index)
{
    netlink nl;
    if (!nl.valid())
    {
        return os_error();
    }
    {
        ifinfomsg link{};
        link.ifi_family = AF_UNSPEC;
        link.ifi_index = static_cast<int>(index);
        link.ifi_flags = IFF_UP;
        link.ifi_change = IFF_UP;
        netlink::message request(RTM_NEWLINK, 0, &link, sizeof(link));
        request.attribute_u32(IFLA_MTU, config.mtu);
        if (auto error = nl.request(request))
        {
            return error;
        }
    }
    for (const auto& prefix : config.addresses)
    {
        const bool v4 = prefix.address.version == ip_version::v4;
        ifaddrmsg address{};
        address.ifa_family = static_cast<unsigned char>(address_family(prefix.address.version));
        address.ifa_prefixlen = prefix.length;
        address.ifa_flags = v4 ? 0 : IFA_F_NODAD; // no duplicate detection on a point-to-point tunnel
        address.ifa_scope = RT_SCOPE_UNIVERSE;
        address.ifa_index = index;
        netlink::message request(RTM_NEWADDR, NLM_F_CREATE | NLM_F_REPLACE, &address, sizeof(address));
        request.attribute(IFA_LOCAL, prefix.address.bytes.data(), prefix.address.size());
        request.attribute(IFA_ADDRESS, prefix.address.bytes.data(), prefix.address.size());
        if (auto error = nl.request(request))
        {
            return error;
        }
    }
    const std::uint32_t table = config.policy_routing ? config.policy_routing->table : RT_TABLE_MAIN;
    for (const auto& prefix : config.routes) // already normalized by device::create()
    {
        rtmsg route{};
        route.rtm_family = static_cast<unsigned char>(address_family(prefix.address.version));
        route.rtm_dst_len = prefix.length;
        route.rtm_table = static_cast<unsigned char>(table < 256 ? table : RT_TABLE_UNSPEC);
        route.rtm_protocol = RTPROT_STATIC;
        route.rtm_scope = RT_SCOPE_LINK;
        route.rtm_type = RTN_UNICAST;
        netlink::message request(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_REPLACE, &route, sizeof(route));
        request.attribute(RTA_DST, prefix.address.bytes.data(), prefix.address.size());
        request.attribute_u32(RTA_OIF, index);
        request.attribute_u32(RTA_TABLE, table);
        if (auto error = nl.request(request))
        {
            return error;
        }
    }
    return {};
}
#endif
} // namespace

namespace detail
{
std::expected<implementation_ptr, std::error_code> create_device(const device_config& config)
{
#ifdef __ANDROID__
    (void)config;
    return std::unexpected(std::make_error_code(std::errc::operation_not_supported)); // VpnService owns creation
#else
    std::string name = config.name;
    // Always multi-queue capable so open_queue() can add readers later.
    auto fd = open_tun_queue(name, true);
    if (!fd)
    {
        return std::unexpected(fd.error());
    }
    auto impl = std::make_unique<device::implementation>();
    impl->handle = *fd;
    impl->name = name;
    impl->mtu = config.mtu;
    impl->index = ::if_nametoindex(name.c_str());
    if (impl->index == 0)
    {
        const auto error = os_error();
        close_device(*impl);
        return std::unexpected(error);
    }
    if (config.policy_routing)
    {
        const auto policy = *config.policy_routing;
        remove_policy_rules(policy); // left behind by a process that crashed
        impl->on_close = [policy] { remove_policy_rules(policy); };
    }
    std::error_code error = configure(config, impl->index);
    if (!error && config.policy_routing)
    {
        error = add_policy_rules(*config.policy_routing, config.routes);
    }
    if (error)
    {
        close_device(*impl); // a non-persistent interface disappears with its last queue, routes included
        return std::unexpected(error);
    }
    return impl;
#endif
}
} // namespace detail

std::expected<device, std::error_code> device::open_queue() const
{
    if (!impl_ || impl_->name.empty())
    {
        return std::unexpected(std::make_error_code(std::errc::operation_not_supported));
    }
    std::string name = impl_->name;
    auto fd = open_tun_queue(name, true);
    if (!fd)
    {
        return std::unexpected(fd.error());
    }
    auto impl = std::make_unique<implementation>();
    impl->handle = *fd;
    impl->name = name;
    impl->mtu = impl_->mtu;
    impl->index = impl_->index;
    return device(std::move(impl));
}
} // namespace tau::tun

#endif
