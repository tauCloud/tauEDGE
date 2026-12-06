// Linux TUN devices: /dev/net/tun plus rtnetlink for MTU, link state, addresses and routes.
// Android shares the descriptor I/O and open_queue(), but its interface is created by VpnService.
#if defined(__linux__)

#include "device_impl.hpp"
#include "gso.hpp"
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
#include <sys/uio.h>
#include <unistd.h>

namespace tau::tun
{
namespace
{
std::error_code os_error(int value = errno) noexcept
{
    return {value, std::generic_category()};
}

std::expected<int, std::error_code> open_tun_queue(std::string& name, bool multi_queue, bool vnet_header = false)
{
    const int fd = ::open("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0)
    {
        return std::unexpected(os_error());
    }
    ifreq request{};
    request.ifr_flags = static_cast<short>(IFF_TUN | IFF_NO_PI | (multi_queue ? IFF_MULTI_QUEUE : 0) |
                                           (vnet_header ? IFF_VNET_HDR : 0));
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

// Whether this kernel's TUN driver takes IFF_VNET_HDR (Linux 2.6.27+, but containers may filter ioctls).
bool vnet_header_supported()
{
    const int fd = ::open("/dev/net/tun", O_RDWR | O_CLOEXEC);
    if (fd < 0)
    {
        return false;
    }
    unsigned int features = 0;
    const bool ok = ::ioctl(fd, TUNGETFEATURES, &features) == 0 && (features & IFF_VNET_HDR);
    ::close(fd);
    return ok;
}

std::error_code errno_code(int value = errno) noexcept
{
    if (value == EAGAIN || value == EWOULDBLOCK || value == ENOBUFS)
    {
        return std::make_error_code(std::errc::operation_would_block);
    }
    return {value, std::generic_category()};
}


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

// Add (RTM_NEWROUTE) or delete (RTM_DELROUTE) an on-link route through interface `index` in `table`.
std::error_code change_route(netlink& nl, std::uint16_t type, const ip_prefix& prefix, std::uint32_t index,
                             std::uint32_t table)
{
    rtmsg route{};
    route.rtm_family = static_cast<unsigned char>(address_family(prefix.address.version));
    route.rtm_dst_len = prefix.length;
    route.rtm_table = static_cast<unsigned char>(table < 256 ? table : RT_TABLE_UNSPEC);
    route.rtm_protocol = type == RTM_NEWROUTE ? RTPROT_STATIC : RTPROT_UNSPEC;
    // A delete matches any scope with RT_SCOPE_NOWHERE, as `ip route del` sends.
    route.rtm_scope = type == RTM_NEWROUTE ? RT_SCOPE_LINK : RT_SCOPE_NOWHERE;
    route.rtm_type = RTN_UNICAST;
    netlink::message request(type, type == RTM_NEWROUTE ? NLM_F_CREATE | NLM_F_REPLACE : 0, &route, sizeof(route));
    const auto network = prefix.network();
    request.attribute(RTA_DST, network.address.bytes.data(), network.address.size());
    request.attribute_u32(RTA_OIF, index);
    request.attribute_u32(RTA_TABLE, table);
    return nl.request(request);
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
        if (auto error = change_route(nl, RTM_NEWROUTE, prefix, index, table))
        {
            return error;
        }
    }
    return {};
}

bool uses(const std::vector<ip_prefix>& routes, ip_version version)
{
    return std::ranges::any_of(routes, [&](const ip_prefix& p) { return p.address.version == version; });
}

// device::set_routes(): routes first, then the policy rules of address families that gained or lost routes.
std::error_code update_routes(std::uint32_t index, const std::optional<linux_policy_routing>& policy,
                              const std::vector<ip_prefix>& add, const std::vector<ip_prefix>& remove,
                              const std::vector<ip_prefix>& all)
{
    netlink nl;
    if (!nl.valid())
    {
        return os_error();
    }
    const std::uint32_t table = policy ? policy->table : RT_TABLE_MAIN;
    for (const auto& prefix : add)
    {
        if (auto error = change_route(nl, RTM_NEWROUTE, prefix, index, table))
        {
            return error;
        }
    }
    if (policy)
    {
        // Rules for a family that has no rules yet: there were no routes of that family before.
        std::vector<ip_prefix> before = all;
        std::erase_if(before, [&](const ip_prefix& p) { return std::ranges::find(add, p) != add.end(); });
        before.insert(before.end(), remove.begin(), remove.end());
        for (auto version : {ip_version::v4, ip_version::v6})
        {
            if (uses(all, version) && !uses(before, version))
            {
                for (bool suppress : {true, false})
                {
                    auto message = policy_rule(RTM_NEWRULE, address_family(version), *policy, suppress);
                    if (auto error = nl.request(message); error && error != std::errc::file_exists)
                    {
                        return error;
                    }
                }
            }
        }
    }
    for (const auto& prefix : remove)
    {
        auto error = change_route(nl, RTM_DELROUTE, prefix, index, table);
        if (error && error != std::errc::no_such_process && error != std::errc::no_such_file_or_directory)
        {
            return error; // ESRCH/ENOENT: already gone (the interface went down, someone else removed it)
        }
    }
    if (policy)
    {
        for (auto version : {ip_version::v4, ip_version::v6})
        {
            if (!uses(all, version))
            {
                for (bool suppress : {true, false})
                {
                    auto message = policy_rule(RTM_DELRULE, address_family(version), *policy, suppress);
                    (void)nl.request(message); // absent when the family never had routes
                }
            }
        }
    }
    return {};
}
#endif
} // namespace

#ifndef __ANDROID__
// TUN_F_USO4/6 from <linux/if_tun.h> (Linux 6.2), spelled out for older headers.
constexpr unsigned tun_f_uso4 = 0x20;
constexpr unsigned tun_f_uso6 = 0x40;

struct offload_state
{
    bool udp = false; // the kernel takes UDP GSO packets (USO)
    std::vector<std::byte> buffer = std::vector<std::byte>(detail::vnet_header::size + 65535);
    std::vector<std::vector<std::byte>> segments; // split from the last TSO read, not yet returned
    std::size_t next = 0;
    std::vector<std::byte> merged;
};
#endif

namespace detail
{
#ifndef __ANDROID__
std::expected<std::size_t, std::error_code> offload_read(device::implementation& impl, std::span<std::byte> buffer)
{
    auto& state = *impl.offload;
    for (;;)
    {
        if (state.next < state.segments.size())
        {
            const auto& segment = state.segments[state.next++];
            const std::size_t size = segment.size();
            const bool fits = size <= buffer.size();
            if (fits)
            {
                std::memcpy(buffer.data(), segment.data(), size);
            }
            // Only after the copy: clearing destroys `segment`.
            if (state.next == state.segments.size())
            {
                state.next = 0;
                state.segments.clear();
            }
            if (!fits)
            {
                return std::unexpected(std::make_error_code(std::errc::message_size));
            }
            return size;
        }
        const ssize_t received = ::read(impl.handle, state.buffer.data(), state.buffer.size());
        if (received < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            return std::unexpected(errno_code());
        }
        if (received <= static_cast<ssize_t>(vnet_header::size))
        {
            continue;
        }
        const auto header = vnet_header::decode(state.buffer);
        const auto packet =
            std::span(state.buffer).subspan(vnet_header::size, static_cast<std::size_t>(received) - vnet_header::size);
        if ((header.gso_type & ~vnet_header::gso_ecn) == vnet_header::gso_none)
        {
            if (!complete_checksum(header, packet))
            {
                continue; // malformed header: drop the packet
            }
            if (packet.size() > buffer.size())
            {
                return std::unexpected(std::make_error_code(std::errc::message_size));
            }
            std::memcpy(buffer.data(), packet.data(), packet.size());
            return packet.size();
        }
        if (!gso_split(header, packet, state.segments))
        {
            state.segments.clear();
            continue; // not TCP over IPv4/IPv6 (we never enable UDP offload): drop
        }
        ++impl.statistics.offload_reads;
    }
}

std::expected<void, std::error_code> offload_write(device::implementation& impl, std::span<const std::byte> packet)
{
    std::array<std::byte, vnet_header::size> header{}; // no offload: the packet is complete
    iovec parts[2] = {{header.data(), header.size()}, {const_cast<std::byte*>(packet.data()), packet.size()}};
    for (;;)
    {
        if (::writev(impl.handle, parts, 2) >= 0)
        {
            return {};
        }
        if (errno != EINTR)
        {
            return std::unexpected(errno_code());
        }
    }
}

std::expected<std::size_t, std::error_code> offload_write_batch(device::implementation& impl,
                                                                std::span<const std::span<const std::byte>> packets)
{
    auto& state = *impl.offload;
    std::size_t written = 0;
    while (written < packets.size())
    {
        const std::size_t count = gso_coalesce(packets.subspan(written), state.merged, 65535, state.udp);
        std::expected<void, std::error_code> result;
        if (count == 1)
        {
            result = offload_write(impl, packets[written]);
        }
        else
        {
            for (;;)
            {
                if (::write(impl.handle, state.merged.data(), state.merged.size()) >= 0)
                {
                    break;
                }
                if (errno != EINTR)
                {
                    result = std::unexpected(errno_code());
                    break;
                }
            }
        }
        if (!result)
        {
            if (written > 0 && result.error() == std::errc::operation_would_block)
            {
                break;
            }
            return std::unexpected(result.error());
        }
        if (count > 1)
        {
            ++impl.statistics.offload_writes;
        }
        written += count;
    }
    return written;
}
#endif

std::expected<implementation_ptr, std::error_code> create_device(const device_config& config)
{
#ifdef __ANDROID__
    (void)config;
    return std::unexpected(std::make_error_code(std::errc::operation_not_supported)); // VpnService owns creation
#else
    std::string name = config.name;
    const bool vnet = config.offload && vnet_header_supported();
    // Always multi-queue capable so open_queue() can add readers later.
    auto fd = open_tun_queue(name, true, vnet);
    if (!fd)
    {
        return std::unexpected(fd.error());
    }
    auto impl = std::make_unique<device::implementation>();
    impl->handle = *fd;
    if (vnet)
    {
        impl->offload = std::make_shared<offload_state>();
        impl->statistics.offload = true;
        // TSO and (Linux 6.2+) USO segments from the kernel. An older kernel refuses USO: TCP only, and UDP
        // datagrams are written one by one. Without either, reads are plain packets with a zero header and TCP
        // writes can still be merged.
        if (::ioctl(*fd, TUNSETOFFLOAD, TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6 | tun_f_uso4 | tun_f_uso6) == 0)
        {
            impl->offload->udp = true;
        }
        else
        {
            (void)::ioctl(*fd, TUNSETOFFLOAD, TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6);
        }
    }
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
    impl->route_change = [index = impl->index, policy = config.policy_routing](
                             const std::vector<ip_prefix>& add, const std::vector<ip_prefix>& remove,
                             const std::vector<ip_prefix>& all) { return update_routes(index, policy, add, remove, all); };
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
#ifdef __ANDROID__
    const bool vnet = false;
#else
    const bool vnet = impl_->offload != nullptr; // every queue of a device uses the same framing
#endif
    auto fd = open_tun_queue(name, true, vnet);
    if (!fd)
    {
        return std::unexpected(fd.error());
    }
    auto impl = std::make_unique<implementation>();
    impl->handle = *fd;
#ifndef __ANDROID__
    if (vnet)
    {
        impl->offload = std::make_shared<offload_state>();
        impl->offload->udp = impl_->offload->udp;
        impl->statistics.offload = true;
    }
#endif
    impl->name = name;
    impl->mtu = impl_->mtu;
    impl->index = impl_->index;
    return device(std::move(impl));
}
} // namespace tau::tun

#endif
