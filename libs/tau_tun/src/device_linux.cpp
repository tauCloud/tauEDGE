// Linux TUN devices: /dev/net/tun plus rtnetlink for MTU, link state, addresses and routes.
// Android shares the descriptor I/O and open_queue(), but its interface is created by VpnService.
#if defined(__linux__)

#include "device_impl.hpp"

// <net/if.h> before the kernel headers so glibc's libc-compat suppresses duplicate definitions.
#include <net/if.h>

#include <cerrno>
#include <cstring>
#include <fcntl.h>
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
// Minimal synchronous rtnetlink client: one request, one acknowledgement.
class netlink
{
public:
    netlink()
    {
        fd_ = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
        if (fd_ >= 0)
        {
            sockaddr_nl local{};
            local.nl_family = AF_NETLINK;
            if (::bind(fd_, reinterpret_cast<sockaddr*>(&local), sizeof(local)) < 0)
            {
                ::close(fd_);
                fd_ = -1;
            }
        }
    }
    ~netlink()
    {
        if (fd_ >= 0)
        {
            ::close(fd_);
        }
    }
    netlink(const netlink&) = delete;
    netlink& operator=(const netlink&) = delete;

    [[nodiscard]] bool valid() const noexcept { return fd_ >= 0; }

    // A request under construction: header, fixed body, attributes.
    struct message
    {
        std::vector<std::byte> bytes;

        message(std::uint16_t type, std::uint16_t flags, const void* body, std::size_t body_size)
        {
            bytes.resize(NLMSG_SPACE(body_size));
            nlmsghdr header{};
            header.nlmsg_type = type;
            header.nlmsg_flags = static_cast<std::uint16_t>(flags | NLM_F_REQUEST | NLM_F_ACK);
            std::memcpy(bytes.data(), &header, sizeof(header));
            std::memcpy(bytes.data() + NLMSG_HDRLEN, body, body_size);
        }

        void attribute(std::uint16_t type, const void* data, std::size_t size)
        {
            const std::size_t offset = NLMSG_ALIGN(bytes.size());
            bytes.resize(offset + RTA_SPACE(size));
            rtattr header{};
            header.rta_type = type;
            header.rta_len = static_cast<unsigned short>(RTA_LENGTH(size));
            std::memcpy(bytes.data() + offset, &header, sizeof(header));
            std::memcpy(bytes.data() + offset + RTA_LENGTH(0), data, size);
        }
    };

    std::error_code request(message& request)
    {
        auto* header = reinterpret_cast<nlmsghdr*>(request.bytes.data());
        header->nlmsg_len = static_cast<std::uint32_t>(request.bytes.size());
        header->nlmsg_seq = ++sequence_;
        sockaddr_nl kernel{};
        kernel.nl_family = AF_NETLINK;
        if (::sendto(fd_, request.bytes.data(), request.bytes.size(), 0, reinterpret_cast<sockaddr*>(&kernel),
                     sizeof(kernel)) < 0)
        {
            return os_error();
        }
        alignas(nlmsghdr) std::byte reply[8192];
        for (;;)
        {
            const ssize_t received = ::recv(fd_, reply, sizeof(reply), 0);
            if (received < 0)
            {
                if (errno == EINTR)
                {
                    continue;
                }
                return os_error();
            }
            auto remaining = static_cast<int>(received);
            for (auto* message = reinterpret_cast<nlmsghdr*>(reply); NLMSG_OK(message, remaining);
                 message = NLMSG_NEXT(message, remaining))
            {
                if (message->nlmsg_seq != sequence_ || message->nlmsg_type != NLMSG_ERROR)
                {
                    continue;
                }
                const auto* error = static_cast<const nlmsgerr*>(NLMSG_DATA(message));
                return error->error == 0 ? std::error_code{} : os_error(-error->error);
            }
        }
    }

private:
    int fd_ = -1;
    std::uint32_t sequence_ = 0;
};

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
        const std::uint32_t mtu = config.mtu;
        request.attribute(IFLA_MTU, &mtu, sizeof(mtu));
        if (auto error = nl.request(request))
        {
            return error;
        }
    }
    for (const auto& prefix : config.addresses)
    {
        const bool v4 = prefix.address.version == ip_version::v4;
        ifaddrmsg address{};
        address.ifa_family = static_cast<unsigned char>(v4 ? AF_INET : AF_INET6);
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
    for (const auto& prefix : config.routes)
    {
        const auto network = prefix.network();
        rtmsg route{};
        route.rtm_family = static_cast<unsigned char>(network.address.version == ip_version::v4 ? AF_INET : AF_INET6);
        route.rtm_dst_len = network.length;
        route.rtm_table = RT_TABLE_MAIN;
        route.rtm_protocol = RTPROT_STATIC;
        route.rtm_scope = RT_SCOPE_LINK;
        route.rtm_type = RTN_UNICAST;
        netlink::message request(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_REPLACE, &route, sizeof(route));
        request.attribute(RTA_DST, network.address.bytes.data(), network.address.size());
        request.attribute(RTA_OIF, &index, sizeof(index));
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
    if (auto error = configure(config, impl->index))
    {
        close_device(*impl); // a non-persistent interface disappears with its last queue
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
