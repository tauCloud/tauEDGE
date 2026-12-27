#include <array>
#include <cerrno>
#include <cstring>
#include <stdexcept>
#include <system_error>

#include <edge/core/outbound/vpn.hpp>

#if defined(__linux__) && !defined(__ANDROID__)
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace tau::edge
{
namespace
{
#if defined(__linux__) && !defined(__ANDROID__)
struct route_socket
{
    int fd = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);

    ~route_socket()
    {
        if (fd >= 0)
        {
            ::close(fd);
        }
    }
};

// Query the actual link kind. Interface names alone cannot distinguish an XFRM
// interface from an ordinary Ethernet interface with the same name.
unsigned verify_link(const std::string& name, const std::string& type)
{
    const auto index = ::if_nametoindex(name.c_str());
    if (!index)
    {
        throw std::system_error(std::make_error_code(std::errc::no_such_device), name);
    }
    route_socket sock;
    const timeval timeout{.tv_sec = 1, .tv_usec = 0};
    if (sock.fd < 0 || ::setsockopt(sock.fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0)
    {
        throw std::system_error(errno, std::generic_category(), "VPN link query");
    }

    struct
    {
        nlmsghdr header;
        ifinfomsg link;
    } request{};

    request.header.nlmsg_len = NLMSG_LENGTH(sizeof(ifinfomsg));
    request.header.nlmsg_type = RTM_GETLINK;
    request.header.nlmsg_flags = NLM_F_REQUEST;
    request.header.nlmsg_seq = 1;
    request.link.ifi_index = static_cast<int>(index);
    sockaddr_nl kernel{};
    kernel.nl_family = AF_NETLINK;
    if (::sendto(sock.fd, &request, request.header.nlmsg_len, 0, reinterpret_cast<sockaddr*>(&kernel), sizeof(kernel))
        < 0)
    {
        throw std::system_error(errno, std::generic_category(), "VPN link query");
    }
    alignas(nlmsghdr) std::array<std::byte, 16384> data;
    socklen_t size = sizeof(kernel);
    const auto count =
        ::recvfrom(sock.fd, data.data(), data.size(), MSG_TRUNC, reinterpret_cast<sockaddr*>(&kernel), &size);
    if (count < 0)
    {
        throw std::system_error(errno, std::generic_category(), "VPN link reply");
    }
    const auto* header = reinterpret_cast<const nlmsghdr*>(data.data());
    if (kernel.nl_pid || static_cast<std::size_t>(count) > data.size() || !NLMSG_OK(header, count)
        || header->nlmsg_type != RTM_NEWLINK || header->nlmsg_len < NLMSG_LENGTH(sizeof(ifinfomsg)))
    {
        throw std::system_error(std::make_error_code(std::errc::no_such_device), name);
    }
    auto* info = static_cast<ifinfomsg*>(NLMSG_DATA(header));
    const std::string_view expected = type == "wireguard" ? "wireguard" : "xfrm";
    int left = IFLA_PAYLOAD(header);
    for (auto* attr = IFLA_RTA(info); RTA_OK(attr, left); attr = RTA_NEXT(attr, left))
    {
        if ((attr->rta_type & NLA_TYPE_MASK) != IFLA_LINKINFO)
        {
            continue;
        }
        int nested = RTA_PAYLOAD(attr);
        for (auto* kind = static_cast<rtattr*>(RTA_DATA(attr)); RTA_OK(kind, nested); kind = RTA_NEXT(kind, nested))
        {
            if (kind->rta_type == IFLA_INFO_KIND && RTA_PAYLOAD(kind) == expected.size() + 1
                && std::memcmp(RTA_DATA(kind), expected.data(), expected.size() + 1) == 0
                && info->ifi_index == request.link.ifi_index && (info->ifi_flags & IFF_UP))
            {
                return index;
            }
        }
    }
    throw std::system_error(
        std::make_error_code(std::errc::network_down),
        name + " requires an active " + type + " link"
    );
}
#endif
} // namespace

direct_options vpn_options(std::string type, std::string name, bool require_live)
{
    if ((type != "wireguard" && type != "ipsec") || name.empty() || name.size() > 15 || name == "auto" || name == "none"
        || name.contains('\0'))
    {
        throw std::invalid_argument("expected a named WireGuard or XFRM interface");
    }
    direct_options result;
    result.require_configured_dns = true;
#if defined(__linux__) && !defined(__ANDROID__)
    if (require_live)
    {
        (void)verify_link(name, type);
    }
    result.egress.protect = [type = std::move(type), name = std::move(name)](pace::native_socket_type fd)
    {
        // Bind before checking so a concurrent interface replacement cannot
        // silently move a verified socket onto a different link.
        if (::setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, name.c_str(), static_cast<socklen_t>(name.size() + 1)) < 0)
        {
            throw std::system_error(errno, std::generic_category(), "VPN interface binding");
        }
        const auto expected = verify_link(name, type);
        unsigned bound = 0;
        socklen_t size = sizeof(bound);
        if (::getsockopt(fd, SOL_SOCKET, SO_BINDTOIFINDEX, &bound, &size) < 0 || expected != bound)
        {
            throw std::system_error(std::make_error_code(std::errc::no_such_device), name);
        }
    };
#else
    const auto unavailable = [](pace::native_socket_type)
    {
        throw std::system_error(
            std::make_error_code(std::errc::operation_not_supported),
            "system VPN outbounds require Linux WireGuard or XFRM"
        );
    };
    if (require_live)
    {
        throw std::invalid_argument("system VPN outbounds require Linux WireGuard or XFRM");
    }
    result.egress.protect = unavailable;
#endif
    return result;
}
} // namespace tau::edge
