// macOS and FreeBSD: default route lookup through the routing sysctl, change monitoring over a PF_ROUTE socket,
// and (macOS) IP_BOUND_IF. iOS: the Network Extension keeps the provider's sockets out of the tunnel.
#if defined(__APPLE__)
#include <TargetConditionals.h>
#endif

#if (defined(__APPLE__) && TARGET_OS_OSX) || defined(__FreeBSD__)

#include "bsd_route.hpp"
#include "route_impl.hpp"

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstring>
#include <fcntl.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/route.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <unistd.h>

namespace tau::tun
{
namespace
{
std::error_code os_error(int value = errno) noexcept
{
    return {value, std::generic_category()};
}

#if defined(__APPLE__)
constexpr std::size_t sockaddr_align = sizeof(std::uint32_t);
#else
constexpr std::size_t sockaddr_align = sizeof(long);
#endif

std::size_t rounded(std::size_t length) noexcept
{
    return length > 0 ? 1 + ((length - 1) | (sockaddr_align - 1)) : sockaddr_align;
}

/// The address bytes of an AF_INET/AF_INET6 sockaddr (possibly truncated, as route netmasks are); nullopt for
/// other families. A zero-length sockaddr is an all-zero mask.
std::optional<ip_address> address_of(const sockaddr* address, ip_version version)
{
    ip_address out;
    out.version = version;
    if (address->sa_len == 0)
    {
        return out;
    }
    std::size_t offset = 0;
    std::size_t size = 0;
    if (version == ip_version::v4)
    {
        offset = offsetof(sockaddr_in, sin_addr);
        size = 4;
    }
    else
    {
        offset = offsetof(sockaddr_in6, sin6_addr);
        size = 16;
    }
    const auto family = address->sa_family;
    // Netmasks may carry family 0 or 255 (AF_UNSPEC / masks); accept them as the route's family.
    if (family != (version == ip_version::v4 ? AF_INET : AF_INET6) && family != AF_UNSPEC && family != 255)
    {
        return std::nullopt;
    }
    if (address->sa_len > offset)
    {
        std::memcpy(out.bytes.data(), reinterpret_cast<const std::uint8_t*>(address) + offset,
                    std::min<std::size_t>(size, address->sa_len - offset));
    }
    return out;
}

bool all_zero(const ip_address& address) noexcept
{
    for (auto byte : address.bytes)
    {
        if (byte != 0)
        {
            return false;
        }
    }
    return true;
}
} // namespace

std::expected<detail::bsd_default_route, std::error_code> detail::find_default_route(ip_version version,
                                                                               std::uint32_t exclude_index)
{
    const int family = version == ip_version::v4 ? AF_INET : AF_INET6;
    int mib[6] = {CTL_NET, PF_ROUTE, 0, family, NET_RT_DUMP, 0};
    std::vector<std::byte> table;
    for (int attempt = 0; attempt < 8; ++attempt) // the table may grow between the two calls
    {
        std::size_t size = 0;
        if (::sysctl(mib, 6, nullptr, &size, nullptr, 0) < 0)
        {
            return std::unexpected(os_error());
        }
        table.resize(size + size / 4 + 1024);
        size = table.size();
        if (::sysctl(mib, 6, table.data(), &size, nullptr, 0) == 0)
        {
            table.resize(size);
            break;
        }
        if (errno != ENOMEM)
        {
            return std::unexpected(os_error());
        }
        table.clear();
    }

    for (std::size_t offset = 0; offset + sizeof(rt_msghdr) <= table.size();)
    {
        rt_msghdr header;
        std::memcpy(&header, table.data() + offset, sizeof(header));
        if (header.rtm_msglen == 0)
        {
            break;
        }
        const std::size_t end = std::min(table.size(), offset + header.rtm_msglen);
        const std::size_t next = offset + header.rtm_msglen;
        bool usable = (header.rtm_flags & RTF_UP) && header.rtm_index != 0 &&
                      static_cast<std::uint32_t>(header.rtm_index) != exclude_index;
#if defined(__APPLE__)
        // Each interface also has a default route scoped to it; the unscoped one is the system's choice.
        usable = usable && !(header.rtm_flags & RTF_IFSCOPE);
#endif
        if (usable)
        {
            std::optional<ip_address> destination;
            std::optional<sockaddr_storage> gateway;
            std::optional<ip_address> netmask;
            bool has_netmask = false;
            std::size_t at = offset + sizeof(rt_msghdr);
            for (int bit = 0; bit < RTAX_MAX && at < end; ++bit)
            {
                if (!(header.rtm_addrs & (1 << bit)))
                {
                    continue;
                }
                const auto* address = reinterpret_cast<const sockaddr*>(table.data() + at);
                if (bit == RTAX_DST)
                {
                    destination = address_of(address, version);
                }
                else if (bit == RTAX_GATEWAY && (header.rtm_flags & RTF_GATEWAY) && address->sa_family == family &&
                         address->sa_len <= sizeof(sockaddr_storage))
                {
                    sockaddr_storage raw{};
                    std::memcpy(&raw, address, address->sa_len);
                    gateway = raw;
                }
                else if (bit == RTAX_NETMASK)
                {
                    has_netmask = true;
                    netmask = address_of(address, version);
                }
                at += rounded(address->sa_len);
            }
            const bool is_default =
                destination && all_zero(*destination) && (!has_netmask || (netmask && all_zero(*netmask)));
            if (is_default)
            {
                return detail::bsd_default_route{header.rtm_index, gateway};
            }
        }
        offset = next;
    }
    return std::unexpected(std::make_error_code(std::errc::network_unreachable));
}

std::expected<egress_interface, std::error_code> default_interface(ip_version version, std::uint32_t exclude_index)
{
    auto route = detail::find_default_route(version, exclude_index);
    if (!route)
    {
        return std::unexpected(route.error());
    }
    char name[IF_NAMESIZE] = {};
    if (!::if_indextoname(route->index, name))
    {
        return std::unexpected(os_error());
    }
    egress_interface out{name, route->index, std::nullopt};
    if (route->gateway)
    {
        out.gateway = address_of(reinterpret_cast<const sockaddr*>(&*route->gateway), version);
        if (out.gateway && version == ip_version::v6 && out.gateway->bytes[0] == 0xfe &&
            (out.gateway->bytes[1] & 0xc0) == 0x80)
        {
            out.gateway->bytes[2] = 0; // the kernel embeds the link-local scope here
            out.gateway->bytes[3] = 0;
        }
    }
    return out;
}

std::error_code bind_to_interface(native_socket socket, ip_version family, std::uint32_t interface_index)
{
#if defined(__APPLE__)
    const int index = static_cast<int>(interface_index);
    if (family == ip_version::v6)
    {
        if (::setsockopt(socket, IPPROTO_IPV6, IPV6_BOUND_IF, &index, sizeof(index)) < 0)
        {
            return os_error();
        }
        (void)::setsockopt(socket, IPPROTO_IP, IP_BOUND_IF, &index, sizeof(index)); // dual-stack: best effort
        return {};
    }
    if (::setsockopt(socket, IPPROTO_IP, IP_BOUND_IF, &index, sizeof(index)) < 0)
    {
        return os_error();
    }
    return {};
#else
    (void)socket;
    (void)family;
    (void)interface_index;
    return std::make_error_code(std::errc::operation_not_supported); // FreeBSD: use a FIB (SO_SETFIB)
#endif
}

std::error_code set_socket_mark(native_socket, std::uint32_t)
{
    return std::make_error_code(std::errc::operation_not_supported);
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
    auto impl = std::make_unique<route_monitor::implementation>();
    impl->handle = ::socket(PF_ROUTE, SOCK_RAW, AF_UNSPEC);
    if (impl->handle < 0)
    {
        return std::unexpected(os_error());
    }
    const int flags = ::fcntl(impl->handle, F_GETFL);
    if (flags < 0 || ::fcntl(impl->handle, F_SETFL, flags | O_NONBLOCK) < 0 ||
        ::fcntl(impl->handle, F_SETFD, FD_CLOEXEC) < 0)
    {
        return std::unexpected(os_error());
    }
    return impl;
}

bool drain_monitor(route_monitor::implementation& impl) noexcept
{
    bool changed = false;
    alignas(rt_msghdr) std::byte buffer[8192];
    for (;;)
    {
        const ssize_t received = ::read(impl.handle, buffer, sizeof(buffer));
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
            changed = true;
            continue;
        }
        return changed;
    }
}
} // namespace detail
} // namespace tau::tun

#endif
