// macOS utun devices (kernel control socket) and the iOS/macOS Network Extension descriptor lookup.
#if defined(__APPLE__)

#include <TargetConditionals.h>

#include "device_impl.hpp"

#include <algorithm>
#include <cerrno>
#include <memory>
#include <cstring>
#include <fcntl.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#if TARGET_OS_OSX
#include "bsd_route.hpp"

#include <net/if_utun.h>
#include <netinet/in.h>
#include <netinet6/in6_var.h>
#include <sys/kern_control.h>
#include <sys/sys_domain.h>
#endif

namespace tau::tun
{
namespace
{
// Public values from <sys/sys_domain.h> and <net/if_utun.h>; spelled out because the iOS SDK omits the headers.
constexpr int sysproto_control = 2;
constexpr int utun_opt_ifname = 2;

#if TARGET_OS_OSX
// ND6_INFINITE_LIFETIME from <netinet6/nd6.h>, which does not compile in user space on macOS.
constexpr std::uint32_t infinite_lifetime = 0xffffffff;

std::error_code os_error(int value = errno) noexcept
{
    return {value, std::generic_category()};
}

std::error_code set_mtu(const std::string& name, std::uint16_t mtu)
{
    const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
    {
        return os_error();
    }
    ifreq request{};
    std::strncpy(request.ifr_name, name.c_str(), IFNAMSIZ - 1);
    request.ifr_mtu = mtu;
    std::error_code result;
    if (::ioctl(fd, SIOCSIFMTU, &request) < 0)
    {
        result = os_error();
    }
    ::close(fd);
    return result;
}

std::error_code add_address(const std::string& name, const ip_prefix& prefix)
{
    if (prefix.address.version == ip_version::v4)
    {
        const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
        if (fd < 0)
        {
            return os_error();
        }
        ifaliasreq request{};
        std::strncpy(request.ifra_name, name.c_str(), IFNAMSIZ - 1);
        auto set = [&](sockaddr& target, const std::array<std::uint8_t, 16>& bytes) {
            auto* in = reinterpret_cast<sockaddr_in*>(&target);
            in->sin_len = sizeof(sockaddr_in);
            in->sin_family = AF_INET;
            std::memcpy(&in->sin_addr, bytes.data(), 4);
        };
        set(request.ifra_addr, prefix.address.bytes);
        set(request.ifra_broadaddr, prefix.address.bytes); // point-to-point: the peer is ourselves
        set(request.ifra_mask, detail::prefix_mask(ip_version::v4, prefix.length));
        std::error_code result;
        if (::ioctl(fd, SIOCAIFADDR, &request) < 0)
        {
            result = os_error();
        }
        ::close(fd);
        return result;
    }
    const int fd = ::socket(AF_INET6, SOCK_DGRAM, 0);
    if (fd < 0)
    {
        return os_error();
    }
    in6_aliasreq request{};
    std::strncpy(request.ifra_name, name.c_str(), IFNAMSIZ - 1);
    request.ifra_addr.sin6_len = sizeof(sockaddr_in6);
    request.ifra_addr.sin6_family = AF_INET6;
    std::memcpy(&request.ifra_addr.sin6_addr, prefix.address.bytes.data(), 16);
    request.ifra_prefixmask.sin6_len = sizeof(sockaddr_in6);
    request.ifra_prefixmask.sin6_family = AF_INET6;
    const auto mask = detail::prefix_mask(ip_version::v6, prefix.length);
    std::memcpy(&request.ifra_prefixmask.sin6_addr, mask.data(), 16);
    request.ifra_flags = IN6_IFF_NODAD;
    request.ifra_lifetime.ia6t_vltime = infinite_lifetime;
    request.ifra_lifetime.ia6t_pltime = infinite_lifetime;
    std::error_code result;
    if (::ioctl(fd, SIOCAIFADDR_IN6, &request) < 0)
    {
        result = os_error();
    }
    ::close(fd);
    return result;
}

// Scoped default routes this device added for IP_BOUND_IF (device::update_egress()).
struct egress_pins
{
    std::uint32_t self = 0;
    std::vector<ip_version> families;
    std::vector<std::pair<ip_version, detail::bsd_default_route>> owned;

    void remove() noexcept
    {
        for (const auto& [version, route] : owned)
        {
            (void)detail::route_request(RTM_DELETE, ip_prefix{ip_address{version, {}}, 0}, route.index,
                                        route.gateway ? &*route.gateway : nullptr, true);
        }
        owned.clear();
    }

    std::error_code update()
    {
        remove();
        for (auto version : families)
        {
            auto route = detail::find_default_route(version, self);
            if (!route)
            {
                continue; // no network for this family right now
            }
            const ip_prefix everything{ip_address{version, {}}, 0};
            const auto error = detail::route_request(RTM_ADD, everything, route->index,
                                                     route->gateway ? &*route->gateway : nullptr, true);
            if (!error)
            {
                owned.emplace_back(version, *route);
            }
            else if (error != std::errc::file_exists) // the system's own scoped route: leave it alone
            {
                return error;
            }
        }
        return {};
    }
};
#endif
} // namespace

namespace detail
{
std::expected<implementation_ptr, std::error_code> create_device(const device_config& config)
{
#if TARGET_OS_OSX
    const int fd = ::socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
    if (fd < 0)
    {
        return std::unexpected(os_error());
    }
    auto impl = std::make_unique<device::implementation>();
    impl->handle = fd;
    impl->packet_framing = framing::address_family;
    impl->mtu = config.mtu;
    auto fail = [&](std::error_code error) -> std::expected<implementation_ptr, std::error_code> {
        close_device(*impl);
        return std::unexpected(error);
    };
    ctl_info info{};
    std::strncpy(info.ctl_name, UTUN_CONTROL_NAME, sizeof(info.ctl_name) - 1);
    if (::ioctl(fd, CTLIOCGINFO, &info) < 0)
    {
        return fail(os_error());
    }
    sockaddr_ctl address{};
    address.sc_len = sizeof(address);
    address.sc_family = AF_SYSTEM;
    address.ss_sysaddr = AF_SYS_CONTROL;
    address.sc_id = info.ctl_id;
    address.sc_unit = 0; // first free utun
    if (config.name.starts_with("utun"))
    {
        unsigned unit = 0;
        if (std::sscanf(config.name.c_str() + 4, "%u", &unit) == 1)
        {
            address.sc_unit = unit + 1;
        }
    }
    if (::connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) < 0)
    {
        return fail(os_error());
    }
    char name[IFNAMSIZ] = {};
    socklen_t name_length = sizeof(name);
    if (::getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, name, &name_length) < 0)
    {
        return fail(os_error());
    }
    impl->name = name;
    impl->index = ::if_nametoindex(name);
    const int flags = ::fcntl(fd, F_GETFL);
    if (flags < 0 || ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0 || ::fcntl(fd, F_SETFD, FD_CLOEXEC) < 0)
    {
        return fail(os_error());
    }
    // utun hands packets to the reader through this control socket, and by default it stops its output queue
    // as soon as one packet is waiting there (UTUN_OPT_MAX_PENDING_PACKETS starts at 1): every packet then
    // waits for the reader to take the previous one and for the kernel to restart the interface, which holds
    // the kernel's TCP to about 50k packets a second (0.6 Gbit/s at MTU 1500). Let packets queue up instead,
    // as many as the socket's receive buffer holds, after raising the buffers to 4 MB (or what
    // kern.ipc.maxsockbuf allows).
    for (int option : {SO_RCVBUF, SO_SNDBUF})
    {
        for (int size = 4 << 20; size >= 256 << 10; size /= 2)
        {
            if (::setsockopt(fd, SOL_SOCKET, option, &size, sizeof(size)) == 0)
            {
                break;
            }
        }
    }
    int receive_buffer = 0;
    socklen_t receive_buffer_length = sizeof(receive_buffer);
    if (::getsockopt(fd, SOL_SOCKET, SO_RCVBUF, &receive_buffer, &receive_buffer_length) == 0 && receive_buffer > 0)
    {
        // Half the buffer, leaving room for the mbuf overhead the socket also counts.
        const auto per_packet = static_cast<std::uint32_t>(config.mtu) + sizeof(std::uint32_t);
        const std::uint32_t pending =
            std::clamp<std::uint32_t>(static_cast<std::uint32_t>(receive_buffer) / 2 / per_packet, 1, 1024);
        // Best effort: an older kernel without the option keeps the default.
        (void)::setsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_MAX_PENDING_PACKETS, &pending, sizeof(pending));
    }
    if (auto error = set_mtu(impl->name, config.mtu))
    {
        return fail(error);
    }
    for (const auto& prefix : config.addresses)
    {
        if (auto error = add_address(impl->name, prefix))
        {
            return fail(error);
        }
    }
    for (const auto& prefix : config.routes)
    {
        if (auto error = add_interface_route(prefix, impl->index))
        {
            return fail(error);
        }
    }
    auto pins = std::make_shared<egress_pins>();
    pins->self = impl->index;
    for (auto version : {ip_version::v4, ip_version::v6})
    {
        if (std::ranges::any_of(config.routes, [&](const ip_prefix& p) { return p.address.version == version; }))
        {
            pins->families.push_back(version);
        }
    }
    impl->on_close = [pins] { pins->remove(); };
    impl->egress_update = [pins] { return pins->update(); };
    impl->route_change = [index = impl->index, pins](const std::vector<ip_prefix>& add,
                                                     const std::vector<ip_prefix>& remove,
                                                     const std::vector<ip_prefix>& all) -> std::error_code {
        if (auto error = detail::change_interface_routes(index, add, remove))
        {
            return error;
        }
        std::vector<ip_version> families;
        for (auto version : {ip_version::v4, ip_version::v6})
        {
            if (std::ranges::any_of(all, [&](const ip_prefix& p) { return p.address.version == version; }))
            {
                families.push_back(version);
            }
        }
        if (families == pins->families)
        {
            return {};
        }
        pins->families = std::move(families);
        return pins->update(); // pin the egress interface for a family that gained routes, drop it for one that lost them
    };
    if (auto error = pins->update())
    {
        return fail(error);
    }
    return impl; // closing the control socket destroys the interface and its routes
#else
    (void)config;
    return std::unexpected(std::make_error_code(std::errc::operation_not_supported)); // NEPacketTunnelProvider
#endif
}
} // namespace detail

std::optional<int> device::find_utun_descriptor()
{
    // A packet tunnel provider's utun is a kernel control socket somewhere among the low descriptors.
    for (int fd = 0; fd < 1024; ++fd)
    {
        char name[IFNAMSIZ] = {};
        socklen_t length = sizeof(name);
        if (::getsockopt(fd, sysproto_control, utun_opt_ifname, name, &length) == 0 &&
            std::strncmp(name, "utun", 4) == 0)
        {
            return fd;
        }
    }
    return std::nullopt;
}
} // namespace tau::tun

#endif
