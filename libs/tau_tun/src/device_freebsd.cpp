// FreeBSD tun(4) devices: a cloned /dev/tun with address-family framing, configured through ioctls and
// PF_ROUTE. Cloned interfaces outlive their descriptor, so close() destroys the interface explicitly.
#if defined(__FreeBSD__)

#include "bsd_route.hpp"
#include "device_impl.hpp"

#include <sys/param.h>

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <net/if.h>
#include <net/if_tun.h>
#include <netinet/in.h>
#include <netinet/in_var.h>
#include <netinet6/in6_var.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

namespace tau::tun
{
namespace
{
constexpr std::uint32_t infinite_lifetime = 0xffffffff; // ND6_INFINITE_LIFETIME

std::error_code os_error(int value = errno) noexcept
{
    return {value, std::generic_category()};
}

// Runs one interface ioctl on a throwaway socket of `family`.
template <class Request>
std::error_code interface_ioctl(int family, unsigned long command, Request& request)
{
    const int fd = ::socket(family, SOCK_DGRAM, 0);
    if (fd < 0)
    {
        return os_error();
    }
    std::error_code result;
    if (::ioctl(fd, command, &request) < 0)
    {
        result = os_error();
    }
    ::close(fd);
    return result;
}

std::error_code rename_interface(std::string& name, const std::string& wanted)
{
    ifreq request{};
    std::strncpy(request.ifr_name, name.c_str(), IFNAMSIZ - 1);
    char buffer[IFNAMSIZ] = {};
    std::strncpy(buffer, wanted.c_str(), IFNAMSIZ - 1);
    request.ifr_data = buffer;
    if (auto error = interface_ioctl(AF_INET, SIOCSIFNAME, request))
    {
        return error;
    }
    name = buffer;
    return {};
}

std::error_code set_mtu_and_up(const std::string& name, std::uint16_t mtu)
{
    ifreq request{};
    std::strncpy(request.ifr_name, name.c_str(), IFNAMSIZ - 1);
    request.ifr_mtu = mtu;
    if (auto error = interface_ioctl(AF_INET, SIOCSIFMTU, request))
    {
        return error;
    }
    if (auto error = interface_ioctl(AF_INET, SIOCGIFFLAGS, request))
    {
        return error;
    }
    const int flags = (request.ifr_flags & 0xffff) | (request.ifr_flagshigh << 16) | IFF_UP;
    request.ifr_flags = static_cast<short>(flags & 0xffff);
    request.ifr_flagshigh = static_cast<short>(flags >> 16);
    return interface_ioctl(AF_INET, SIOCSIFFLAGS, request);
}

std::error_code add_address(const std::string& name, const ip_prefix& prefix)
{
    if (prefix.address.version == ip_version::v4)
    {
        in_aliasreq request{};
        std::strncpy(request.ifra_name, name.c_str(), IFNAMSIZ - 1);
        auto set = [](sockaddr_in& target, const std::array<std::uint8_t, 16>& bytes) {
            target.sin_len = sizeof(sockaddr_in);
            target.sin_family = AF_INET;
            std::memcpy(&target.sin_addr, bytes.data(), 4);
        };
        set(request.ifra_addr, prefix.address.bytes);
        set(request.ifra_broadaddr, prefix.address.bytes); // point-to-point destination
        set(request.ifra_mask, detail::prefix_mask(ip_version::v4, prefix.length));
        return interface_ioctl(AF_INET, SIOCAIFADDR, request);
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
    return interface_ioctl(AF_INET6, SIOCAIFADDR_IN6, request);
}
} // namespace

namespace detail
{
std::expected<implementation_ptr, std::error_code> create_device(const device_config& config)
{
    const int fd = ::open("/dev/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC); // clones a new tunN
    if (fd < 0)
    {
        return std::unexpected(os_error());
    }
    auto impl = std::make_unique<device::implementation>();
    impl->handle = fd;
    impl->packet_framing = framing::address_family;
    impl->mtu = config.mtu;
    char device_name[SPECNAMELEN + 1] = {};
    if (!::fdevname_r(fd, device_name, sizeof(device_name)))
    {
        const auto error = os_error();
        close_device(*impl);
        return std::unexpected(error);
    }
    impl->name = device_name;
    impl->on_close = [state = impl.get()] {
        // Close the descriptor first: destroying a tun interface waits until nobody has it open, so destroying
        // it while we still do never returns.
        if (state->handle >= 0)
        {
            ::close(state->handle);
            state->handle = -1;
        }
        ifreq request{};
        std::strncpy(request.ifr_name, state->name.c_str(), IFNAMSIZ - 1);
        (void)interface_ioctl(AF_INET, SIOCIFDESTROY, request);
    };
    auto fail = [&](std::error_code error) -> std::expected<implementation_ptr, std::error_code> {
        close_device(*impl);
        return std::unexpected(error);
    };
    int on = 1;
    if (::ioctl(fd, TUNSIFHEAD, &on) < 0)
    {
        return fail(os_error());
    }
    int mode = IFF_POINTOPOINT | IFF_MULTICAST;
    if (::ioctl(fd, TUNSIFMODE, &mode) < 0)
    {
        return fail(os_error());
    }
    if (!config.name.empty() && config.name != impl->name)
    {
        if (auto error = rename_interface(impl->name, config.name))
        {
            return fail(error);
        }
    }
    impl->index = ::if_nametoindex(impl->name.c_str());
    if (auto error = set_mtu_and_up(impl->name, config.mtu))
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
    impl->route_change = [index = impl->index](const std::vector<ip_prefix>& add,
                                               const std::vector<ip_prefix>& remove,
                                               const std::vector<ip_prefix>&) {
        return change_interface_routes(index, add, remove);
    };
    return impl;
}
} // namespace detail
} // namespace tau::tun

#endif
