// iOS: the Network Extension keeps the packet tunnel provider's own sockets out of the tunnel, so there is no
// egress interface to find or bind to.
#if defined(__APPLE__)
#include <TargetConditionals.h>
#endif

#if defined(__APPLE__) && !TARGET_OS_OSX

#include "route_impl.hpp"

#include <unistd.h>

namespace tau::tun
{
std::expected<egress_interface, std::error_code> default_interface(ip_version, std::uint32_t)
{
    return std::unexpected(std::make_error_code(std::errc::operation_not_supported));
}

std::error_code bind_to_interface(native_socket, ip_version, std::uint32_t)
{
    return std::make_error_code(std::errc::operation_not_supported);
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
    return std::unexpected(std::make_error_code(std::errc::operation_not_supported));
}

bool drain_monitor(route_monitor::implementation&) noexcept
{
    return false;
}
} // namespace detail
} // namespace tau::tun

#endif
