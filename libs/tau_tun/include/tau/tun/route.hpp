#pragma once

// Full-tunnel support: prefix arithmetic for route exclusions, the physical interface carrying the system's
// default route, binding the tunnel's own sockets to it so they cannot loop back into the device, and a
// change monitor for re-detecting it when the network changes.

#include <tau/tun/address.hpp>
#include <tau/tun/device.hpp>

#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <system_error>
#include <vector>

namespace tau::tun
{
/// The addresses covered by `include` and not by `exclude`, as prefixes. Inputs are normalized (host bits
/// cleared, prefixes inside other prefixes dropped); the result is sorted and covers no address twice. Excluding
/// one address from a /0 costs 32 (IPv4) or 128 (IPv6) prefixes.
[[nodiscard]] std::vector<ip_prefix> subtract_prefixes(std::span<const ip_prefix> include,
                                                       std::span<const ip_prefix> exclude);

/// A network interface the system routes through.
struct egress_interface
{
    std::string name; ///< Linux/macOS interface name; Windows interface alias.
    std::uint32_t index = 0;
    std::optional<ip_address> gateway; ///< Next hop of the default route, if it has one.
};

/// The interface of the system's default route for `version`, skipping `exclude_index` (pass the tunnel's
/// device::index()). Default routes of other tunnels count; routes narrower than /0 (such as the /1 halves a
/// full tunnel installs) do not. Errors: `network_unreachable` when there is no default route;
/// `operation_not_supported` on Android and iOS, where VpnService.protect() and the Network Extension keep the
/// tunnel's sockets out of the tunnel.
[[nodiscard]] std::expected<egress_interface, std::error_code> default_interface(ip_version version,
                                                                                 std::uint32_t exclude_index = 0);

#ifdef _WIN32
using native_socket = std::uintptr_t; ///< A SOCKET.
#else
using native_socket = int;
#endif

/// Route a socket's traffic through `interface_index` regardless of the routing table, so a socket carrying the
/// tunnel itself does not follow the device's routes. Call before connect()/sendto(). `family` is the socket's
/// address family; for an IPv6 socket the IPv4 option is tried as well (dual-stack sockets), ignoring errors.
/// Linux: SO_BINDTODEVICE. macOS: IP_BOUND_IF / IPV6_BOUND_IF. Windows: IP_UNICAST_IF / IPV6_UNICAST_IF.
/// Elsewhere `operation_not_supported`.
[[nodiscard]] std::error_code bind_to_interface(native_socket socket, ip_version family,
                                                std::uint32_t interface_index);

/// Linux: set SO_MARK, which skips the policy rule of device_config::policy_routing (needs CAP_NET_ADMIN).
/// Elsewhere `operation_not_supported`.
[[nodiscard]] std::error_code set_socket_mark(native_socket socket, std::uint32_t mark);

/// Reports changes to routes, links and addresses, so the caller can call default_interface() again and rebind.
///
/// Sans-I/O like the device: wait on wait_handle() (POSIX: readable descriptor; Windows: signalled event), then
/// call drain(). Changes made by this process (the device's own routes) are reported too.
class route_monitor
{
public:
    /// Linux: rtnetlink multicast groups. macOS/FreeBSD: a PF_ROUTE socket. Windows: NotifyRouteChange2 and
    /// NotifyIpInterfaceChange. Android/iOS: `operation_not_supported`.
    [[nodiscard]] static std::expected<route_monitor, std::error_code> create();

    route_monitor(route_monitor&&) noexcept;
    route_monitor& operator=(route_monitor&&) noexcept;
    route_monitor(const route_monitor&) = delete;
    route_monitor& operator=(const route_monitor&) = delete;
    ~route_monitor();

    [[nodiscard]] native_handle wait_handle() const noexcept;
    /// Consume pending notifications; true if anything changed since the last call. Never blocks. A notification
    /// queue overflow also reports true.
    bool drain() noexcept;

    struct implementation;

private:
    explicit route_monitor(std::unique_ptr<implementation> impl) noexcept;
    std::unique_ptr<implementation> impl_;
};
} // namespace tau::tun
