#pragma once

// Internal: per-platform parts of route.hpp (route_linux.cpp, route_bsd.cpp, route_windows.cpp,
// route_unsupported.cpp).

#include "device_impl.hpp"

#include <tau/tun/route.hpp>

#include <atomic>

namespace tau::tun
{
struct route_monitor::implementation
{
#ifdef _WIN32
    native_handle handle = nullptr; // manual-reset event set by the notification callbacks
    void* route_notification = nullptr;
    void* interface_notification = nullptr;
    std::atomic<std::uint64_t> generation{0}; // bumped by the callbacks before they set the event
    std::uint64_t seen = 0;
#else
    native_handle handle = -1;
#endif
    implementation() = default;
    implementation(const implementation&) = delete;
    implementation& operator=(const implementation&) = delete;
    ~implementation(); // per platform: cancels notifications, closes the handle
};

namespace detail
{
/// The prefixes device::create() installs: `routes` minus `excluded_routes`, with each /0 split into /1 halves
/// unless policy routing gives them a table of their own.
std::vector<ip_prefix> device_routes(const device_config& config);

std::expected<std::unique_ptr<route_monitor::implementation>, std::error_code> create_route_monitor();
bool drain_monitor(route_monitor::implementation& impl) noexcept;
} // namespace detail
} // namespace tau::tun
