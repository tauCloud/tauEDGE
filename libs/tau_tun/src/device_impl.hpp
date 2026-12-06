#pragma once

// Internal: shared state of tau::tun::device and the per-platform entry points.

#include <tau/tun/device.hpp>

#include <array>
#include <functional>
#include <memory>
#include <optional>
#include <string_view>

namespace tau::tun
{
/// Linux offload buffers (device_linux.cpp).
struct offload_state;

struct device::implementation
{
#ifdef _WIN32
    native_handle handle = nullptr; // read-wait event, owned by the Wintun session
    void* adapter = nullptr;
    void* session = nullptr;
#else
    native_handle handle = -1;
    bool owns_handle = true;
#endif
    framing packet_framing = framing::none;
    std::string name;
    std::uint16_t mtu = 1500;
    std::uint32_t index = 0;
    /// Platform teardown run by close() before the descriptor is released (e.g. FreeBSD SIOCIFDESTROY).
    std::function<void()> on_close;
    /// Undoes the active DNS settings; run by clear_dns() and close().
    std::function<void()> dns_revert;
    /// Re-pins the egress interface (macOS scoped default routes); see device::update_egress().
    std::function<std::error_code()> egress_update;
    /// Adds `add`, then removes `remove`; `all` is the complete set afterwards (device::set_routes()). Unset
    /// for adopted descriptors.
    std::function<std::error_code(const std::vector<ip_prefix>& add, const std::vector<ip_prefix>& remove,
                                  const std::vector<ip_prefix>& all)>
        route_change;
    /// The installed routes, after exclusions and /0 splitting.
    std::vector<ip_prefix> routes;
    bool policy_routing = false;
    device_statistics statistics;
#ifdef _WIN32
    std::uint64_t luid = 0;
#endif
#if defined(__linux__) && !defined(__ANDROID__)
    /// Set when the descriptor was opened with IFF_VNET_HDR (device_config::offload).
    std::shared_ptr<offload_state> offload;
#endif
};

namespace detail
{
using implementation_ptr = std::unique_ptr<device::implementation>;

/// Implemented once per platform (device_linux.cpp, device_apple.cpp, device_freebsd.cpp, device_windows.cpp).
std::expected<implementation_ptr, std::error_code> create_device(const device_config& config);
std::expected<std::size_t, std::error_code> read_packet(device::implementation& impl, std::span<std::byte> buffer);
std::expected<void, std::error_code> write_packet(device::implementation& impl, std::span<const std::byte> packet);
/// device::write_batch(): POSIX in device_posix.cpp, Windows in device_windows.cpp.
std::expected<std::size_t, std::error_code> write_packets(device::implementation& impl,
                                                          std::span<const std::span<const std::byte>> packets);
void close_device(device::implementation& impl) noexcept;
#if defined(__linux__) && !defined(__ANDROID__)
/// I/O with a virtio_net_hdr on every packet (device_linux.cpp).
std::expected<std::size_t, std::error_code> offload_read(device::implementation& impl, std::span<std::byte> buffer);
std::expected<void, std::error_code> offload_write(device::implementation& impl, std::span<const std::byte> packet);
std::expected<std::size_t, std::error_code> offload_write_batch(device::implementation& impl,
                                                                std::span<const std::span<const std::byte>> packets);
#endif

/// Per platform (dns_linux.cpp, dns_apple.cpp, dns_windows.cpp, dns_unsupported.cpp). On success it sets
/// impl.dns_revert; the caller has already reverted earlier settings.
std::error_code apply_dns(device::implementation& impl, const dns_settings& settings);
/// Lower-case, without leading/trailing dots; nullopt for an invalid name.
std::optional<std::string> normalize_domain(std::string_view domain);

/// Contiguous network mask bytes for a prefix length.
std::array<std::uint8_t, 16> prefix_mask(ip_version version, std::uint8_t length) noexcept;
} // namespace detail
} // namespace tau::tun
