#pragma once

#include <tau/tun/address.hpp>

#include <cstddef>
#include <cstdint>
#include <expected>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

namespace tau::tun
{
/// An address with a prefix length, e.g. 10.0.0.1/24 or fd00::1/64.
struct ip_prefix
{
    ip_address address;
    std::uint8_t length = 0;

    /// "a.b.c.d/n" or "v6/n"; a bare address means a host prefix (/32 or /128).
    [[nodiscard]] static std::optional<ip_prefix> parse(std::string_view text);
    [[nodiscard]] std::string to_string() const;
    /// The prefix with host bits cleared.
    [[nodiscard]] ip_prefix network() const noexcept;
    [[nodiscard]] bool contains(const ip_address& address) const noexcept;

    friend auto operator<=>(const ip_prefix&, const ip_prefix&) = default;
};

#ifdef _WIN32
/// The device's read-wait event (a Win32 HANDLE).
using native_handle = void*;
#else
/// The device's file descriptor.
using native_handle = int;
#endif

/// How packets on a descriptor are framed.
enum class framing
{
    none,           ///< Raw IP packets (Linux IFF_NO_PI, Android VpnService).
    address_family, ///< A 4-byte big-endian address family before each packet (macOS/iOS utun, BSD tun).
};

struct device_config
{
    /// Interface name. Linux/FreeBSD/Windows use it as given (Linux accepts a "%d" pattern; empty means "tau%d").
    /// macOS ignores everything except "utunN", which requests that unit.
    std::string name;
    std::uint16_t mtu = 1500;
    /// Interface addresses with their on-link prefix.
    std::vector<ip_prefix> addresses;
    /// Destinations routed into the device. Routes disappear with the interface.
    std::vector<ip_prefix> routes;
    /// Windows: the adapter's tunnel type shown by the system.
    std::string tunnel_type = "tauEDGE";
};

/// A TUN interface: IP packets in and out, non-blocking.
///
/// The device does no waiting itself. Wait on wait_handle() with the caller's event loop (POSIX: readable
/// descriptor; Windows: signalled event), then read() until it reports `operation_would_block`.
/// Creating a device needs administrator/root privileges (Linux: CAP_NET_ADMIN).
class device
{
public:
    /// Create and configure a new interface (MTU, addresses, routes, up). Not available on Android and iOS,
    /// where the system VPN framework creates the interface: use adopt() there.
    [[nodiscard]] static std::expected<device, std::error_code> create(const device_config& config);

    /// Wrap a descriptor configured by the system (Android VpnService, iOS NEPacketTunnelProvider). The
    /// descriptor is switched to non-blocking mode. With `take_ownership` it is closed by the device.
    [[nodiscard]] static std::expected<device, std::error_code> adopt(native_handle descriptor, framing packet_framing,
                                                                     std::uint16_t mtu, bool take_ownership);

#if defined(__APPLE__)
    /// Find the utun descriptor of an iOS/macOS Network Extension packet tunnel provider.
    [[nodiscard]] static std::optional<int> find_utun_descriptor();
#endif

    device(device&&) noexcept;
    device& operator=(device&&) noexcept;
    device(const device&) = delete;
    device& operator=(const device&) = delete;
    ~device();

#if defined(__linux__)
    /// Open another queue of a multi-queue interface (created with IFF_MULTI_QUEUE), for one reader per thread.
    [[nodiscard]] std::expected<device, std::error_code> open_queue() const;
#endif

    [[nodiscard]] native_handle wait_handle() const noexcept;
    [[nodiscard]] const std::string& name() const noexcept;
    [[nodiscard]] std::uint16_t mtu() const noexcept;
    /// Interface index (0 for adopted descriptors when unknown).
    [[nodiscard]] std::uint32_t index() const noexcept;

    /// Read one packet. Errors: `operation_would_block` when empty; `message_size` if the buffer is too small
    /// (the packet is dropped); others are fatal for the device.
    [[nodiscard]] std::expected<std::size_t, std::error_code> read(std::span<std::byte> buffer);
    /// Write one IP packet. `operation_would_block` means the device queue is full: retry or drop.
    [[nodiscard]] std::expected<void, std::error_code> write(std::span<const std::byte> packet);

    /// Remove the interface (if created) and close the descriptor. Idempotent; the destructor calls it.
    void close() noexcept;

    struct implementation;

private:
    explicit device(std::unique_ptr<implementation> impl) noexcept;
    std::unique_ptr<implementation> impl_;
};
} // namespace tau::tun
