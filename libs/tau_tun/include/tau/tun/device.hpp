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

/// Resolver settings routed through the device.
struct dns_settings
{
    std::vector<ip_address> servers;
    std::vector<std::string> search_domains;
    /// Empty: the servers answer every query (full tunnel). Otherwise only these domains and their subdomains
    /// use them (split DNS); everything else keeps the system's resolvers.
    std::vector<std::string> match_domains;
};

/// Linux policy routing for a full tunnel (device_config::policy_routing), as wg-quick does: the routes go into
/// their own table, and every packet without the mark is sent there. Unlike /1 halves this leaves the main table
/// untouched, so software that reads or rewrites the default route keeps working, and marked sockets
/// (set_socket_mark()) need no rebinding when the physical interface changes. Rules left behind by a process
/// that crashed are replaced when the next device with the same table and priority is created.
///
/// Rules, per address family with routes: `priority` looks up the main table ignoring its default route
/// (suppress_prefixlength 0, so more specific local routes still win); `priority + 1` sends unmarked packets
/// to `table`. With strict reverse-path filtering (rp_filter=1), exclude the server's addresses or replies to
/// marked sockets are dropped.
struct linux_policy_routing
{
    std::uint32_t table = 0x7461;
    std::uint32_t fwmark = 0x7461;
    std::uint32_t priority = 7461;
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
    ///
    /// A full tunnel routes 0.0.0.0/0 and ::/0. Without policy routing each /0 is installed as its two /1 halves:
    /// they win over the system's default route by being longer, and the default route stays in place for the
    /// tunnel's own sockets (see default_interface() and bind_to_interface()).
    std::vector<ip_prefix> routes;
    /// Subtracted from `routes` (subtract_prefixes()): the tunnel server's addresses, so its traffic keeps the
    /// system's route even from sockets that are not bound, and local networks that should stay local.
    std::vector<ip_prefix> excluded_routes;
    /// Linux only (elsewhere `operation_not_supported`): policy routing instead of /1 halves.
    std::optional<linux_policy_routing> policy_routing;
    /// Windows: the adapter's tunnel type shown by the system.
    std::string tunnel_type = "tauEDGE";
    /// Applied after the interface is up; reverted when the device closes.
    std::optional<dns_settings> dns;
    /// Linux: TCP segmentation offload between the kernel and the device (IFF_VNET_HDR, TUNSETOFFLOAD). The
    /// kernel hands over TCP data in pieces of up to 64 KB, which read() splits into MTU-sized packets, and
    /// write_batch() merges consecutive segments of a connection into one write, which the kernel splits
    /// again. Bulk TCP then needs far fewer system calls. Ignored on other platforms; without kernel support
    /// the device works without it.
    bool offload = true;
};

struct device_statistics
{
    bool offload = false;            ///< Linux segmentation offload is in use (device_config::offload).
    std::uint64_t offload_reads = 0; ///< TSO packets from the kernel split into segments.
    std::uint64_t offload_writes = 0; ///< Merged writes of several segments.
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

    /// Point the system resolver at `settings`, replacing earlier settings of this device. Reverted by
    /// clear_dns() or close().
    ///
    /// - Linux: systemd-resolved per-link servers and routing domains ("~." for a full tunnel). Without
    ///   systemd-resolved, a full tunnel replaces /etc/resolv.conf (backed up, restored on close and on the next
    ///   start after a crash); split DNS then reports `operation_not_supported`.
    /// - macOS: split DNS only, as a SystemConfiguration supplemental resolver that disappears with the process.
    ///   A full tunnel reports `operation_not_supported`: route the resolvers into the device and answer port 53
    ///   in the stack (DNS hijacking) instead of changing system state that would outlive a crash.
    /// - Windows: the adapter's DNS servers plus Name Resolution Policy Table rules (one per match domain, or "."
    ///   for a full tunnel) so other interfaces cannot answer first.
    /// - FreeBSD: a full tunnel through resolvconf(8) in exclusive mode (only the device's servers are listed until
    ///   close; a crash leaves the entry until the next device of that name replaces it). Split DNS reports
    ///   `operation_not_supported`: openresolv only hands per-domain servers to a local resolver.
    /// - Android, iOS: `operation_not_supported` (configured through VpnService and NEPacketTunnelNetworkSettings).
    [[nodiscard]] std::expected<void, std::error_code> set_dns(const dns_settings& settings);
    void clear_dns() noexcept;

    /// Keep bind_to_interface() working after the physical network changed (call it when route_monitor reports
    /// a change, before looking up default_interface() again).
    ///
    /// macOS only does anything: a socket bound with IP_BOUND_IF finds a route only through a default route
    /// scoped to its interface, and the system adds those only for interfaces other than the primary one. So
    /// create() adds a scoped default route for the current default interface of each address family it
    /// routes (unless one exists) and close() removes it; this moves it to the new default interface. A crash
    /// leaves the scoped route behind; it only affects sockets bound to that interface.
    [[nodiscard]] std::error_code update_egress();
    /// Replace the routes and exclusions given to create() (a new server address to exclude, a changed set of
    /// virtual network prefixes). Routes in both sets stay untouched; new ones are added before old ones are
    /// removed, so traffic always has a route. On error some routes may already have changed: call it again.
    /// `operation_not_supported` for adopted descriptors, whose routes the system VPN framework owns.
    [[nodiscard]] std::error_code set_routes(const std::vector<ip_prefix>& routes,
                                             const std::vector<ip_prefix>& excluded_routes);
    /// The routes currently installed: `routes` minus the exclusions, with /0 split into halves unless Linux
    /// policy routing is used.
    [[nodiscard]] const std::vector<ip_prefix>& installed_routes() const noexcept;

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
    /// Write packets in order; returns how many were written. Stops early when the device queue fills (the
    /// rest can be retried or dropped); `operation_would_block` only if none fit. With Linux offload, runs of
    /// TCP segments of one connection go out as single GSO writes.
    [[nodiscard]] std::expected<std::size_t, std::error_code> write_batch(
        std::span<const std::span<const std::byte>> packets);

    /// Counters of this queue (like read() and write(), not for concurrent use).
    [[nodiscard]] device_statistics statistics() const noexcept;
    /// Remove the interface (if created) and close the descriptor. Idempotent; the destructor calls it.
    void close() noexcept;

    struct implementation;

private:
    explicit device(std::unique_ptr<implementation> impl) noexcept;
    std::unique_ptr<implementation> impl_;
};
} // namespace tau::tun
