#pragma once

// The desktop TUN client ("global mode", PLAN §14 M4): creates the device from the [[inbound]] type = "tun" section,
// runs the TUN inbound engine(s) with the node's session handler, tracks the physical interface the direct
// outbounds' sockets must leave through as the network changes, and on the way out closes the device, which removes
// its routes and restores the system's DNS settings. Linux, macOS, Windows and FreeBSD; Android and iOS get their
// device from the system and use apps/libtauedge instead.

#include <pace/runtime.hpp>

#include <atomic>
#include <cstddef>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <edge/config/config.hpp>
#include <edge/core/tun/tun_workers.hpp>
#include <edge/node/pipeline.hpp>
#include <tau/tun/device.hpp>
#include <tau/tun/route.hpp>
#include <tau/tun/stack.hpp>

namespace tau::edge::node
{
/// Destinations that must keep the system's routes whatever the TUN routes say: the server addresses of proxy
/// outbounds, whose own connections would otherwise loop into the device on platforms without per-socket interface
/// binding (FreeBSD) or before the binding is known. They land in device_config::excluded_routes: the numeric
/// servers of socks/http/anytls/vless/hysteria2 outbounds without detour (a server given by name is not resolved here:
/// the direct outbound's binding keeps it off the tunnel where the platform binds sockets).
[[nodiscard]] std::vector<tau::tun::ip_prefix> bypass_prefixes(const config::edge_config& config);

/// What the node does with a TUN inbound on this platform.
struct tun_plan
{
    std::size_t inbound_index = 0;
    std::string tag;
    /// Addresses, routes (route_address, auto_route's /0, the DNS servers' host routes), exclusions
    /// (route_exclude_address and bypass_prefixes()), Linux policy routing and the system DNS settings.
    tau::tun::device_config device;
    /// tun::default_stack_config() with the inbound's limits.
    tau::tun::stack_config stack;
    /// Engines: inbound.workers on Linux, 1 elsewhere.
    std::size_t workers = 1;
    /// The node's direct outbound (primary_direct()).
    direct_settings direct;
    /// Some direct outbound follows the default interface: track it (egress_mode::follow_default).
    bool follow_default = false;
    /// The inbound answers DNS itself (dns_hijack upstreams).
    bool hijacks_dns = false;
    /// Things the user should know that do not stop the node (logged as warnings by tun_client::create()).
    std::vector<std::string> notes;
};

/// The plan for inbound[index], or every reason it cannot run here, with TOML paths. Expects a validated config.
[[nodiscard]] std::expected<tun_plan, std::vector<config::problem>> plan_tun(
    const config::edge_config& config,
    std::size_t index
);

/// Engine and session counters summed over the engines, for logs and tests.
struct tun_client_statistics
{
    std::uint64_t packets_read = 0;
    std::uint64_t packets_written = 0;
    std::uint64_t tcp_sessions = 0;
    std::uint64_t udp_sessions = 0;
    std::uint64_t egress_changes = 0;
};

class tun_client
{
public:
    /// Called on context 0 with the interface direct sockets must leave through now (nothing: none is up), when
    /// it changes.
    using egress_callback = std::function<void(std::optional<unsigned> interface_index)>;

    /// Creates the device (root/administrator; Linux: CAP_NET_ADMIN) and, when a direct outbound follows the default
    /// interface, looks it up (egress_interface()). The error is a message for the user: permission problems and a
    /// missing wintun.dll say so.
    [[nodiscard]] static std::expected<std::unique_ptr<tun_client>, std::string> create(
        const config::edge_config& config
    );

    /// Closes the device: its routes go and the system's DNS settings come back. The runtime given to run() must
    /// have returned and must still exist (the device queues are registered with its contexts).
    ~tun_client();
    tun_client(const tun_client&) = delete;
    tun_client& operator=(const tun_client&) = delete;

    /// The contexts run() wants: build the pace::runtime with this many.
    [[nodiscard]] std::size_t workers() const noexcept
    {
        return plan_.workers;
    }

    /// The default interface direct sockets leave through now (follow_default), as last reported.
    [[nodiscard]] std::optional<unsigned> egress_interface() const noexcept;

    /// Runs the engines (one per context of `workers` on a Linux multi-queue device, else one on context 0), each
    /// handing its sessions to `handler`, and the network monitor, which reports egress changes to `on_egress`, until
    /// stop() or the caller's cancellation, or until a fatal device error, which it throws. Returns normally after
    /// stop(). Call on workers.context(0); runs once. `handler` must outlive run().
    pace::task<void> run(pace::runtime& workers, session_handler& handler, egress_callback on_egress = {});
    /// Ends run(). Thread-safe.
    void stop() noexcept;

    [[nodiscard]] const tau::tun::device& device() const noexcept
    {
        return device_;
    }

    [[nodiscard]] const tun_plan& plan() const noexcept
    {
        return plan_;
    }

    /// Filled in when run() returns.
    [[nodiscard]] const tun_client_statistics& statistics() const noexcept
    {
        return statistics_;
    }

private:
    tun_client(tun_plan plan, tau::tun::device device);

    pace::task<void> serve(pace::runtime& workers, session_handler& handler);
    pace::task<void> run_engines(pace::runtime& workers, session_handler& handler);
    pace::task<void> watch_network(pace::io_context& io);
    /// follow_default: records the current default interface if it changed and reports it. Context 0 only.
    void refresh_egress(bool update_device);

    tun_plan plan_;
    tau::tun::device device_;
    pace::cancellation_source stop_;
    std::atomic<bool> stopping_{false};
    std::optional<tau::tun::egress_interface> egress_; ///< follow_default: the interface bound now.
    egress_callback on_egress_;
    tun_client_statistics statistics_;
#if defined(__linux__)
    /// Destroyed with the client, after the runtime whose contexts they are bound to has returned.
    std::optional<tun::device_queues> queues_;
#endif
};
} // namespace tau::edge::node
