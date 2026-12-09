#pragma once

// The desktop TUN client ("global mode", PLAN §14 M4): creates the device from the [[inbound]] type = "tun" section,
// runs the TUN inbound engine(s) with the session pipeline, keeps the direct outbound's sockets on the physical
// interface as the network changes, and on the way out closes the device, which removes its routes and restores
// the system's DNS settings. Linux, macOS, Windows and FreeBSD; Android and iOS get their device from the system
// and use apps/libtauedge instead.

#include <pace/runtime.hpp>

#include <atomic>
#include <cstddef>
#include <expected>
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
/// binding (FreeBSD) or before the binding is known. They land in device_config::excluded_routes. Only the direct
/// outbound exists so far, which has no server, so this is empty: the hook for M2/M5's proxy outbounds.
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
    direct_settings direct;
    /// Things the user should know that do not stop the node (logged as warnings by tun_client::create()).
    std::vector<std::string> notes;
};

/// The plan for inbound[index], or every reason it cannot run here, with TOML paths. Expects a validated config.
[[nodiscard]] std::expected<tun_plan, std::vector<config::problem>> plan_tun(
    const config::edge_config& config,
    std::size_t index
);

/// Checks beyond config::validate() that depend on running as a desktop node on this platform: a TUN device needs
/// an address, policy routing and routing marks are Linux-only, split DNS is unavailable on FreeBSD, and so on.
/// `tauedge check` and `tauedge run` report them.
[[nodiscard]] std::vector<config::problem> check(const config::edge_config& config);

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
    /// Creates the device (root/administrator; Linux: CAP_NET_ADMIN) and the session pipeline and binds the direct
    /// outbound to its egress interface. The error is a message for the user: permission problems and a missing
    /// wintun.dll say so.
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

    /// Runs the engines (one per context of `workers` on a Linux multi-queue device, else one on context 0) and the
    /// network monitor until stop() or the caller's cancellation, or until a fatal device error, which it throws.
    /// Returns normally after stop(). Call on workers.context(0); runs once.
    pace::task<void> run(pace::runtime& workers);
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

    [[nodiscard]] pipeline& sessions() noexcept
    {
        return *pipeline_;
    }

    /// Filled in when run() returns.
    [[nodiscard]] const tun_client_statistics& statistics() const noexcept
    {
        return statistics_;
    }

private:
    tun_client(tun_plan plan, tau::tun::device device, std::unique_ptr<pipeline> sessions);

    pace::task<void> serve(pace::runtime& workers);
    pace::task<void> run_engines(pace::runtime& workers);
    pace::task<void> watch_network(pace::io_context& io);
    /// follow_default: binds the direct outbound to the current default interface if it changed. Context 0 only.
    void refresh_egress(bool update_device);
    void apply_egress(std::optional<unsigned> interface_index);

    tun_plan plan_;
    tau::tun::device device_;
    std::unique_ptr<pipeline> pipeline_;
    pace::cancellation_source stop_;
    std::atomic<bool> stopping_{false};
    std::optional<tau::tun::egress_interface> egress_; ///< follow_default: the interface bound now.
    tun_client_statistics statistics_;
#if defined(__linux__)
    /// Destroyed with the client, after the runtime whose contexts they are bound to has returned.
    std::optional<tun::device_queues> queues_;
#endif
};
} // namespace tau::edge::node
