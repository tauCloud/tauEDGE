#pragma once

// From edge_config to the objects a TUN client runs: the stack settings and the session handler chain
// (logging -> dns_hijack -> relay_handler -> direct outbound). Shared by the desktop node (tun_client.hpp) and the
// mobile C API (apps/libtauedge), which gets its device from the system instead.

#include <cstddef>
#include <memory>
#include <optional>
#include <string>

#include <edge/config/config.hpp>
#include <edge/core/dns_hijack.hpp>
#include <edge/core/outbound.hpp>
#include <edge/core/outbound/direct.hpp>
#include <edge/core/relay.hpp>
#include <tau/tun/stack.hpp>

namespace tau::edge::node
{
/// The index of the first inbound of type "tun", if any (validate() allows one).
[[nodiscard]] std::optional<std::size_t> find_tun_inbound(const config::edge_config& config) noexcept;

/// `base` with the inbound's [inbound.stack] limits applied.
[[nodiscard]] tau::tun::stack_config apply_stack_limits(
    const config::inbound_config& inbound,
    tau::tun::stack_config base
);

/// The outbound sessions leave through: the first [[outbound]], or an implicit direct one tagged "direct".
[[nodiscard]] config::outbound_config default_outbound(const config::edge_config& config);

/// How the direct outbound keeps its sockets out of the tunnel (PLAN §6.1, "防路由回环").
enum class egress_mode
{
    /// No interface binding (a routing mark or the platform's VPN framework may still keep sockets out).
    none,
    /// Bind to tau::tun::default_interface() and follow it across network changes.
    follow_default,
    /// Bind to one named interface.
    fixed,
};

struct direct_settings
{
    std::string tag = "direct";
    direct_options options;
    egress_mode egress = egress_mode::none;
    /// egress_mode::fixed: the interface's name (Windows: its alias).
    std::string interface_name;
};

/// The direct outbound's settings from `outbound`.
///
/// bind_interface: unset or "auto" follows the default interface when the node has a TUN inbound (otherwise
/// nothing is bound); "none" binds nothing; anything else is an interface name. routing_mark becomes
/// egress.mark; with a TUN inbound using Linux policy routing its fwmark is the default, and then an unset
/// bind_interface binds nothing, since the mark alone keeps sockets off the tunnel.
///
/// `system_vpn`: the device belongs to the system's VPN framework (Android VpnService, iOS Network Extension), which
/// keeps the node's sockets out of the tunnel itself; then "auto" binds nothing and policy routing is ignored.
/// Throws std::invalid_argument for values validate() rejects.
[[nodiscard]] direct_settings make_direct_settings(
    const config::edge_config& config,
    const config::outbound_config& outbound,
    bool system_vpn = false
);

/// The session handler chain of a TUN inbound: a debug log line per session, then DNS hijacking (when the inbound
/// has dns_hijack upstreams), then relay_handler to the direct outbound. Safe to use from several contexts at
/// once (every link is stateless or synchronized), so the engines of a tun_inbound_group share one.
class pipeline
{
public:
    /// `tun` is the TUN inbound (for dns_hijack), or null. Throws std::invalid_argument for values validate()
    /// rejects.
    pipeline(const config::inbound_config* tun, direct_settings direct);
    pipeline(const pipeline&) = delete;
    pipeline& operator=(const pipeline&) = delete;
    ~pipeline();

    /// What the inbound calls for every session.
    [[nodiscard]] session_handler& handler() noexcept;
    [[nodiscard]] direct_outbound& direct() noexcept;
    [[nodiscard]] bool hijacks_dns() const noexcept;

private:
    class session_logger;

    std::unique_ptr<direct_outbound> direct_;
    std::unique_ptr<relay_handler> relay_;
    std::unique_ptr<dns_forwarder> forwarder_;
    std::unique_ptr<dns_hijack> hijack_;
    std::unique_ptr<session_logger> logger_;
};
} // namespace tau::edge::node
