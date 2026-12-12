#pragma once

// From edge_config to the objects that handle a node's sessions: the outbounds, the DNS client and the router, with
// the session handler chains in front of the router. One pipeline is one "generation" of a running node (node.hpp):
// built from one configuration snapshot, immutable afterwards, replaced as a whole on reload. Shared by the desktop
// node and the mobile C API (apps/libtauedge), which gets its TUN device from the system instead.

#include <pace/runtime/platform.hpp>

#include <cstddef>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include <edge/config/config.hpp>
#include <edge/core/dns_hijack.hpp>
#include <edge/core/outbound.hpp>
#include <edge/core/outbound/direct.hpp>
#include <edge/core/outbound/registry.hpp>
#include <edge/route/dns_client.hpp>
#include <edge/route/router.hpp>

namespace tau::edge
{
class urltest_outbound;
} // namespace tau::edge

namespace tau::edge::node
{
/// The index of the first inbound of type "tun", if any (validate() allows one).
[[nodiscard]] std::optional<std::size_t> find_tun_inbound(const config::edge_config& config) noexcept;

/// The node's direct outbound: the first [[outbound]] of type "direct", or an implicit one tagged "direct" with
/// default settings. It is the default detour of socks/http outbounds and of the DNS servers, so the TUN client's
/// egress binding applies to everything that leaves the node.
[[nodiscard]] config::outbound_config primary_direct(const config::edge_config& config);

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

/// The settings of a direct outbound from `outbound` (of type "direct").
///
/// bind_interface: unset or "auto" follows the default interface when the node has a TUN inbound (otherwise
/// nothing is bound); "none" binds nothing; anything else is an interface name. routing_mark becomes
/// egress.mark; with a TUN inbound using Linux policy routing its fwmark is the default, and then an unset
/// bind_interface binds nothing, since the mark alone keeps sockets off the tunnel.
///
/// `system_vpn`: the device belongs to the system's VPN framework (Android VpnService, iOS Network Extension), which
/// keeps the node's sockets out of the tunnel itself; then "auto" binds nothing and policy routing is ignored.
/// Throws std::invalid_argument for values validate() rejects and for another outbound type.
[[nodiscard]] direct_settings make_direct_settings(
    const config::edge_config& config,
    const config::outbound_config& outbound,
    bool system_vpn = false
);

/// The index of the interface called `name` (Windows: its alias, as tau::tun::egress_interface::name), or nothing.
[[nodiscard]] std::optional<unsigned> find_interface_index(const std::string& name);

/// How a pipeline is built beyond its configuration.
struct pipeline_options
{
    /// See make_direct_settings().
    bool system_vpn = false;
    /// Runs on every socket of the direct outbounds (direct_options::egress.protect), e.g. Android's protect().
    std::function<void(pace::native_socket_type)> protect{};
    /// The interface direct outbounds following the default interface bind to now (the TUN client tracks it).
    std::optional<unsigned> default_interface{};
    /// Fail when a bind_interface names no interface of this host. Off: such an outbound binds no interface (for
    /// configuration checks, which must not depend on this host, and for phones, whose interfaces come and go).
    bool require_interfaces = true;
    /// The generation this one replaces: a selector whose settings did not change keeps its choice.
    const class pipeline* previous = nullptr;
};

/// One direct outbound of a pipeline and how it was configured.
struct direct_entry
{
    direct_outbound* outbound = nullptr;
    /// Its settings; options.egress is the binding without the default interface (mark, protect, fixed interface).
    direct_settings settings;
};

/// Everything that handles a node's sessions for one configuration:
/// - the outbounds of [[outbound]] in an outbound_registry, built in dependency order, socks/http outbounds reaching
///   their servers through their detour or the node's direct outbound (primary_direct());
/// - the DNS client of [dns] (when it has servers), sending through the direct outbound, which then resolves
///   destinations through it;
/// - the router of [route], looking outbounds up in the registry;
/// - the handler chains in front of it: a debug line per session (the end-to-end tests rely on it), then for the
///   TUN inbound DNS hijacking when it has dns_hijack upstreams.
/// Every object is immutable or synchronized, so one pipeline serves every context at once. Before destruction
/// retire context-bound clients on their owners or stop all contexts that used the pipeline.
class pipeline
{
public:
    /// Builds every object. Throws std::invalid_argument "<TOML path>: <reason>" for what the constructors reject
    /// (check() reports the same problems beforehand) and for a bind_interface naming no interface.
    explicit pipeline(std::shared_ptr<const config::edge_config> config, pipeline_options options = {});
    pipeline(const pipeline&) = delete;
    pipeline& operator=(const pipeline&) = delete;
    ~pipeline();

    /// What proxy inbounds (and any inbound but the TUN one) hand their sessions to: logging, then the router.
    [[nodiscard]] session_handler& handler() noexcept;
    /// What the TUN inbound hands its sessions to: logging, DNS hijacking (with dns_hijack upstreams), the router.
    [[nodiscard]] session_handler& tun_handler() noexcept;

    /// The node's direct outbound (primary_direct()).
    [[nodiscard]] direct_outbound& direct() noexcept;
    /// Every direct outbound, the primary one first.
    [[nodiscard]] std::span<const direct_entry> directs() const noexcept;
    /// Binds the direct outbounds that follow the default interface to `index` (nothing: unbound), for sockets
    /// created from now on. Thread-safe.
    void set_default_interface(std::optional<unsigned> index);

    [[nodiscard]] outbound_registry& outbounds() noexcept;
    [[nodiscard]] route::router& router() noexcept;
    /// The DNS client, or null without [dns] servers.
    [[nodiscard]] route::dns_client* dns() noexcept;
    /// Whether the TUN inbound's port-53 sessions are answered locally.
    [[nodiscard]] bool hijacks_dns() const noexcept;
    /// Whether the node must retain this generation after the last session for context-bound cleanup.
    [[nodiscard]] bool requires_shutdown() const noexcept;
    /// Poll only after the generation is no longer published and its last session has ended. Cancels background
    /// work and releases pooled clients. False keeps the pipeline and its borrowed dependencies for the next poll.
    [[nodiscard]] bool try_retire() noexcept;
    [[nodiscard]] const config::edge_config& configuration() const noexcept;
    [[nodiscard]] const std::shared_ptr<const config::edge_config>& configuration_ptr() const noexcept;

private:
    class session_logger;
    struct problems;

    pipeline(std::shared_ptr<const config::edge_config> config, pipeline_options options, problems* found);
    void build(problems* found);

    friend std::vector<config::problem> check_pipeline(const config::edge_config& config);

    std::shared_ptr<const config::edge_config> config_;
    pipeline_options options_;
    /// The node's direct outbound when the configuration has no direct one (not in the registry).
    std::unique_ptr<direct_outbound> implicit_direct_;
    /// Private direct detours for SOCKS/HTTP proxies overriding the primary socket binding.
    std::vector<std::unique_ptr<direct_outbound>> proxy_directs_;
    outbound_registry outbounds_;
    std::vector<urltest_outbound*> probes_;
    std::vector<std::function<bool()>> retire_clients_;
    std::vector<direct_entry> directs_;
    std::unique_ptr<route::dns_client> dns_;
    std::unique_ptr<dns_forwarder> tun_forwarder_;
    std::unique_ptr<route::router> router_;
    std::unique_ptr<dns_hijack> tun_hijack_;
    std::unique_ptr<session_logger> logger_;
    std::unique_ptr<session_logger> tun_logger_;
};

/// Builds a pipeline from `config` without binding interfaces and returns every problem the constructors report,
/// located by TOML path (outbound[i], dns.servers[i], dns.rules[i], route.rules[i], ...), plus what the node does
/// not support although the configuration schema accepts it. Part of node::check().
[[nodiscard]] std::vector<config::problem> check_pipeline(const config::edge_config& config);
} // namespace tau::edge::node
