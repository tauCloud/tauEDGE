#pragma once

// A running node (PLAN §14): TCP/UDP forwarding, TLS/HTTP publication, the local proxy
// inbounds (mixed, socks, http), the protocol servers (anytls, vless, hysteria2) and the TUN client, in front of one
// generation of outbounds, DNS client and router (pipeline.hpp), with hot reload.
//
// Generations: a pipeline is built from one configuration snapshot and held by shared_ptr. Every session takes the
// generation current when it starts and keeps it until it ends; a reload builds a new generation and makes it
// current, so new sessions follow the new configuration while existing ones finish on the old one. Simple
// forwarding generations are released with their last session. Context-bound clients retire on their owning
// workers after background work drains. Custom QUIC paths retain their dependencies until transport close completes.
//
// Inbounds on reload (config::diff()): added listeners start, removed ones stop, and changed ones restart when a
// listener setting changed (anything but the sniff settings, which only need the new generation). Gateway target
// changes and anytls or vless user changes are applied in place. Existing sessions keep their target or authenticated
// user. Unchanged listeners keep running, keep their established connections, and hand new sessions to the new
// generation. TUN inbound changes (and adding or removing one) apply at the next start: re-creating the device would
// cut every connection and needs the privileges the node may have dropped; its sessions use the new generation (rules,
// outbounds, DNS) at once. A selector whose settings did not change keeps its choice. Service lists are checked on
// every update. Disabling a live TUN requires restarting. Identity, roles, [backend] and [vnet] apply at the next
// start; [log] at once.
//
// A reload that the configuration source rejects never reaches the node (config_source keeps the configuration in
// effect); one whose generation fails to build (an interface named by bind_interface is missing) is logged and
// changes nothing. Listeners are bound before publication. Reusing a port can require stopping the previous
// listener first. If binding fails we try to restore it, but its established connections have already ended.
//
// A listener that fails while the node runs is bound again on the same port, after a delay that doubles from
// node_options::listener_retry. Its connections end with it; the other listeners and the node keep running. A failing
// listener during startup, or a failing TUN client, WireGuard, IKEv2 or management service, still ends run().

#include <pace/net/tcp.hpp>
#include <pace/runtime.hpp>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <edge/backend/client.hpp>
#include <edge/config/config.hpp>
#include <edge/config/reload.hpp>
#include <edge/core/inbound.hpp>
#include <edge/core/sessions.hpp>
#include <edge/node/listeners.hpp>
#include <edge/node/pipeline.hpp>
#ifndef TAUEDGE_GATEWAY_ONLY
#include <edge/node/ikev2.hpp>
#include <edge/node/tun_client.hpp>
#include <edge/node/tunnels.hpp>
#include <edge/node/wireguard.hpp>
#endif
#include <edge/services/gateway/udp.hpp>

namespace tau::edge::node
{
class tun_client;
struct management_keys;

/// Checks beyond config::validate() for running as a desktop node on this platform: what the pipeline's
/// constructors would reject (rule and DNS server errors, unsupported settings, located by TOML path), a TUN
/// device needs an address, policy routing and routing marks are Linux-only, split DNS is unavailable on FreeBSD,
/// and so on. `tauedge check` and `tauedge run` report them, and config_source runs it on every reload.
[[nodiscard]] std::vector<config::problem> check(const config::edge_config& config);

struct node_options
{
    /// Create the device of a TUN inbound. Off: the TUN inbound is ignored (tests without privileges).
    bool tun = true;
    /// Delay before a failed listener is bound again. It doubles up to 32 times this value while the listener keeps
    /// failing, and starts over once it has served for a minute.
    std::chrono::milliseconds listener_retry{1000};
    /// Binds the configured listeners. Tests substitute it to make one fail.
    std::function<decltype(make_listener)> make = make_listener;
};

/// What apply() did.
struct apply_result
{
    /// A new generation is current.
    bool applied = false;
    /// Why not, when it failed.
    std::string error;
    std::vector<std::string> started;
    std::vector<std::string> stopped;
    std::vector<std::string> restarted;
    /// Listeners that kept running with a new target or user table.
    std::vector<std::string> updated;
};

/// Revision zero means no source revision is associated with this snapshot (e.g. a direct apply).
struct runtime_status
{
    std::uint64_t published_revision = 0;
    std::uint64_t applied_revision = 0;
    /// Last backend revision both installed and cached after the listeners bound.
    std::uint64_t backend_revision = 0;
    /// Last traffic receipt committed during this process.
    std::uint64_t last_report_seq = 0;
    std::string last_sync_error;
    std::string last_report_error;
    std::uint64_t generation = 1;
    std::size_t retired_generations = 0;
    std::string last_apply_error;
    std::vector<std::string> pending_restart;
};

/// One [[inbound]] with a listening socket, whether it is serving or waiting to be bound again.
struct listener_status
{
    std::string tag;
    std::string type;
    /// The last bound address and port.
    target address;
    bool udp = false;
    bool serving = false;
    /// Times it stopped serving because of an error, since it was last configured. Failed attempts to bind it again
    /// do not count.
    std::uint64_t failures = 0;
    /// When the last of them happened; the epoch if none did.
    std::chrono::sys_seconds failed_at{};
};

class edge_node
{
public:
    /// Builds the first generation and, when the configuration has a TUN inbound (and options.tun), creates its
    /// device (needs privileges). Binds nothing else yet. The configuration must be valid (config::load with
    /// check()). The error is a message for the user.
    [[nodiscard]] static std::expected<std::unique_ptr<edge_node>, std::string> create(
        std::shared_ptr<const config::edge_config> config,
        node_options options = {}
    );

    /// Closes the TUN device and destroys every generation. The runtime given to run() must have returned and must
    /// still exist.
    ~edge_node();
    edge_node(const edge_node&) = delete;
    edge_node& operator=(const edge_node&) = delete;

    /// The contexts run() wants (the maximum needed for the TUN and TCP workers).
    [[nodiscard]] std::size_t workers() const noexcept;

    /// Starts the listeners (on context 0) and the TUN client, and runs until stop() or the caller's
    /// cancellation; then stops every listener and waits for their connections. Throws when an inbound of the
    /// initial configuration cannot listen, or the TUN client fails. Call on workers.context(0); runs once.
    /// Optional local management reloads publish to this source. It must outlive run() and be followed by the node.
    pace::task<void> run(pace::runtime& workers, config::config_source* source = nullptr);
    /// Ends run(). Thread-safe.
    void stop() noexcept;

    /// Makes `next` the configuration: builds its generation and updates the listeners (see the top of this
    /// header). On context 0, before or while run() runs; not concurrently with itself. Never throws for a bad
    /// configuration: the result says what happened, and the log too.
    pace::task<apply_result> apply(std::shared_ptr<const config::edge_config> next);
    /// Applies every reload `source` publishes, until it stops (or the caller is cancelled). On context 0.
    pace::task<void> follow(config::config_source& source);

    /// Last publication observed by follow(), actual runtime state, and restart-only changes. Thread-safe.
    [[nodiscard]] runtime_status status() const;
    /// The current generation.
    [[nodiscard]] std::shared_ptr<pipeline> current() const;
    /// How many generations were built (1 after create()).
    [[nodiscard]] std::uint64_t generation() const noexcept;
    /// The address an inbound's listener is bound to (from its start until it stops or fails): TCP, or UDP for udp
    /// and hysteria2. Context 0 only.
    [[nodiscard]] std::optional<pace::tcp::endpoint> listening(std::string_view tag) const;

    /// Every listener by tag, including those waiting to be bound again. Context 0 only.
    [[nodiscard]] std::vector<listener_status> listeners() const;
    /// Prometheus exposition for local sites and leased origins. Context 0 only.
    [[nodiscard]] std::string distribution_metrics() const;
    /// Listener failures since the node was created, including those of listeners removed since. Context 0 only.
    [[nodiscard]] std::uint64_t listener_failures() const noexcept;

    /// Active mappings and drop counters for a running UDP forwarding listener. Context 0 only.
    [[nodiscard]] std::optional<services::gateway::udp_status> udp_status(std::string_view tag) const;

    /// Health and selection counters for a referenced upstream group. Context 0 only.
    [[nodiscard]] std::vector<services::gateway::upstream_status> upstream_status(std::string_view tag) const;

    /// True when an idle authenticated reverse tunnel channel is ready. Context 0 only.
    [[nodiscard]] bool tunnel_available(std::string_view tag) const;

    /// One session index across all active and draining generations.
    [[nodiscard]] session_registry& sessions() noexcept
    {
        return sessions_;
    }

    /// The TUN client, if any.
    [[nodiscard]] tun_client* tun() noexcept
    {
#ifndef TAUEDGE_GATEWAY_ONLY
        return tun_.get();
#else
        return nullptr;
#endif
    }

private:
    class dispatcher;
    struct listener;

    edge_node(std::shared_ptr<pipeline> first, node_options options);

    pace::task<apply_result> apply_revision(std::shared_ptr<const config::edge_config> next, std::uint64_t revision);
    pace::task<apply_result> apply_configuration(
        std::shared_ptr<const config::edge_config> next,
        bool local_reload = false
    );
    pace::async_mutex& update_mutex();
    void initialize_control(std::shared_ptr<const config::edge_config> local);
    pace::task<void> bootstrap_control();
    pace::task<void> start_control(pace::task_group& group);
    pace::task<void> checkpoint_loop();
    pace::task<void> sync_loop();
    pace::task<void> report_loop();
    pace::task<bool> apply_policy(backend::policy next);
    void collect_retired();
    void install(std::shared_ptr<pipeline> next);
    /// Bind without serving sessions until the whole replacement is ready.
    std::shared_ptr<listener> bind_listener(const config::inbound_config& inbound, const upstream_table& upstreams);
    void start_listener(std::shared_ptr<listener> entry);
    pace::task<void> stop_listener(std::string_view tag);
    /// Runs a listener until it is stopped, binding it again whenever it fails.
    pace::task<void> serve_listener(std::shared_ptr<listener> entry);
    /// Waits `delay`, then tries once to bind a failed listener.
    pace::task<void> rebind_listener(listener& entry, std::chrono::milliseconds delay);
    void record_failure(listener& entry);
    void on_egress(std::optional<unsigned> index);

    node_options options_;
    session_registry sessions_;
#ifndef TAUEDGE_GATEWAY_ONLY
    std::unique_ptr<tun_client> tun_;
#endif
    std::unique_ptr<dispatcher> listener_handler_;
    std::unique_ptr<dispatcher> tun_handler_;

    mutable std::mutex mutex_; ///< Guards current_, retired_, default_interface_ and status_.
    std::shared_ptr<pipeline> current_;
    std::vector<std::shared_ptr<pipeline>> retired_;
    std::optional<unsigned> default_interface_;
    runtime_status status_;
    // Keep only restart-sensitive fields, not the original passwords or outbound configuration.
    config::node_config initial_node_;
    std::optional<config::backend_config> initial_backend_;
    std::optional<config::accounting_config> initial_accounting_;
    std::optional<config::vnet_config> initial_vnet_;
    std::optional<config::inbound_config> initial_tun_;

    // Context 0 only.
    // Keep a separate file snapshot only when the backend owns configuration sections.
    std::unique_ptr<backend::client> control_;
    std::shared_ptr<const config::edge_config> local_;
    std::optional<backend::policy> policy_;
    std::optional<pace::async_mutex> updates_;
    pace::runtime* runtime_ = nullptr;
    pace::task_group* group_ = nullptr; ///< run()'s group while it runs.
    std::vector<std::shared_ptr<listener>> listeners_;
    std::uint64_t listener_failures_ = 0;
    /// Held by a reload and while a failed listener is replaced: a reload keeps references to the running listeners
    /// across suspensions. Created by run().
    std::optional<pace::async_mutex> listener_updates_;
    upstream_table upstreams_;
    std::shared_ptr<management_keys> management_keys_;
#ifndef TAUEDGE_GATEWAY_ONLY
    tunnel_table tunnels_;
    std::shared_ptr<services::vpn::wireguard> wireguard_;
    std::shared_ptr<services::vpn::ikev2_server> ikev2_;
#endif
    pace::cancellation_source stop_source_;
    std::atomic<bool> stop_requested_{false};
};
} // namespace tau::edge::node
