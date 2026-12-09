#pragma once

// A running node (PLAN §14 M1 "a usable local proxy", M2 "the server replaces the three protocols"): the local proxy
// inbounds (mixed, socks, http), the protocol servers (anytls, vless, hysteria2) and the TUN client, in front of one
// generation of outbounds, DNS client and router (pipeline.hpp), with hot reload.
//
// Generations: a pipeline is built from one configuration snapshot and held by shared_ptr. Every session takes the
// generation current when it starts and keeps it until it ends; a reload builds a new generation and makes it
// current, so new sessions follow the new configuration while existing ones finish on the old one. Retired
// generations stay alive until the node is destroyed: their DNS client keeps per-context resolvers that may only be
// destroyed on their contexts, and a urltest group may be measuring on one. Reloads are rare, so this costs little.
//
// Inbounds on reload (config::diff()): added listeners start, removed ones stop, and changed ones restart when a
// listener setting changed (anything but the sniff settings, which only need the new generation). An anytls or vless
// inbound whose users alone changed keeps running and takes the new user table (tau_proxy's update_users/set_users):
// its connections stay, authenticated ones keep their user. Unchanged listeners keep running, keep their established
// connections, and hand new sessions to the new generation. TUN inbound changes (and adding or removing one) apply at
// the next start: re-creating the device would cut every connection and needs the privileges the node may have dropped;
// its sessions use the new generation (rules, outbounds, DNS) at once. A selector whose settings did not change keeps
// its choice. [node], [backend] and [vnet] apply at the next start; [log] at once.
//
// A reload that the configuration source rejects never reaches the node (config_source keeps the configuration in
// effect); one whose generation fails to build (an interface named by bind_interface is missing) is logged and
// changes nothing.

#include <pace/net/tcp.hpp>
#include <pace/runtime.hpp>

#include <atomic>
#include <cstdint>
#include <expected>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <edge/config/config.hpp>
#include <edge/config/reload.hpp>
#include <edge/core/inbound.hpp>
#include <edge/node/pipeline.hpp>
#include <edge/node/tun_client.hpp>

namespace tau::edge::node
{
/// Checks beyond config::validate() for running as a desktop node on this platform: what the pipeline's
/// constructors would reject (rule and DNS server errors, unsupported settings, located by TOML path), a TUN
/// device needs an address, policy routing and routing marks are Linux-only, split DNS is unavailable on FreeBSD,
/// and so on. `tauedge check` and `tauedge run` report them, and config_source runs it on every reload.
[[nodiscard]] std::vector<config::problem> check(const config::edge_config& config);

struct node_options
{
    /// Create the device of a TUN inbound. Off: the TUN inbound is ignored (tests without privileges).
    bool tun = true;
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
    /// Listeners that kept running with a new user table.
    std::vector<std::string> updated;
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

    /// The contexts run() wants (the TUN client's engines; else 1).
    [[nodiscard]] std::size_t workers() const noexcept;

    /// Starts the listeners (on context 0) and the TUN client, and runs until stop() or the caller's
    /// cancellation; then stops every listener and waits for their connections. Throws when an inbound of the
    /// initial configuration cannot listen, or the TUN client fails. Call on workers.context(0); runs once.
    pace::task<void> run(pace::runtime& workers);
    /// Ends run(). Thread-safe.
    void stop() noexcept;

    /// Makes `next` the configuration: builds its generation and updates the listeners (see the top of this
    /// header). On context 0, before or while run() runs; not concurrently with itself. Never throws for a bad
    /// configuration: the result says what happened, and the log too.
    pace::task<apply_result> apply(std::shared_ptr<const config::edge_config> next);
    /// Applies every reload `source` publishes, until it stops (or the caller is cancelled). On context 0.
    pace::task<void> follow(config::config_source& source);

    /// The current generation.
    [[nodiscard]] std::shared_ptr<pipeline> current() const;
    /// How many generations were built (1 after create()).
    [[nodiscard]] std::uint64_t generation() const noexcept;
    /// The address an inbound's listener is bound to (from its start until it stops): TCP, or UDP for hysteria2.
    /// Context 0 only.
    [[nodiscard]] std::optional<pace::tcp::endpoint> listening(std::string_view tag) const;

    /// The TUN client, if any.
    [[nodiscard]] tun_client* tun() noexcept
    {
        return tun_.get();
    }

private:
    class dispatcher;
    struct listener;

    edge_node(std::shared_ptr<pipeline> first, node_options options);

    void install(std::shared_ptr<pipeline> next);
    /// Creates and spawns the listener of `inbound` into the run() group. Throws when it cannot listen.
    void start_listener(const config::inbound_config& inbound);
    pace::task<void> stop_listener(std::string_view tag);
    /// Gives a running anytls or vless inbound the users of `next` and makes `next` its configuration.
    static void update_users(listener& entry, const config::inbound_config& next);
    static pace::task<void> serve_listener(std::shared_ptr<listener> entry);
    void on_egress(std::optional<unsigned> index);

    node_options options_;
    std::unique_ptr<tun_client> tun_;
    std::unique_ptr<dispatcher> proxy_handler_;
    std::unique_ptr<dispatcher> tun_handler_;

    mutable std::mutex mutex_; ///< Guards current_, retired_, default_interface_ and generation_.
    std::shared_ptr<pipeline> current_;
    std::vector<std::shared_ptr<pipeline>> retired_;
    std::optional<unsigned> default_interface_;
    std::uint64_t generation_ = 1;

    // Context 0 only.
    pace::task_group* group_ = nullptr; ///< run()'s group while it runs.
    std::vector<std::shared_ptr<listener>> listeners_;
    std::vector<std::string> warned_types_;
    pace::cancellation_source stop_source_;
    std::atomic<bool> stop_requested_{false};
};
} // namespace tau::edge::node
