#pragma once
#include <pace/net/udp.hpp>
#include <pace/runtime/cancellation.hpp>
#include <pace/runtime/io_context.hpp>
#include <pace/runtime/task.hpp>
#include <pace/runtime/task_group.hpp>

#include <atomic>
#include <cstddef>
#include <functional>
#include <memory>
#include <string>
#include <vector>

#include <edge/core/detail/realm.hpp>
#include <edge/core/inbound.hpp>
#include <edge/core/outbound.hpp>
#include <edge/core/site.hpp>
#include <tau/proxy/hysteria2/server.hpp>

namespace tau::edge
{
namespace detail
{
class proxy_bridge;
} // namespace detail

/// Options of the Hysteria 2 inbound (sing-box's `hysteria2` inbound).
struct hysteria2_inbound_options
{
    /// session_meta::inbound_tag of every session.
    std::string tag;
    /// Numeric address and UDP port to listen on; port 0 picks a free one (see bound_address()).
    pace::udp::endpoint listen{"127.0.0.1", 0};
    /// QUIC connections served at once; further connections are closed at once.
    std::size_t max_connections = 1024;
    /// The Hysteria 2 server: certificate, users, Salamander, bandwidths, masquerade, QUIC settings.
    tau::proxy::hysteria2::server_options server;
    bool dual_stack = false;
    std::optional<detail::realm_options> realm;
    std::function<site_statistics()> website_stats{};
};

/// A Hysteria 2 server (tau_proxy) on a QUIC listener. Every proxied TCP stream becomes a TCP session and every UDP
/// session a UDP session (its first datagram names session_meta::destination), with the user's name in
/// session_meta::user and the client's address in session_meta::source. The listener is bound by the constructor;
/// everything runs on the context given to it. The handler must outlive run().
class hysteria2_inbound final : public inbound
{
public:
    /// Throws std::invalid_argument for a zero max_connections, missing credentials, an unusable certificate or a
    /// short obfs password, and std::system_error when binding fails.
    hysteria2_inbound(pace::io_context& io, hysteria2_inbound_options options, session_handler& handler);
    ~hysteria2_inbound() override;
    hysteria2_inbound(const hysteria2_inbound&) = delete;
    hysteria2_inbound& operator=(const hysteria2_inbound&) = delete;

    /// See inbound::run(). Returns normally after stop(); throws operation_canceled for the caller's cancellation.
    pace::task<void> run() override;
    void stop() noexcept override;
    [[nodiscard]] target bound_address() const override;
    [[nodiscard]] const std::string& tag() const noexcept override;

    /// QUIC connections being served now.
    [[nodiscard]] std::size_t connections() const noexcept;

    [[nodiscard]] std::optional<site_statistics> website_statistics() const
    {
        if (website_stats_)
        {
            return website_stats_();
        }
        return {};
    }

private:
    template <class Listener>
    pace::task<void> accept_loop(pace::task_group& group, Listener& socket);
    template <class Connection>
    pace::task<void> connection(Connection accepted);
    void close_listeners() noexcept;

    std::unique_ptr<detail::realm_server> realm_;
    std::function<site_statistics()> website_stats_;
    std::string tag_;
    std::size_t max_connections_;
    std::shared_ptr<detail::proxy_bridge> bridge_;
    std::unique_ptr<tau::proxy::hysteria2::server> server_;
    std::vector<tau::proxy::hysteria2::server::listener> listeners_;
    pace::cancellation_source stop_source_;
    std::atomic<bool> stop_requested_{false};
    bool ran_ = false;
    std::size_t active_ = 0;
};
} // namespace tau::edge
