#pragma once

#include <pace/tls.hpp>

#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <edge/core/inbound/proxy_inbound.hpp>
#include <tau/proxy/reality/reality.hpp>
#include <tau/proxy/vless/server.hpp>

namespace tau::edge
{
namespace detail
{
class proxy_bridge;
struct handshake_guard;
} // namespace detail

/// Options of the VLESS inbound (sing-box's `vless` inbound; the fallback is Xray's idea).
struct vless_inbound_options
{
    /// Listener, connection limit and handshake_timeout, which bounds the TLS handshake (not REALITY's: an
    /// unauthenticated REALITY connection is spliced to its dest for as long as it lasts) and reading the VLESS
    /// request. `users` and `udp` are not used.
    proxy_inbound_options listener;
    /// The VLESS server: users (with their flow) and the Mux.Cool/XUDP limits.
    tau::proxy::vless::server_options server;
    /// TLS termination: a server configuration with its identity (certificate chain and key) and ALPN. Unset with
    /// `reality` unset: plain TCP. With any Vision account, new TLS handshakes require TLS 1.3.
    std::optional<pace::tls::config> tls;
    /// REALITY instead of TLS.
    std::optional<tau::proxy::reality::server_options> reality;
    /// Where a connection that fails before VLESS authentication goes (not VLESS, an unknown user), with the bytes
    /// already read: spliced to this address over TCP, as Xray's fallbacks do. Unset: the connection is closed.
    std::optional<target> fallback;
    /// Bounds the TCP connection to the fallback.
    std::chrono::milliseconds fallback_connect_timeout{std::chrono::seconds(10)};
};

/// A VLESS server (tau_proxy) on a TCP listener, over plain TCP, TLS or REALITY, with XTLS Vision for TLS 1.3 or
/// REALITY users that have the flow. Every VLESS TCP request (and every TCP session of a Mux.Cool connection) becomes a
/// TCP session, every UDP request or XUDP flow a UDP session (its first datagram names session_meta::destination), with
/// the user's name in session_meta::user and the client's address in session_meta::source. Sessions run in the
/// inbound's task group: stop() ends them.
class vless_inbound final : public proxy_inbound
{
public:
    /// Throws std::invalid_argument for invalid listener options, both `tls` and `reality`, REALITY options its
    /// server rejects, or a Vision user without TLS 1.3 or REALITY; std::system_error when binding fails.
    vless_inbound(pace::io_context& io, vless_inbound_options options, session_handler& handler);
    ~vless_inbound() override;

    /// Replaces the user table (a reload that changed only the users); authenticated connections keep going.
    void set_users(std::vector<tau::proxy::vless::user> users);

protected:
    void on_stopped() noexcept override;
    pace::task<void> serve(pace::tcp::stream client, pace::deadline handshake) override;

private:
    pace::task<void> serve_rejected(tau::proxy::vless::rejected_connection rejected);
    void on_request(const tau::proxy::connection_info& from);

    std::optional<pace::tls::config> tls_;
    std::unique_ptr<tau::proxy::reality::server> reality_;
    std::optional<target> fallback_;
    std::chrono::milliseconds fallback_connect_timeout_;
    std::shared_ptr<detail::proxy_bridge> bridge_;
    std::unique_ptr<tau::proxy::vless::server> server_;
    /// Connections still reading their request, by client address: their reads are bounded by handshake_timeout
    /// until the server hands a request on.
    std::map<std::string, std::shared_ptr<detail::handshake_guard>> pending_;
};
} // namespace tau::edge
