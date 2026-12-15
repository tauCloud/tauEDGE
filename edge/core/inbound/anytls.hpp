#pragma once

#include <memory>
#include <vector>

#include <edge/core/inbound/proxy_inbound.hpp>
#include <tau/proxy/anytls/server.hpp>

namespace tau::edge
{
namespace detail
{
class proxy_bridge;
} // namespace detail

/// Options of the AnyTLS inbound (sing-box's `anytls` inbound).
struct anytls_inbound_options
{
    /// Listener, connection limit and handshake_timeout (the TLS handshake plus the authentication request; it
    /// replaces server.handshake_timeout). `users` and `udp` are not used.
    proxy_inbound_options listener;
    /// The AnyTLS server: users, padding scheme and TLS (certificate and key, ALPN). `fallback` is not used: a
    /// connection that is not AnyTLS is closed, as sing-box does.
    tau::proxy::anytls::server_options server;
};

/// An AnyTLS server (tau_proxy) on a TCP listener. Every AnyTLS stream becomes a TCP session and every UDP-over-TCP
/// stream a UDP session (its first datagram names session_meta::destination), with the user's name in
/// session_meta::user and the connection's client address in session_meta::source. max_connections counts TLS
/// connections; the streams of a connection run in the inbound's task group, so stop() ends them too.
class anytls_inbound final : public proxy_inbound
{
public:
    /// Throws std::invalid_argument for invalid listener options, an invalid padding scheme or TLS without a usable
    /// certificate, and std::system_error when binding fails.
    anytls_inbound(pace::io_context& io, anytls_inbound_options options, session_handler& handler);
    ~anytls_inbound() override;

    /// Replaces the user table (a reload that changed only the users): new sessions authenticate against it, running
    /// sessions keep their user.
    void update_users(const std::vector<tau::proxy::anytls::user>& users);

protected:
    void on_stopped() noexcept override;
    pace::task<void> serve(pace::tcp::stream client, pace::deadline handshake) override;

private:
    std::shared_ptr<detail::proxy_bridge> bridge_;
    std::unique_ptr<tau::proxy::anytls::server> server_;
};
} // namespace tau::edge
