#pragma once

#include <pace/runtime/cancellation.hpp>

#include <chrono>
#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

#include <edge/core/inbound/tcp_inbound.hpp>

namespace tau::edge
{
/// One account of a local proxy inbound: SOCKS5 username/password (RFC 1929) or HTTP Basic proxy authorization.
struct proxy_user
{
    /// 1 to 255 bytes, without ':' (HTTP Basic cannot carry it).
    std::string username;
    /// 1 to 255 bytes.
    std::string password;

    friend bool operator==(const proxy_user&, const proxy_user&) = default;
};

/// Settings shared by the TCP inbounds (sing-box's fields of the same names): socks, http and mixed, and the protocol
/// servers on TCP (anytls, vless), which leave `users` and `udp` alone.
struct proxy_inbound_options
{
    /// session_meta::inbound_tag of every session.
    std::string tag;
    /// Numeric address and port to listen on; port 0 picks a free one (see proxy_inbound::local_endpoint()).
    pace::tcp::endpoint listen{"127.0.0.1", 0};
    /// Accounts; empty: no authentication. With accounts, SOCKS5 offers only username/password, HTTP answers 407
    /// without valid Proxy-Authorization, and SOCKS4 (which has no passwords) is refused.
    std::vector<proxy_user> users;
    /// From accepting a connection until its session is handed to the handler (protocol detection, authentication,
    /// the request). The session itself is not bounded here.
    std::chrono::milliseconds handshake_timeout{std::chrono::seconds(10)};
    /// Connections served at once, handshakes and sessions alike; further connections are closed at once.
    std::size_t max_connections = tcp_inbound::default_max_connections;
    /// socks and mixed: serve SOCKS5 UDP ASSOCIATE. Ignored by the http inbound.
    bool udp = true;
    bool dual_stack = false;
    bool worker = false; ///< Receives accepted TCP sockets from the primary listener.
};

/// Adds proxy options and a per-connection handshake deadline to the TCP listener. Multiplexed protocol
/// servers can use spawn_session() to run sessions alongside their connections.
class proxy_inbound : public tcp_inbound
{
public:
    ~proxy_inbound() override;
    proxy_inbound(const proxy_inbound&) = delete;
    proxy_inbound& operator=(const proxy_inbound&) = delete;

    /// The protocol name given by the derived inbound ("mixed", "anytls", ...): session_meta::inbound_type.
    [[nodiscard]] std::string_view type() const noexcept;
    [[nodiscard]] const proxy_inbound_options& options() const noexcept;

protected:
    /// Validates `options` and binds the listener. `type` names the protocol (a string literal). Throws
    /// std::invalid_argument for a zero max_connections, a non-positive handshake_timeout or an invalid account, and
    /// std::system_error when binding fails.
    proxy_inbound(pace::io_context& io, proxy_inbound_options options, session_handler& handler, std::string_view type);

    /// Serves one accepted connection: the handshake within `handshake` (see pace::with_deadline), then the
    /// session. Exceptions end only this connection (logged at debug level).
    virtual pace::task<void> serve(pace::tcp::stream client, pace::deadline handshake) = 0;

private:
    pace::task<void> handle_connection(pace::tcp::stream client) final;

    proxy_inbound_options options_;
    std::string_view type_;
};
} // namespace tau::edge
