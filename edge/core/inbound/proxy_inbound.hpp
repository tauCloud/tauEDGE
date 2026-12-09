#pragma once

#include <pace/net/tcp.hpp>
#include <pace/runtime/cancellation.hpp>
#include <pace/runtime/io_context.hpp>
#include <pace/runtime/task.hpp>
#include <pace/runtime/task_group.hpp>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <string>
#include <vector>

#include <edge/core/outbound.hpp>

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

/// Settings shared by the socks, http and mixed inbounds (sing-box's fields of the same names).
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
    std::size_t max_connections = 1024;
    /// socks and mixed: serve SOCKS5 UDP ASSOCIATE. Ignored by the http inbound.
    bool udp = true;
};

/// What the socks, http and mixed inbounds share: a TCP listener that serves every accepted connection in a task
/// group and hands each session to a session_handler, awaiting it in the connection's task (so max_connections
/// counts sessions too, and stop() ends them).
///
/// The listener is bound by the constructor, so local_endpoint() is known (and clients may connect) before run()
/// starts; connections wait in the backlog until it does. Everything runs on the context given to the constructor.
/// The handler must outlive run().
class proxy_inbound
{
public:
    virtual ~proxy_inbound();
    proxy_inbound(const proxy_inbound&) = delete;
    proxy_inbound& operator=(const proxy_inbound&) = delete;

    /// Accepts and serves connections until stop(), the caller's cancellation or the context's stop. On the way out
    /// the listener closes and every connection and session is cancelled and joined. Returns normally after stop();
    /// throws operation_canceled for the caller's cancellation, and the listener's error if accepting fails. Runs
    /// once (std::logic_error otherwise).
    pace::task<void> run();
    /// Ends run(); before run(), makes it return at once. Thread-safe.
    void stop() noexcept;

    /// The bound address and actual port. Throws std::system_error once the listener is closed (after run()).
    [[nodiscard]] pace::tcp::endpoint local_endpoint() const;
    /// Whether run() is accepting connections.
    [[nodiscard]] bool running() const noexcept;
    /// Connections being served now (handshakes and sessions).
    [[nodiscard]] std::size_t connections() const noexcept;
    [[nodiscard]] const std::string& tag() const noexcept;
    [[nodiscard]] const proxy_inbound_options& options() const noexcept;
    [[nodiscard]] pace::io_context& context() const noexcept;

protected:
    /// Validates `options` and binds the listener. Throws std::invalid_argument for a zero max_connections, a
    /// non-positive handshake_timeout or an invalid account, and std::system_error when binding fails.
    proxy_inbound(pace::io_context& io, proxy_inbound_options options, session_handler& handler);

    /// Serves one accepted connection: the handshake within `handshake` (see pace::with_deadline), then the
    /// session. Exceptions end only this connection (logged at debug level).
    virtual pace::task<void> serve(pace::tcp::stream client, pace::deadline handshake) = 0;

    [[nodiscard]] session_handler& handler() const noexcept
    {
        return handler_;
    }

private:
    pace::task<void> accept_loop(pace::task_group& group);
    pace::task<void> connection(pace::tcp::stream client);

    pace::io_context& io_;
    proxy_inbound_options options_;
    session_handler& handler_;
    pace::tcp::listener listener_;
    pace::cancellation_source stop_source_;
    std::atomic<bool> stop_requested_{false};
    bool ran_ = false;
    bool running_ = false;
    std::size_t active_ = 0;
};
} // namespace tau::edge
