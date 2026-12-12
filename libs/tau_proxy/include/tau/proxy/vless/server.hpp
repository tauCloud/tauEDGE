#pragma once

#include <pace/runtime/task.hpp>

#include <chrono>
#include <cstddef>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <tau/proxy/session.hpp>
#include <tau/proxy/vless/protocol.hpp>

namespace tau::proxy::vless
{
class xtls_connection;

/// Options of a VLESS server.
struct server_options
{
    /// Authorized users. As in Xray, bytes 6 and 7 of a request's UUID are ignored when looking it up (Xray clients
    /// may carry a "vlessRoute" value there). Duplicate lookup keys throw std::invalid_argument.
    std::vector<user> users;
    /// How long an XUDP flow with a GlobalID stays alive without a carrying connection, waiting for the client to
    /// reconnect and rebind it (Xray: one minute).
    std::chrono::milliseconds xudp_linger{std::chrono::minutes(1)};
    /// Per Mux.Cool session: received UDP packets queued for the handler before new ones are dropped, and received
    /// TCP bytes buffered before the connection stops reading (Mux.Cool has no flow control).
    std::size_t mux_udp_queue = 256;
    std::size_t mux_tcp_buffer = 512 * 1024;
};

/// A connection the server refused before authenticating it: it was not VLESS, or named an unknown user. The caller
/// may fall back (serve another protocol, or splice to a decoy) with the connection and the bytes already read.
struct rejected_connection
{
    std::unique_ptr<tau::proxy::stream> connection;
    std::vector<std::byte> pre_read;
    std::string reason;
};

/// A VLESS server over already-established byte streams (plain TCP, TLS, REALITY or any shell transport). It never
/// owns a listener: the caller accepts, terminates the outer layer and passes each connection to serve().
///
/// Commands: tcp is handed to handle_stream(); udp (one destination, length-prefixed packets) to handle_datagram();
/// mux runs Mux.Cool on the connection: every XUDP or UDP session becomes a datagram session and every TCP session a
/// stream. XUDP sessions with a GlobalID survive reconnection: a new connection from the same account naming the same
/// GlobalID takes over the existing datagram session (full cone, as Xray).
///
/// One server may serve connections on several io_contexts; XUDP rebinding then only joins sessions on the same
/// context. The handler must outlive every task the server spawned on it.
class server
{
public:
    server(server_options options, server_handler& handler);
    ~server();
    server(const server&) = delete;
    server& operator=(const server&) = delete;

    /// Replaces the user table; connections already authenticated keep going.
    /// Duplicate lookup keys throw std::invalid_argument and leave the old table in effect.
    void set_users(std::vector<user> users);

    /// Snapshot of the current account table for listeners selecting their next outer TLS handshake.
    [[nodiscard]] bool has_vision_users() const;

    /// Serves one connection. Reads and authenticates the request header, then:
    /// - tcp/udp: spawns the handler on the connection's context and returns at once;
    /// - mux: runs Mux.Cool until the connection ends, spawning the handler for each session.
    /// Returns the connection when it fails before authentication (see rejected_connection). After authentication,
    /// a request the user may not make (flow mismatch, Vision without an XTLS-capable connection, UDP with Vision, the
    /// reverse command) closes the connection and throws std::system_error(protocol_error); so do transport errors.
    /// `from` is passed to the handler with every request of the connection.
    pace::task<std::optional<rejected_connection>> serve(
        std::unique_ptr<tau::proxy::stream> connection,
        connection_info from = {}
    );

    /// As above, on a TLS 1.3 or REALITY connection that XTLS Vision may leave for the raw transport: users with the
    /// xtls-rprx-vision flow are served here.
    pace::task<std::optional<rejected_connection>> serve(
        std::unique_ptr<xtls_connection> connection,
        connection_info from = {}
    );

    /// Implementation state, shared with sessions that outlive a serve() call.
    struct state;

private:
    std::shared_ptr<state> state_;
};
} // namespace tau::proxy::vless
