#pragma once

#include <pace/net/tcp.hpp>
#include <pace/runtime/task.hpp>
#include <pace/tls.hpp>

#include <chrono>
#include <cstddef>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include <tau/proxy/session.hpp>

namespace tau::proxy::anytls
{
/// One entry of the server's user table.
struct user
{
    std::string name;     ///< Reported to the handler for every stream of the user's sessions.
    std::string password; ///< The client sends sha256(password).
};

/// The TLS layer the server terminates. AnyTLS itself has no TLS parameters; these are the usual server ones.
struct server_tls_options
{
    /// false: no TLS, the session runs directly over the accepted transport (tests, or a caller that terminates TLS
    /// itself and passes the plaintext to serve_session()).
    bool enabled = true;
    /// PEM certificate chain, leaf first. Required unless `config.identity` or `config.select_identity` is set.
    std::string certificate_pem;
    /// Unencrypted PEM private key matching the leaf.
    std::string private_key_pem;
    /// ALPN protocols offered, in preference order (sing-box usually sets none, or "h2"/"http/1.1" for a fallback).
    std::vector<std::string> alpn;
    /// Base PACE configuration for anything else (ECH keys, session tickets, virtual hosts, ...). The fields above
    /// are applied on top of it.
    pace::tls::config config;
};

/// Server configuration.
struct server_options
{
    /// Accepted users. Passwords must be distinct; a duplicate keeps the last name.
    std::vector<user> users;
    /// The padding scheme pushed to clients whose "padding-md5" differs; empty selects default_padding_scheme.
    /// Invalid text makes the constructor throw std::invalid_argument.
    std::string padding_scheme;
    /// TLS termination for accept().
    server_tls_options tls;
    /// Called instead of closing when the first bytes after TLS are not a known user's request (wrong password,
    /// too short, a browser or a prober): receives the decrypted transport with every byte already read replayed
    /// first, like sing-anytls' fallback handler (which sing-box points at an HTTP server). Empty: close the
    /// connection at once (TLS close_notify, then close), as both reference servers do.
    std::function<pace::task<void>(std::unique_ptr<stream> transport)> fallback;
    /// Budget for the TLS handshake plus the first read of the authentication request; zero disables it. The
    /// reference servers have none; a connection that never sends would otherwise stay open forever.
    std::chrono::milliseconds handshake_timeout{std::chrono::seconds(30)};
    /// Unread data the session buffers per stream before it stops reading the connection (see the flow-control
    /// note on server). At least one frame (65535 bytes) is always accepted.
    std::size_t stream_receive_buffer = 64 * 1024;
};

/// AnyTLS server. Calls handler.handle_stream(stream, destination, user) for every proxied TCP stream, and
/// handler.handle_datagram(session, user) for UDP-over-TCP streams (destination sp.v2.udp-over-tcp.arpa or the legacy
/// sp.udp-over-tcp.arpa).
///
/// Flow control: AnyTLS has no per-stream window. Both reference implementations stop reading the connection while
/// a stream's consumer has not taken the previous frame (anytls-go: a synchronous pipe; sing-anytls: one pending
/// buffer per stream), so a slow consumer stalls the whole session and memory stays bounded. This server does the
/// same with a small per-stream buffer: once a stream holds stream_receive_buffer unread bytes the session stops
/// reading until the handler drains it. Memory per session is at most streams x (buffer + one frame).
///
/// Streams: FIN closes a stream in both directions (there is no half-close), so shutdown_write() on a handed-out
/// stream sends FIN and ends it; a FIN from the client makes reads return end of stream and writes fail. For a
/// version 2 client, cmdSYNACK (success) is sent when the handler first reads or writes the stream; a stream the
/// handler closes without touching it is reported as failed (cmdSYNACK with an error text), then FIN.
///
/// Thread safety: accept()/serve_session() may run on several io_contexts at once; update_users() and
/// update_padding_scheme() may be called from any thread. Each session runs on the context of its transport.
/// Lifetime: running sessions keep the server's state alive after the server object is gone, but `handler` is
/// borrowed: it must outlive every session (stop the contexts, or let the sessions end, before destroying it).
class server
{
public:
    /// Throws std::invalid_argument for an invalid padding scheme, or TLS enabled without a usable certificate.
    server(server_options options, server_handler& handler);
    ~server();
    server(const server&) = delete;
    server& operator=(const server&) = delete;

    /// Accepts connections until the listener fails or the task is cancelled, serving each in its own task.
    pace::task<void> serve(pace::tcp::listener& listener);
    /// Serves one accepted TCP connection: TLS handshake (when enabled), authentication, then the session until it
    /// ends. `pre_read` is replayed before the socket (bytes a port multiplexer already consumed). The handler is told
    /// the connection's remote endpoint. Never throws for protocol or network errors; cancellation propagates.
    pace::task<void> accept(pace::tcp::stream connection, std::vector<std::byte> pre_read = {});
    /// As above over any transport (a QUIC stream, a WebSocket, a detour), with TLS when enabled. `from` is passed to
    /// the handler.
    pace::task<void> accept(std::unique_ptr<stream> transport, connection_info from = {});
    /// Serves a transport whose TLS the caller already terminated (or plaintext when TLS is disabled): reads the
    /// authentication request and runs the session.
    pace::task<void> serve_session(std::unique_ptr<stream> plaintext, connection_info from = {});

    /// Replaces the user table. Existing streams continue. New streams on an authenticated connection
    /// require its original password hash and user name to still match the table.
    void update_users(const std::vector<user>& users);
    /// Replaces the padding scheme pushed to clients from now on. Returns false (and keeps the old one) when `raw`
    /// does not parse.
    bool update_padding_scheme(std::string_view raw);

    struct core;

private:
    std::shared_ptr<core> core_;
};
} // namespace tau::proxy::anytls
