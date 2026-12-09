#pragma once

#include <pace/runtime/io_context.hpp>
#include <pace/runtime/task.hpp>
#include <pace/tls.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <tau/proxy/address.hpp>
#include <tau/proxy/session.hpp>

namespace tau::proxy::anytls
{
/// The TLS layer the client runs over the dialed transport.
struct client_tls_options
{
    /// false: run AnyTLS directly over the dialed transport (tests, or an outer layer that already encrypts).
    bool enabled = true;
    /// SNI and the name the certificate is verified against. Empty: the server host of client_options.
    std::string server_name;
    /// ALPN protocols offered.
    std::vector<std::string> alpn;
    /// Accept any certificate.
    bool insecure = false;
    /// PEM CA certificates to trust instead of the system roots.
    std::string ca_pem;
    /// SHA-256 of the server's DER leaf certificate (name and validity are still checked).
    std::optional<std::array<std::byte, 32>> certificate_pin;
    /// Base PACE configuration for anything else (fingerprint templates, ECH, session resumption, ...). The fields
    /// above are applied on top of it.
    pace::tls::config config;
};

/// Client configuration (the anytls outbound of sing-box: password, idle_session_check_interval,
/// idle_session_timeout, min_idle_session).
struct client_options
{
    /// The shared password.
    std::string password;
    /// The server, dialed over TCP when `dial` is empty; its host is also the default TLS server name.
    tau::proxy::destination server;
    /// Opens a transport to the server for a new session (a detour through another outbound, a test pipe, ...).
    /// Runs on the client's context. Empty: TCP to `server` (domains resolved by PACE).
    std::function<pace::task<std::unique_ptr<stream>>()> dial;
    /// TLS over the dialed transport.
    client_tls_options tls;
    /// Value of the "client" setting: the software name and version, which the protocol asks implementations to
    /// report truthfully (anytls-go docs/client-name.md).
    std::string client_name = "tau_proxy/0.1.0";
    /// How often idle sessions are checked; values <= 5 s select 30 s (the reference's rule).
    std::chrono::milliseconds idle_session_check_interval{std::chrono::seconds(30)};
    /// Idle sessions older than this are closed by the check; values <= 5 s select 30 s.
    std::chrono::milliseconds idle_session_timeout{std::chrono::seconds(30)};
    /// The newest this many idle sessions are kept open by the check.
    std::size_t min_idle_sessions = 0;
    /// Open a new session for every stream and close it with the stream (sing-anytls DisableReuse).
    bool disable_reuse = false;
    /// Version 2 servers only: send cmdHeartRequest on a session that received nothing for this long, and close it
    /// when the next interval passes without any frame. Zero (the reference's behaviour) disables it.
    std::chrono::milliseconds heartbeat_interval{0};
    /// Unread data buffered per stream before the session stops reading the connection (see server.hpp).
    std::size_t stream_receive_buffer = 64 * 1024;
};

/// AnyTLS client with session reuse: a new stream goes to the most recently idle session, or a new session when none
/// is idle; sessions return to the idle pool when a stream on them closes, and the pool's oldest sessions are closed
/// after idle_session_timeout (keeping min_idle_sessions). Bound to one io_context: construct, use and destroy it
/// there (connect() throws std::logic_error on another context). The padding scheme a server pushes is kept by the
/// client and used by every later session, as the reference does.
class client
{
public:
    /// Throws std::invalid_argument when TLS is enabled and neither tls.server_name nor `server` is set, or neither
    /// `dial` nor a server port is given.
    client(pace::io_context& io, client_options options);
    /// Closes every session.
    ~client();
    client(const client&) = delete;
    client& operator=(const client&) = delete;

    /// Opens a stream to `target`. Throws std::system_error when no session can be established; on a reused session
    /// whose connection turns out dead, retries once on a new session.
    pace::task<std::unique_ptr<stream>> connect(destination target);
    /// UDP over a stream to sp.v2.udp-over-tcp.arpa, not-connected form (every datagram names its peer). `initial`
    /// goes into the request: sing-box routes the whole session by it, so pass the first datagram's destination.
    pace::task<std::unique_ptr<datagram_session>> open_datagram(destination initial);
    /// UDP-over-TCP connected form: every datagram goes to and comes from `target` (the peer of send() is ignored).
    pace::task<std::unique_ptr<datagram_session>> open_connected_datagram(destination target);

    /// Closes every session; later connect() calls open new ones.
    void close_all_sessions() noexcept;
    /// Closes idle sessions that carry no stream (sing-anytls CloseIdleConnections).
    void close_idle_sessions() noexcept;

    /// Open sessions, idle or not.
    [[nodiscard]] std::size_t session_count() const noexcept;
    /// Sessions in the idle pool.
    [[nodiscard]] std::size_t idle_session_count() const noexcept;
    /// MD5 of the padding scheme new sessions announce (changes after a server pushes its scheme).
    [[nodiscard]] std::string padding_md5() const;

    struct pool;

private:
    std::shared_ptr<pool> pool_;
};
} // namespace tau::proxy::anytls
