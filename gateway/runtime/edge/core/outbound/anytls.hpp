#pragma once

#include <pace/crypto/certificates.hpp>
#include <pace/runtime/io_context.hpp>
#include <pace/runtime/task.hpp>

#include <chrono>
#include <cstddef>
#include <memory>
#include <string>
#include <string_view>

#include <edge/core/detail/context_pool.hpp>
#include <edge/core/outbound.hpp>
#include <edge/core/outbound/tls.hpp>

namespace tau::proxy::anytls
{
class client;
} // namespace tau::proxy::anytls

namespace tau::edge
{
struct anytls_load;

/// Options of the AnyTLS outbound, named after sing-box's `anytls` outbound.
struct anytls_options
{
    /// The AnyTLS server (sing-box `server` and `server_port`).
    target server;
    /// The shared password.
    std::string password;
    /// TLS to the server; AnyTLS always runs over TLS, so `enabled` is ignored. server_name defaults to the server's
    /// host.
    outbound_tls_options tls;
    /// Session pool (sing-box `idle_session_check_interval`, `idle_session_timeout`, `min_idle_session`).
    std::chrono::milliseconds idle_session_check_interval{std::chrono::seconds(30)};
    std::chrono::milliseconds idle_session_timeout{std::chrono::seconds(30)};
    std::size_t min_idle_sessions = 0;
    /// The software name and version the client reports (the protocol's "client" setting).
    std::string client_name;
    /// Bounds opening a stream: reaching the server through the detour and TLS when a new session is needed, plus
    /// the stream's request.
    std::chrono::milliseconds connect_timeout{10000};
};

/// An AnyTLS client (tau_proxy): TCP streams, and UDP over a UDP-over-TCP stream (sing-box's uot v2, full cone).
/// Sessions (TLS connections) are reused separately for regular and UDP-over-TCP streams.
///
/// The server is reached through a detour outbound, as for socks_outbound (null: an internal direct outbound). A
/// tau_proxy client belongs to one io_context, so the outbound keeps one per context it is used on, created on first
/// use. Retire these clients before destroying the outbound, or stop all their contexts first.
class anytls_outbound final : public outbound
{
public:
    /// `detour` is borrowed and must outlive this outbound; null uses an internal direct outbound. Throws
    /// std::invalid_argument for an empty tag, server host or password, port 0 or a non-positive timeout, and
    /// std::system_error for an unreadable CA file.
    anytls_outbound(std::string tag, anytls_options options, outbound* detour = nullptr);
    ~anytls_outbound() override;

    [[nodiscard]] std::string_view tag() const noexcept override;
    /// Throws std::system_error: the detour's error reaching the server, protocol_error for TLS failures, timed_out
    /// after connect_timeout, or the session's error.
    pace::task<std::unique_ptr<stream>> connect(const session_meta& session) override;
    /// A UDP-over-TCP stream; its first datagram's destination is the session's destination. Errors as for connect().
    pace::task<std::unique_ptr<datagram_session>> open_datagram(const session_meta& session) override;

    [[nodiscard]] const anytls_options& options() const noexcept
    {
        return options_;
    }

    /// The outbound that reaches the server.
    [[nodiscard]] outbound& detour() const noexcept
    {
        return *detour_;
    }

    /// The client of the calling context (created on first use).
    [[nodiscard]] tau::proxy::anytls::client& client();
    /// After the last user, releases the pooled clients on their contexts. Keep the detour alive until true.
    [[nodiscard]] bool try_retire() noexcept;

private:
    tau::proxy::anytls::client& client_for(bool udp);
    std::shared_ptr<anytls_load> load_;
    std::string tag_;
    anytls_options options_;
    std::shared_ptr<const pace::crypto::trust_store> trust_;
    std::unique_ptr<outbound> own_detour_;
    outbound* detour_;
    detail::context_pool<tau::proxy::anytls::client> clients_;
};
} // namespace tau::edge
