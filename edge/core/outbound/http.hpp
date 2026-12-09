#pragma once

#include <pace/runtime/task.hpp>

#include <chrono>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <edge/core/outbound.hpp>
#include <edge/core/outbound/tls.hpp>

namespace tau::edge
{
/// Options of the HTTP outbound, named after sing-box's `http` outbound.
struct http_options
{
    /// The HTTP proxy (sing-box `server` and `server_port`).
    target server;
    /// Basic authentication; an empty username sends none.
    std::string username;
    std::string password;
    /// Extra header fields of every CONNECT request (sing-box `headers`). Names and values must not contain CR or LF.
    std::vector<std::pair<std::string, std::string>> headers;
    /// TLS to the proxy itself (an "HTTPS proxy").
    outbound_tls_options tls;
    /// Bounds reaching the proxy through the detour, TLS and the CONNECT exchange.
    std::chrono::milliseconds connect_timeout{10000};
};

/// An HTTP CONNECT client, optionally over TLS to the proxy. TCP only: open_datagram() fails with
/// operation_not_supported, as HTTP CONNECT has no UDP.
///
/// The proxy is reached through a detour outbound, as for socks_outbound (null: an internal direct outbound). The
/// CONNECT exchange is written here: PACE's HTTP CONNECT client is private to pace::proxy::chain, which dials its own
/// socket (TabNahida/PACE#48).
class http_outbound final : public outbound
{
public:
    /// `detour` is borrowed and must outlive this outbound; null uses an internal direct outbound. Throws
    /// std::invalid_argument for an empty tag or server host, port 0, a non-positive timeout, or a header with CR or
    /// LF.
    http_outbound(std::string tag, http_options options, outbound* detour = nullptr);
    ~http_outbound() override;

    [[nodiscard]] std::string_view tag() const noexcept override;
    /// Throws std::system_error: the detour's error reaching the proxy; TLS failures (protocol_error);
    /// permission_denied for a 407 or 403 answer; connection_refused for any other non-2xx answer; protocol_error
    /// for a malformed one; timed_out after connect_timeout.
    pace::task<std::unique_ptr<stream>> connect(const session_meta& session) override;
    /// Always throws std::system_error(operation_not_supported).
    pace::task<std::unique_ptr<datagram_session>> open_datagram(const session_meta& session) override;

    [[nodiscard]] const http_options& options() const noexcept
    {
        return options_;
    }

    /// The outbound that reaches the proxy.
    [[nodiscard]] outbound& detour() const noexcept
    {
        return *detour_;
    }

private:
    std::string tag_;
    http_options options_;
    std::string authorization_;
    std::unique_ptr<outbound> own_detour_;
    outbound* detour_;
};
} // namespace tau::edge
