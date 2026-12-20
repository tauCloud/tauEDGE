#pragma once

#include <pace/runtime/task.hpp>

#include <chrono>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

#include <edge/core/outbound.hpp>

namespace tau::edge
{
/// Options of the SOCKS outbound, named after sing-box's `socks` outbound. Only SOCKS version 5 is spoken.
struct socks_options
{
    /// The SOCKS5 server (sing-box `server` and `server_port`).
    target server;
    /// RFC 1929 username and password; an empty username offers no authentication.
    std::string username;
    std::string password;
    /// Only this network (sing-box `network`); empty allows both. The other one fails with operation_not_supported.
    std::optional<network> only{};
    /// Bounds reaching the server through the detour plus the SOCKS5 handshake.
    std::chrono::milliseconds connect_timeout{10000};
};

/// A SOCKS5 client: CONNECT for TCP sessions, UDP ASSOCIATE for UDP sessions (full-cone: one association per session,
/// any number of peers).
///
/// The outbound reaches its server through a detour: another outbound that opens the TCP connection to the server
/// (and, for UDP, carries the encapsulated datagrams to the server's relay). Pass the node's direct outbound so the
/// TUN client's egress binding applies, or another proxy outbound for a chain (SOCKS over SOCKS). Without one the
/// outbound connects through an internal direct outbound with default settings (no egress binding).
///
/// PACE runs the handshake and association. Named relays require a detour that verifies the
/// sender against its pinned destination. A detour without this guarantee requires a numeric relay.
class socks_outbound final : public outbound
{
public:
    /// `detour` is borrowed and must outlive this outbound; null uses an internal direct outbound. Throws
    /// std::invalid_argument for an empty tag or server host, port 0, a username or password longer than 255 bytes,
    /// a password without username, or a non-positive timeout.
    socks_outbound(std::string tag, socks_options options, outbound* detour = nullptr);
    ~socks_outbound() override;

    [[nodiscard]] std::string_view tag() const noexcept override;
    /// Throws std::system_error: the detour's error reaching the server; permission_denied when the server accepts
    /// none of the offered methods or rejects the credentials; the server's reply mapped by pace::proxy::
    /// make_error_code (connection_refused, host_unreachable, …); protocol_error for a malformed answer; timed_out
    /// after connect_timeout.
    pace::task<std::unique_ptr<stream>> connect(const session_meta& session) override;
    /// Opens a UDP association. The session ends when the server closes the association's TCP connection. Errors as
    /// for connect().
    pace::task<std::unique_ptr<datagram_session>> open_datagram(const session_meta& session) override;

    [[nodiscard]] const socks_options& options() const noexcept
    {
        return options_;
    }

    /// The outbound that reaches the server.
    [[nodiscard]] outbound& detour() const noexcept
    {
        return *detour_;
    }

private:
    std::string tag_;
    socks_options options_;
    std::unique_ptr<outbound> own_detour_;
    outbound* detour_;
};
} // namespace tau::edge
