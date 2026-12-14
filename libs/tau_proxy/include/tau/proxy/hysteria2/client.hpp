#pragma once

#include <pace/crypto/certificates.hpp>
#include <pace/net/udp.hpp>
#include <pace/quic/connection.hpp>
#include <pace/runtime/io_context.hpp>
#include <pace/runtime/task.hpp>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <tau/proxy/hysteria2/server.hpp>
#include <tau/proxy/session.hpp>

namespace tau::proxy::hysteria2
{
/// Hysteria 2 client settings. Bandwidths are in bytes per second; 0 means unknown (BBR).
struct client_options
{
    /// The server's numeric address. With `hop_ports` the port is replaced by one of them.
    pace::udp::endpoint server{};
    /// Sent as SNI and matched against the certificate; empty uses the server address.
    std::string server_name{};
    /// Skip certificate verification (a pin still applies).
    bool insecure = false;
    /// SHA-256 of a certificate DER of the server's chain (the reference's pinSHA256); checked after the
    /// handshake, before the password is sent, whether or not `insecure` is set.
    std::optional<std::array<std::byte, 32>> pin_sha256{};
    /// Trust anchors; null uses the system roots.
    std::shared_ptr<const pace::crypto::trust_store> trust{};
    /// The Hysteria-Auth value: a password, or "user:password" for a userpass server.
    std::string auth{};
    /// Salamander password; empty disables obfuscation. At least 4 bytes.
    std::string obfs_password{};
    /// The client's upload bandwidth (bandwidth.up): Brutal sends at min(up, the server's announced receive rate).
    std::uint64_t up = 0;
    /// The client's download bandwidth (bandwidth.down), announced as Hysteria-CC-RX.
    std::uint64_t down = 0;
    /// Brutal without loss compensation.
    bool disable_loss_compensation = false;
    /// connect() returns before the server's TCP response; the response is read before the first payload byte.
    bool fast_open = false;
    /// Port hopping: every `hop_interval` (to `hop_interval_max` when larger, uniformly) the connection moves to a
    /// new local socket and a random port of this list. Unacknowledged packets can defer a hop by up to 500 ms.
    /// Empty disables hopping.
    std::vector<std::uint16_t> hop_ports{};
    std::chrono::milliseconds hop_interval = std::chrono::seconds(30);
    std::chrono::milliseconds hop_interval_max{};
    /// Send a QUIC PING after this much inactivity, capped at half the negotiated idle timeout.
    /// Overrides transport.keep_alive. Zero disables it.
    std::chrono::milliseconds keep_alive = std::chrono::seconds(10);
    /// Advertise our receive limit. A server must explicitly negotiate DATAGRAM support.
    pace::quic::transport_options transport{.max_datagram_frame_size = 1200};
};

/// Carries the client's QUIC packets through another outbound (a detour) instead of the client's own UDP socket.
struct datagram_transport
{
    /// Opens a fresh datagram path; called once per connection attempt. The client owns and closes the session.
    std::function<pace::task<std::unique_ptr<datagram_session>>()> open;
    /// The Hysteria 2 server as the detour addresses it (a domain is resolved by the detour). Every packet goes
    /// there; client_options::server is ignored, and server_name defaults to this host.
    destination server;
};

/// What the server granted.
struct handshake_info
{
    /// Whether the server accepts UDP sessions.
    bool udp_enabled = false;
    /// Brutal's send rate in bytes per second, or 0 when the connection uses BBR.
    std::uint64_t tx = 0;
};

/// A Hysteria 2 client. It keeps one QUIC connection to the server (opened on first use, reopened after it is
/// lost) and carries every TCP stream and UDP session over it. All calls run on the client's io_context.
class client
{
public:
    /// Throws std::invalid_argument for a short obfs password or an invalid hop configuration.
    client(pace::io_context& io, client_options options);
    /// A client whose QUIC packets travel through `transport` (outbound chaining). Port hopping is not available
    /// then (std::invalid_argument), and the path MTU stays at QUIC's 1200 bytes.
    client(pace::io_context& io, client_options options, datagram_transport transport);
    /// Closes the connection.
    ~client();
    client(const client&) = delete;
    client& operator=(const client&) = delete;

    /// Connects and authenticates now if no connection is up. Throws std::system_error: permission_denied when
    /// the server refuses the credentials, protocol_error for a TLS failure or a pin mismatch, timed_out, or the
    /// transport's error.
    pace::task<handshake_info> handshake();
    /// Opens a proxied TCP stream to `target`. Without fast open it waits for the server's answer and throws
    /// std::system_error(connection_refused) with the server's message when the server could not connect.
    pace::task<std::unique_ptr<stream>> connect(destination target);
    /// Opens a UDP session. Throws std::system_error(operation_not_supported) when the server disabled UDP.
    pace::task<std::unique_ptr<datagram_session>> open_datagram();
    /// Closes the connection; later calls throw operation_canceled. Open streams and sessions fail.
    void close() noexcept;

    [[nodiscard]] pace::io_context& context() const noexcept;
    /// What the current connection negotiated, or empty when none is up.
    [[nodiscard]] std::optional<handshake_info> info() const;
    /// The current connection's QUIC statistics, or empty when none is up.
    [[nodiscard]] std::optional<pace::quic::transport_statistics> statistics() const;
    /// The current connection's server address and local address, or empty when none is up.
    [[nodiscard]] std::optional<pace::udp::endpoint> remote_endpoint() const;
    [[nodiscard]] std::optional<pace::udp::endpoint> local_endpoint() const;
    /// Connections opened so far (1 after the first handshake; more after reconnects).
    [[nodiscard]] std::size_t connections() const noexcept;

private:
    struct impl;
    std::shared_ptr<impl> impl_;
};
} // namespace tau::proxy::hysteria2
