#pragma once

#include <pace/crypto/certificates.hpp>
#include <pace/http/router.hpp>
#include <pace/net/udp.hpp>
#include <pace/quic/connection.hpp>
#include <pace/runtime/task.hpp>

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <variant>
#include <vector>

#include <tau/proxy/hysteria2/quic.hpp>
#include <tau/proxy/session.hpp>

namespace tau::proxy::hysteria2
{
/// One account of a Hysteria 2 server.
struct user
{
    /// Reported to server_handler as the user.
    std::string name;
    /// The client authenticates with this password alone, or with "name:password" (the reference's userpass
    /// authenticator; the name compares case-insensitively there).
    std::string password;
};

/// Hysteria 2 server settings. Bandwidths are in bytes per second; 0 means unlimited.
struct server_options
{
    /// Certificate chain and its private key, PEM. Ignored when `credentials` is set.
    std::string certificate_pem{};
    std::string private_key_pem{};
    /// Server identity as a PACE object (takes precedence over the PEM strings).
    std::shared_ptr<const pace::crypto::credentials> credentials{};
    /// Accounts; authentication fails for everyone when empty.
    std::vector<user> users{};
    /// Salamander password; empty disables obfuscation. At least 4 bytes.
    std::string obfs_password{};
    /// Most the server sends to one client (bandwidth.up). Caps the client's requested receive rate for Brutal.
    std::uint64_t up = 0;
    /// Most the server lets one client send (bandwidth.down); announced as Hysteria-CC-RX.
    std::uint64_t down = 0;
    /// Ignore the client's bandwidth: BBR in both directions (the server answers Hysteria-CC-RX: auto).
    bool ignore_client_bandwidth = false;
    /// Brutal without loss compensation.
    bool disable_loss_compensation = false;
    /// Refuse UDP (the client is told Hysteria-UDP: false and datagrams are ignored).
    bool disable_udp = false;
    /// A UDP session ends after this long without a datagram from the client.
    std::chrono::milliseconds udp_idle_timeout = std::chrono::seconds(60);
    /// Answers every HTTP/3 request that is not a successful authentication (masquerade). Empty: 404 Not Found.
    /// The connection can serve multiple requests. Only authenticated responses may hand it off to Hysteria 2.
    pace::http::handler masquerade{};
    /// Both the local DATAGRAM limit and the fallback for an omitted peer limit default to 1200.
    /// A peer's explicit limit always wins. Set assume_peer_max_datagram_frame_size to zero to require it.
    pace::quic::transport_options transport = default_transport();

    /// Choose CUBIC for downloads when no Brutal rate was negotiated. Forced auto uses BBR.
    bool use_cubic = false;

    /// Optional ordinary HTTP/3 service on the plain QUIC listener. POST /auth stays with this server.
    std::function<pace::http::handler(const pace::udp::endpoint&)> website{};

    /// The transport defaults of a Hysteria 2 endpoint.
    [[nodiscard]] static pace::quic::transport_options default_transport();
};

/// A Hysteria 2 server. It authenticates clients over HTTP/3 and hands every proxied TCP stream and UDP session to
/// a server_handler. All calls run on one io_context; the handler must outlive the server's tasks.
class server
{
public:
    /// Throws std::invalid_argument for missing credentials, an unusable certificate or a short obfs password.
    server(server_options options, server_handler& handler);
    ~server();
    server(const server&) = delete;
    server& operator=(const server&) = delete;

    /// Binds a QUIC listener (ALPN h3, the server certificate, Salamander when configured) on `local`.
    [[nodiscard]] std::unique_ptr<quic_listener> listen(pace::io_context& io, pace::udp::endpoint local) const;
    /// Keep the rendezvous port and its single reader alive through serve(). Feed QUIC packets
    /// with listener.inject() on io after demultiplexing discovery and consent messages.
    [[nodiscard]] std::unique_ptr<injected_listener> listen_on(
        pace::io_context& io,
        pace::quic::io::injected port
    ) const;
    using listener = std::variant<std::unique_ptr<plain_listener>, std::unique_ptr<quic_listener>>;
    /// Select the native QUIC transport when no Salamander password is configured.
    [[nodiscard]] listener bind(pace::io_context& io, pace::udp::endpoint local) const;
    /// Accepts and serves connections until `listener` closes or the task is cancelled; returns after every
    /// connection it accepted has ended.
    pace::task<void> serve(quic_listener& listener);
    pace::task<void> serve(injected_listener& listener);
    /// Serves one connection the caller accepted on a listener from listen(); returns when it ends.
    pace::task<void> serve_connection(quic_connection connection);
    pace::task<void> serve_connection(plain_connection connection);
    pace::task<void> serve_connection(pace::quic::basic_connection<injected_policies> connection);

private:
    struct impl;
    std::shared_ptr<impl> impl_;
};
} // namespace tau::proxy::hysteria2
