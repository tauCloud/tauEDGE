#pragma once
#include <pace/runtime/io_context.hpp>
#include <pace/runtime/task.hpp>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include <edge/core/detail/context_pool.hpp>
#include <edge/core/detail/realm.hpp>
#include <edge/core/outbound.hpp>
#include <edge/core/outbound/tls.hpp>
#include <edge/core/resolver.hpp>

namespace tau::proxy::hysteria2
{
class client;
} // namespace tau::proxy::hysteria2

namespace tau::edge
{
/// Options of the Hysteria 2 outbound, named after sing-box's `hysteria2` outbound. Bandwidths are in bytes per
/// second (the configuration's Mbps converted); 0 leaves the direction to BBR.
struct hysteria2_options
{
    /// The server (sing-box `server` and `server_port`).
    target server;
    /// Port hopping (sing-box `server_ports`): the connection moves to a random port of this list every
    /// hop_interval. Empty: server.port only. Needs the outbound's own socket (no detour).
    std::vector<std::uint16_t> hop_ports;
    std::chrono::milliseconds hop_interval{std::chrono::seconds(30)};
    /// The password, or "user:password" for a userpass server.
    std::string password;
    /// Salamander password; empty: no obfuscation.
    std::string obfs_password;
    std::optional<detail::realm_options> realm;
    std::uint64_t up = 0;
    std::uint64_t down = 0;
    /// TLS: server_name (default: the server's host), insecure and the CA certificates; `enabled` and `alpn` are
    /// ignored (Hysteria 2 always uses TLS with ALPN h3).
    outbound_tls_options tls;
    /// Bounds connecting and authenticating when no connection is up, plus opening a stream.
    std::chrono::milliseconds connect_timeout{10000};
};

/// A Hysteria 2 client (tau_proxy): one QUIC connection to the server carries every TCP stream and UDP session.
///
/// Without a detour the outbound uses its own UDP socket (a domain server is resolved through `names`, else the
/// system resolver, when the first connection opens); port hopping and path MTU discovery need it. With a detour,
/// the QUIC packets travel through the detour's open_datagram() to the server (no port hopping, 1200-byte packets),
/// which also applies the detour's egress binding. A tau_proxy client belongs to one io_context, so the outbound keeps
/// one per context it is used on, created on first use. Retire these clients before destroying the outbound, or
/// stop all their contexts first.
class hysteria2_outbound final : public outbound
{
public:
    /// `detour` and `names` are borrowed and must outlive this outbound. Throws std::invalid_argument for an empty
    /// tag, server host or password, port 0, a non-positive timeout, port hopping with a detour, or a short obfs
    /// password; std::system_error for an unreadable CA file.
    hysteria2_outbound(
        std::string tag,
        hysteria2_options options,
        outbound* detour = nullptr,
        resolver* names = nullptr
    );
    ~hysteria2_outbound() override;

    [[nodiscard]] std::string_view tag() const noexcept override;
    /// Throws std::system_error: permission_denied when the server refuses the password, protocol_error for TLS
    /// failures, connection_refused when the server could not reach the destination, timed_out after
    /// connect_timeout, or the transport's error.
    pace::task<std::unique_ptr<stream>> connect(const session_meta& session) override;
    /// Errors as for connect(); operation_not_supported when the server disabled UDP.
    pace::task<std::unique_ptr<datagram_session>> open_datagram(const session_meta& session) override;

    [[nodiscard]] const hysteria2_options& options() const noexcept
    {
        return options_;
    }

    /// The detour, or null when the outbound uses its own socket.
    [[nodiscard]] outbound* detour() const noexcept
    {
        return detour_;
    }

    /// The client of the calling context, created (and the server resolved) on first use.
    pace::task<tau::proxy::hysteria2::client*> client();

    /// Replaces the resolver of a domain server for clients created from now on (the node's DNS client, created
    /// after the outbounds). Thread-safe.
    void set_name_resolver(resolver* names) noexcept;
    /// After the last user, releases clients on their contexts. Keep the detour and resolver alive until true.
    [[nodiscard]] bool try_retire() noexcept;

private:
    pace::task<std::string> server_address();

    std::string tag_;
    hysteria2_options options_;
    outbound* detour_;
    std::atomic<resolver*> names_;
    std::string trusted_pem_;

    // One reference per custom transport factory and per open or opening QUIC path.
    struct detour_lifetime
    {
    };

    std::shared_ptr<detour_lifetime> lifetime_;
    detail::context_pool<tau::proxy::hysteria2::client> clients_;
};
} // namespace tau::edge
