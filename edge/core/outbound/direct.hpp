#pragma once

#include <pace/runtime/platform.hpp>
#include <pace/runtime/task.hpp>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>

#include <edge/core/outbound.hpp>
#include <edge/core/resolver.hpp>

namespace tau::edge
{
/// How the direct outbound's sockets stay off the tunnel in TUN global mode (PLAN §6, "全隧道路由与防回环").
/// Every field is optional; combine them as the platform needs.
struct egress_binding
{
    /// Send through this interface whatever the routing table says: Linux SO_BINDTODEVICE, macOS IP_BOUND_IF /
    /// IPV6_BOUND_IF, Windows IP_UNICAST_IF / IPV6_UNICAST_IF. Normally tau::tun::default_interface()'s index.
    std::optional<unsigned> interface_index{};
    /// Linux SO_MARK (FreeBSD SO_USER_COOKIE): skips the tunnel's policy-routing rule, so it survives network
    /// changes without rebinding. Needs CAP_NET_ADMIN.
    std::optional<std::uint32_t> mark{};
    /// Runs on every socket before it connects or sends its first datagram, after the options above. For
    /// Android's VpnService.protect(). Throwing fails that connection attempt or datagram session.
    std::function<void(pace::native_socket_type)> protect{};
};

struct direct_options
{
    /// Bounds name resolution plus the TCP handshake (all happy-eyeballs attempts together).
    std::chrono::milliseconds connect_timeout{10000};
    /// Bounds one name lookup for a UDP peer.
    std::chrono::milliseconds resolve_timeout{5000};
    /// How long a UDP session remembers that a peer name failed to resolve, so a burst of datagrams to it does not
    /// start a lookup each.
    std::chrono::milliseconds negative_resolve_ttl{10000};
    /// For UDP peers given as names: which family to send to when both resolve (UDP has no happy eyeballs).
    bool prefer_ipv6 = false;
    /// Initial loop prevention; replace it later with direct_outbound::set_egress().
    egress_binding egress{};
    /// Resolves domain destinations (TCP and UDP) instead of PACE's system resolver: the DNS client of edge/route.
    /// Borrowed; it must outlive the outbound and its sessions. Null keeps PACE's resolver. See also
    /// direct_outbound::set_name_resolver().
    resolver* name_resolver = nullptr;
    /// With name_resolver: the strategy passed to it (sing-box `domain_strategy`); nothing uses the resolver's own.
    std::optional<query_strategy> domain_strategy{};
    /// VPNs must not silently resolve names through an unbound system socket.
    bool require_configured_dns = false;
};

/// Connects straight to the destination from this host. TCP names resolve through PACE's resolver (or
/// direct_options::name_resolver) and connect with happy eyeballs; UDP sessions are full-cone (one dual-stack socket,
/// any number of peers) and follow the resolver's cache policy. A fixed_destination session pins its first
/// resolved endpoint and accepts replies only from it.
class direct_outbound final : public outbound
{
public:
    explicit direct_outbound(std::string tag = "direct", direct_options options = {});

    [[nodiscard]] std::string_view tag() const noexcept override;
    /// Throws std::system_error: the destination's error, dns::errc for a failed lookup, timed_out after
    /// connect_timeout, invalid_argument for an empty host or port 0.
    pace::task<std::unique_ptr<stream>> connect(const session_meta& session) override;
    pace::task<std::unique_ptr<datagram_session>> open_datagram(const session_meta& session) override;

    /// Replaces the loop prevention for sockets created from now on; existing connections keep theirs. Thread-safe:
    /// call it from the route monitor's thread after the default interface changed.
    void set_egress(egress_binding egress);
    /// A snapshot of the current loop prevention.
    [[nodiscard]] std::shared_ptr<const egress_binding> egress() const;
    /// Replaces direct_options::name_resolver for connections and sessions opened from now on. For a DNS client
    /// that itself sends through this outbound: create the outbound, then the client, then set it here.
    /// Thread-safe.
    void set_name_resolver(resolver* names) noexcept;
    /// The resolver in use; null for PACE's.
    [[nodiscard]] resolver* name_resolver() const noexcept;

    [[nodiscard]] const direct_options& options() const noexcept
    {
        return options_;
    }

private:
    std::string tag_;
    direct_options options_;
    mutable std::mutex egress_mutex_;
    std::shared_ptr<const egress_binding> egress_;
    std::atomic<resolver*> names_;
};
} // namespace tau::edge
