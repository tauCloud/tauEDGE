#pragma once

#include <atomic>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include <tau/transfer/connection.hpp>

namespace tau::edge
{
using transfer::next_connection_id;

enum class network
{
    tcp,
    udp,
};

/// Where a session goes, or where it comes from: a numeric IPv4/IPv6 address (unbracketed, as PACE endpoints take
/// it) or a domain name, and a port.
struct target
{
    std::string host;
    std::uint16_t port = 0;

    friend bool operator==(const target&, const target&) = default;
};

/// What every inbound knows about a session before it is routed. Inbounds fill it; the router and outbounds read it.
struct session_meta
{
    /// Unique per process, for logs and the connection list.
    std::uint64_t id = 0;
    /// The inbound's tag from the configuration.
    std::string inbound_tag;
    /// The inbound's protocol: "mixed", "socks", "http", "tun", "anytls", "vless", "hysteria2", ...
    std::string inbound_type;
    network transport = network::tcp;
    /// The client as the inbound sees it.
    target source;
    /// The destination the client asked for. For a TUN inbound this is the packet's destination address.
    target destination;
    /// The authenticated user; empty when the inbound has no authentication.
    std::string user;
    /// Only this destination is allowed. Sniffing may influence routing but cannot change it.
    bool fixed_destination = false;
    /// A live native reverse registration. Only a local direct outbound can reach its handoff.
    std::string registered_origin{};
    /// Additional TCP destinations, in order, to consider before relaying the first byte. Recheck routing for each.
    std::vector<target> alternatives;
    /// Present when the inbound already parsed a TLS ClientHello. An empty value means it carried no SNI.
    std::optional<std::string> tls_server_name;
    /// Trusted local mapping of (inbound_tag, user). Empty for unmapped and anonymous clients.
    std::string account_id;
    std::string device_id;
    /// Shared by multiplexed flows on one accepted transport. Zero if unavailable.
    std::uint64_t connection_id = 0;
};

/// A process-wide unique session_meta::id, shared by every inbound. Starts at 1.
[[nodiscard]] inline std::uint64_t next_session_id() noexcept
{
    static std::atomic<std::uint64_t> next{1};
    return next.fetch_add(1, std::memory_order_relaxed);
}
} // namespace tau::edge
