#pragma once

#include <cstdint>
#include <string>

namespace tau::edge
{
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
    network transport = network::tcp;
    /// The client as the inbound sees it.
    target source;
    /// The destination the client asked for. For a TUN inbound this is the packet's destination address.
    target destination;
    /// The authenticated user; empty when the inbound has no authentication.
    std::string user;
};
} // namespace tau::edge
