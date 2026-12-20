#pragma once

#include <pace/net/udp.hpp>

#include <array>
#include <chrono>
#include <memory>
#include <optional>
#include <span>
#include <vector>

#include <tau/proxy/session.hpp>

namespace tau::proxy::hysteria2::realm
{
/// One Realms v1 attempt. Exchange only through the authenticated rendezvous service.
struct metadata
{
    std::array<std::byte, 16> nonce;
    std::array<std::byte, 32> obfs;
};

enum class message : unsigned char
{
    hello = 1,
    ack = 2
};

[[nodiscard]] metadata generate();
[[nodiscard]] std::vector<std::byte> encode(message type, const metadata& attempt);
[[nodiscard]] std::optional<message> decode(std::span<const std::byte> packet, const metadata& attempt);

/// Exclusive reader before QUIC startup. The caller authorizes concrete numeric candidates
/// and retains the socket. A successful punch does not authenticate the QUIC peer.
[[nodiscard]] pace::task<pace::udp::endpoint> punch(
    pace::udp::socket& socket,
    std::vector<pace::udp::endpoint> candidates,
    metadata attempt,
    std::chrono::milliseconds timeout = std::chrono::seconds(10)
);

/// Client transport for datagram_transport::open. Keep the logical destination stable for TLS
/// and route packets exclusively to the numeric peer selected for this attempt.
[[nodiscard]] pace::task<std::unique_ptr<datagram_session>> open(
    pace::udp::socket socket,
    std::vector<pace::udp::endpoint> candidates,
    metadata attempt,
    destination server,
    std::chrono::milliseconds timeout = std::chrono::seconds(10)
);
} // namespace tau::proxy::hysteria2::realm
