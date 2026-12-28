#pragma once

#include <pace/net/tcp.hpp>
#include <pace/runtime/io_context.hpp>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>

#include <edge/core/inbound.hpp>
#include <edge/core/outbound.hpp>
#include <edge/services/gateway/upstream.hpp>

namespace tau::edge::services::gateway
{
/// Ingress counters for one listener since bind. Drops include packets with no healthy destination and
/// malformed datagrams, as well as the two capacity limits. Outbound replies are not counted.
struct udp_status
{
    std::size_t active_clients = 0;
    std::uint64_t received_packets = 0;
    std::uint64_t dropped_packets = 0;
    std::uint64_t queue_drops = 0;
    std::uint64_t client_limit_drops = 0;
};

/// Query on the listener's io_context.
class udp_metrics
{
public:
    virtual ~udp_metrics() = default;
    [[nodiscard]] virtual udp_status status() const noexcept = 0;
};

/// Binds immediately. Each client endpoint gets a datagram session pinned to the destination at its first packet.
/// At most `max_clients` sessions share the listener. Each queues up to 32 packets or 64 KiB, dropping excess.
/// Before their first read, up to 32 sessions may temporarily queue up to 64 packets or 96 KiB each.
/// The handler owns the idle timeout, as for other datagram inbounds. Both io and handler must outlive run().
[[nodiscard]] std::unique_ptr<inbound> make_udp(
    pace::io_context& io,
    std::string tag,
    pace::tcp::endpoint listen,
    pool_ptr pool,
    session_handler& handler,
    std::size_t max_clients = 1024,
    bool dual_stack = false
);
} // namespace tau::edge::services::gateway
