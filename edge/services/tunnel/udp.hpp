#pragma once

#include <pace/net/udp.hpp>
#include <pace/runtime/sync.hpp>
#include <pace/tls/stream.hpp>

#include <cstdint>
#include <map>
#include <memory>
#include <span>
#include <string>
#include <utility>

#include <edge/core/datagram.hpp>

namespace tau::edge::services::tunnel
{
/// Server loopback socket. Each assigned work connection owns its source's queue and registration.
class udp_listener
{
public:
    udp_listener(pace::io_context& io, pace::udp::endpoint local);

    /// Queue packets for assigned sources until a new source appears.
    pace::task<pace::udp::datagram> receive_new(std::span<std::byte> buffer);
    std::unique_ptr<datagram_session> assign(pace::udp::endpoint peer, std::span<const std::byte> payload);
    void revoke() noexcept;
    void close() noexcept;

private:
    struct association;
    using key = std::pair<std::string, std::uint16_t>;
    pace::udp::socket socket_;
    pace::async_mutex writing_;
    std::map<key, association*> routes_;
};

/// Client side. A separate bound socket per assignment, accepting replies only from the configured target.
std::unique_ptr<datagram_session> udp_target(pace::io_context& io, pace::udp::endpoint peer);

pace::task<void> relay_udp(pace::tls::stream& stream, datagram_session& local);
} // namespace tau::edge::services::tunnel
