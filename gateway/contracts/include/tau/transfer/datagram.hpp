#pragma once

#include <pace/runtime/io_context.hpp>
#include <pace/runtime/task.hpp>

#include <cstddef>
#include <span>

namespace tau::transfer
{
/// A UDP-like session between one client endpoint and any number of peers (full-cone: every datagram names its
/// peer). Inbounds hand one to the router per client endpoint; outbounds return one per session.
/// One receive and one send may be outstanding at a time. Operations run on context().
template <class Peer>
class datagram_session
{
public:
    struct received
    {
        /// Bytes written to the buffer. A datagram larger than the buffer is truncated to it.
        std::size_t size = 0;
        /// The peer that sent it (outbound side) or the destination it is for (inbound side).
        Peer peer;
    };

    virtual ~datagram_session() = default;

    /// Completes with the next datagram. Throws std::system_error(operation_canceled) after close() or when the
    /// session ended (idle timeout, transport error).
    virtual pace::task<received> receive(std::span<std::byte> buffer) = 0;
    /// Sends one datagram to `peer` (outbound side) or back to the client as if from `peer` (inbound side).
    /// Best effort, as UDP: a datagram that cannot be sent is dropped, not reported.
    virtual pace::task<void> send(const Peer& peer, std::span<const std::byte> payload) = 0;

    /// Non-null only when the path filters all replies to this logical peer, including the
    /// complete numeric endpoint chosen by the path for a name. Stable until close().
    [[nodiscard]] virtual const Peer* verified_peer() const noexcept
    {
        return nullptr;
    }

    /// Ends the session at once; a pending receive completes with operation_canceled.
    virtual void close() noexcept = 0;
    [[nodiscard]] virtual pace::io_context& context() const noexcept = 0;
};
} // namespace tau::transfer
