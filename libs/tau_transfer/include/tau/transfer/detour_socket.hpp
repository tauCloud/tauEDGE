#pragma once

// A PACE QUIC datagram port that sends and receives through a caller's datagram_session, so a QUIC client can
// run over another outbound (a detour). PACE constructs ports itself from (io_context&, local endpoint); the session
// reaches the constructor through a per-thread slot that the client fills right before it creates the connection.
// The port awaits the detour's send and receive tasks, keeping their lifetimes inside QUIC's I/O loops.

#include <pace/net/udp.hpp>
#include <pace/quic.hpp>

#include <memory>
#include <optional>
#include <system_error>
#include <utility>

#include <tau/transfer/datagram.hpp>

namespace tau::transfer
{
/// The datagram_port of detoured connections.
template <class Peer>
class detour_socket
{
public:
    /// Takes the session from the slot; throws std::system_error(operation_not_supported) when it is empty (PACE
    /// wants a second socket: migration and port hopping are not possible over a detour).
    detour_socket(pace::io_context&, pace::udp::endpoint local)
        : local_(std::move(local))
    {
        auto& next = slot();
        if (!next || !next->session)
        {
            throw std::system_error(
                std::make_error_code(std::errc::operation_not_supported),
                "a detoured QUIC connection has one path only"
            );
        }
        session_ = std::move(next->session);
        server_ = std::move(next->server);
        peer_ = std::move(next->peer);
        next.reset();
        if (!local_.port)
        {
            local_.port = 1;
        }
    }

    detour_socket(detour_socket&&) noexcept = default;
    detour_socket& operator=(detour_socket&&) noexcept = default;

    ~detour_socket()
    {
        close();
    }

    pace::task<pace::udp::datagram> receive_from(std::span<std::byte> buffer)
    {
        auto session = session_;
        const auto received = co_await session->receive(buffer);
        co_return pace::udp::datagram{received.size, peer_, false};
    }

    pace::task<std::size_t> send_to(std::span<const std::byte> bytes, pace::udp::endpoint)
    {
        auto session = session_;
        co_await session->send(server_, bytes);
        co_return bytes.size();
    }

    [[nodiscard]] pace::udp::endpoint local_endpoint() const
    {
        return local_;
    }

    void close()
    {
        if (session_)
        {
            session_->close();
        }
    }

    /// The detour of the next socket created on this thread, and the server as the detour addresses it; the
    /// `peer` endpoint is what received datagrams report as their sender.
    struct pending
    {
        std::unique_ptr<datagram_session<Peer>> session;
        Peer server;
        pace::udp::endpoint peer;
    };

    static void offer(pending next)
    {
        slot() = std::move(next);
    }

    /// Drops a slot that no socket took.
    static void withdraw() noexcept
    {
        slot().reset();
    }

private:
    // Function-local storage avoids duplicate TLS initializers when Apple links the static iOS bundle.
    static std::optional<pending>& slot() noexcept
    {
        static thread_local std::optional<pending> next;
        return next;
    }

    std::shared_ptr<datagram_session<Peer>> session_;
    Peer server_;
    pace::udp::endpoint peer_;
    pace::udp::endpoint local_;
};

} // namespace tau::transfer
