#pragma once

// A PACE QUIC datagram port that sends and receives through a caller's datagram_session, so a Hysteria 2 client can
// run over another outbound (a detour). PACE constructs ports itself from (io_context&, local endpoint); the session
// reaches the constructor through a per-thread slot that the client fills right before it creates the connection.
// PACE 1.0.0's io::injected cannot be used instead: the HTTP/3 exchange takes the connection by value, after which
// inject() is out of reach (TabNahida/PACE#54).

#include <pace/net/udp.hpp>
#include <pace/quic.hpp>

#include <memory>

#include <tau/proxy/hysteria2/quic.hpp>
#include <tau/proxy/session.hpp>

namespace tau::proxy::hysteria2::detail
{
/// The datagram_port of detoured connections.
class detour_socket
{
public:
    /// Takes the session from the slot; throws std::system_error(operation_not_supported) when it is empty (PACE
    /// wants a second socket: migration and port hopping are not possible over a detour).
    detour_socket(pace::io_context& io, pace::udp::endpoint local);
    detour_socket(detour_socket&&) noexcept = default;
    detour_socket& operator=(detour_socket&&) noexcept = default;
    ~detour_socket();

    pace::task<pace::udp::datagram> receive_from(std::span<std::byte> buffer);
    pace::task<std::size_t> send_to(std::span<const std::byte> bytes, pace::udp::endpoint destination);
    [[nodiscard]] pace::udp::endpoint local_endpoint() const;
    void close();

    /// The detour of the next socket created on this thread, and the server as the detour addresses it; the
    /// `peer` endpoint is what received datagrams report as their sender.
    struct pending
    {
        std::unique_ptr<datagram_session> session;
        destination server;
        pace::udp::endpoint peer;
    };

    static void offer(pending next);
    /// Drops a slot that no socket took.
    static void withdraw() noexcept;

private:
    std::shared_ptr<datagram_session> session_;
    destination server_;
    pace::udp::endpoint peer_;
    pace::udp::endpoint local_;
};

/// The policies of detoured client connections.
struct detour_quic_policies : quic_policies
{
    using packet_io = detour_socket;
};

using detour_connection = pace::quic::basic_connection<detour_quic_policies>;
} // namespace tau::proxy::hysteria2::detail

extern template class pace::quic::basic_connection<tau::proxy::hysteria2::detail::detour_quic_policies>;
