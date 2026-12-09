#include "detour.hpp"

#include <pace/quic/custom_policies.hpp>

#include <optional>
#include <system_error>

namespace tau::proxy::hysteria2::detail
{
namespace
{
thread_local std::optional<detour_socket::pending> next_detour;
} // namespace

void detour_socket::offer(pending next)
{
    next_detour = std::move(next);
}

void detour_socket::withdraw() noexcept
{
    next_detour.reset();
}

detour_socket::detour_socket(pace::io_context&, pace::udp::endpoint local)
    : local_(std::move(local))
{
    if (!next_detour || !next_detour->session)
    {
        throw std::system_error(
            std::make_error_code(std::errc::operation_not_supported),
            "a detoured Hysteria 2 connection has one path only"
        );
    }
    session_ = std::move(next_detour->session);
    server_ = std::move(next_detour->server);
    peer_ = std::move(next_detour->peer);
    next_detour.reset();
    if (local_.port == 0)
    {
        local_.port = 1; // nominal: the detour has no local port of its own
    }
}

detour_socket::~detour_socket()
{
    close();
}

pace::task<pace::udp::datagram> detour_socket::receive_from(std::span<std::byte> buffer)
{
    auto session = session_;
    const auto received = co_await session->receive(buffer);
    co_return pace::udp::datagram{received.size, peer_, false};
}

pace::task<std::size_t> detour_socket::send_to(std::span<const std::byte> bytes, pace::udp::endpoint)
{
    auto session = session_;
    co_await session->send(server_, bytes);
    co_return bytes.size();
}

pace::udp::endpoint detour_socket::local_endpoint() const
{
    return local_;
}

void detour_socket::close()
{
    if (session_)
    {
        session_->close();
    }
}
} // namespace tau::proxy::hysteria2::detail

template class pace::quic::basic_connection<tau::proxy::hysteria2::detail::detour_quic_policies>;
