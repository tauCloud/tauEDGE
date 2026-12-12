#include <pace/net/stream_io.hpp>
#include <pace/runtime/channel.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <system_error>
#include <vector>

#include <edge/core/relay.hpp>
#include <edge/services/tunnel/udp.hpp>

namespace tau::edge::services::tunnel
{
namespace
{
// PACE's UDP send limit, including on IPv6. A zero-length payload is a complete datagram.
constexpr std::size_t max_payload = 65507;
constexpr std::size_t max_packets = 32;
constexpr std::size_t max_queued_bytes = 65536;

// Windows may report ICMP errors from a previous send on the next receive, including on the shared socket.
bool peer_reset(std::error_code error)
{
#ifdef _WIN32
    if (error.category() == std::system_category()
        && (error.value() == WSAECONNRESET || error.value() == WSAENETRESET || error.value() == WSAECONNREFUSED))
    {
        return true;
    }
#endif
    return error == std::errc::connection_reset || error == std::errc::network_reset
           || error == std::errc::connection_refused;
}

// The OS may impose a lower UDP send limit than the TLS framing. Lose only that datagram.
void check_delivery(const pace::result<std::size_t>& result)
{
    if (result)
    {
        return;
    }
    const auto error = result.error();
#ifdef _WIN32
    if (error.category() == std::system_category() && (error.value() == WSAEMSGSIZE || error.value() == WSAENOBUFS))
    {
        return;
    }
#endif
    if (!peer_reset(error) && error != std::errc::message_size && error != std::errc::no_buffer_space)
    {
        throw std::system_error(error, "tunnel: UDP delivery");
    }
}

pace::task<pace::udp::datagram> receive_packet(pace::udp::socket& socket, std::span<std::byte> buffer)
{
    for (;;)
    {
        auto incoming = co_await socket.receive_from(pace::as_result, buffer);
        if (!incoming && peer_reset(incoming.error()))
        {
            continue;
        }
        auto packet = std::move(incoming).value();
        if (!packet.truncated && packet.size <= max_payload && packet.sender.port)
        {
            co_return packet;
        }
    }
}

/// The TLS wire format carries only a big-endian payload length followed by that many bytes.
/// Both adapters ignore the relay's peer argument: a peer can never specify a forwarding target.
class framed_stream final : public datagram_session
{
public:
    explicit framed_stream(pace::tls::stream& stream)
        : stream_(stream)
    {
    }

    pace::task<received> receive(std::span<std::byte> buffer) override
    {
        std::array<std::byte, 2> header{};
        co_await pace::read_exact(stream_, header);
        const auto size = (std::to_integer<std::size_t>(header[0]) << 8) | std::to_integer<std::size_t>(header[1]);
        if (size > max_payload || size > buffer.size())
        {
            throw std::system_error(std::make_error_code(std::errc::message_size));
        }
        co_await pace::read_exact(stream_, buffer.first(size));
        co_return received{.size = size};
    }

    pace::task<void> send(const target&, std::span<const std::byte> payload) override
    {
        if (payload.size() > max_payload)
        {
            co_return;
        }
        frame_.resize(2 + payload.size());
        frame_[0] = static_cast<std::byte>(payload.size() >> 8);
        frame_[1] = static_cast<std::byte>(payload.size() & 0xff);
        std::ranges::copy(payload, frame_.begin() + 2);
        co_await stream_.write_all(frame_);
    }

    void close() noexcept override
    {
        stream_.close();
    }

    pace::io_context& context() const noexcept override
    {
        return stream_.context();
    }

private:
    pace::tls::stream& stream_;
    std::vector<std::byte> frame_;
};

class fixed_socket final : public datagram_session
{
public:
    fixed_socket(pace::io_context& io, pace::udp::endpoint peer)
        : peer_(std::move(peer))
        , socket_(io, {peer_.address, 0})
    {
        if (socket_.local_endpoint().port == peer_.port)
        {
            throw std::system_error(std::make_error_code(std::errc::address_in_use));
        }
    }

    pace::task<received> receive(std::span<std::byte> buffer) override
    {
        for (;;)
        {
            const auto packet = co_await receive_packet(socket_, buffer);
            if (packet.sender.port == peer_.port && packet.sender.address == peer_.address)
            {
                co_return received{.size = packet.size};
            }
        }
    }

    pace::task<void> send(const target&, std::span<const std::byte> payload) override
    {
        check_delivery(co_await socket_.send_to(pace::as_result, payload, peer_));
    }

    void close() noexcept override
    {
        socket_.close();
    }

    pace::io_context& context() const noexcept override
    {
        return socket_.context();
    }

private:
    const pace::udp::endpoint peer_;
    pace::udp::socket socket_;
};
} // namespace

struct udp_listener::association final : datagram_session
{
    association(udp_listener& owner, pace::udp::endpoint peer)
        : owner(owner)
        , peer(std::move(peer))
        , source(this->peer.address, this->peer.port)
        , inbox(owner.socket_.context(), max_packets)
    {
        owner.routes_.emplace(source, this);
    }

    ~association() override
    {
        close();
    }

    void enqueue(std::span<const std::byte> payload)
    {
        if (payload.size() <= max_queued_bytes - queued && inbox.size() < max_packets
            && inbox.try_send(std::vector<std::byte>(payload.begin(), payload.end())) == pace::send_status::sent)
        {
            queued += payload.size();
        }
    }

    pace::task<received> receive(std::span<std::byte> buffer) override
    {
        auto packet = co_await inbox.receive();
        if (!packet || inbox.closed())
        {
            throw std::system_error(std::make_error_code(std::errc::operation_canceled));
        }
        queued -= packet->size();
        const auto size = std::min(buffer.size(), packet->size());
        std::copy_n(packet->begin(), size, buffer.begin());
        co_return received{.size = size};
    }

    pace::task<void> send(const target&, std::span<const std::byte> payload) override
    {
        const auto guard = co_await owner.writing_.scoped_lock();
        if (!inbox.closed())
        {
            check_delivery(co_await owner.socket_.send_to(pace::as_result, payload, peer));
        }
    }

    void close() noexcept override
    {
        // The context can close the channel independently. A retired object must not remove a replacement
        // that has already claimed the same source endpoint.
        if (const auto route = owner.routes_.find(source); route != owner.routes_.end() && route->second == this)
        {
            owner.routes_.erase(route);
        }
        inbox.close();
    }

    pace::io_context& context() const noexcept override
    {
        return owner.socket_.context();
    }

    udp_listener& owner;
    const pace::udp::endpoint peer;
    const key source;
    pace::channel<std::vector<std::byte>> inbox;
    std::size_t queued = 0;
};

udp_listener::udp_listener(pace::io_context& io, pace::udp::endpoint local)
    : socket_(io, std::move(local))
    , writing_(io)
{
}

pace::task<pace::udp::datagram> udp_listener::receive_new(std::span<std::byte> buffer)
{
    for (;;)
    {
        auto packet = co_await receive_packet(socket_, buffer);
        const auto route = routes_.find({packet.sender.address, packet.sender.port});
        if (route == routes_.end())
        {
            co_return packet;
        }
        route->second->enqueue(buffer.first(packet.size));
    }
}

std::unique_ptr<datagram_session> udp_listener::assign(pace::udp::endpoint peer, std::span<const std::byte> payload)
{
    auto source = std::make_unique<association>(*this, std::move(peer));
    source->enqueue(payload);
    return source;
}

void udp_listener::revoke() noexcept
{
    while (!routes_.empty())
    {
        routes_.begin()->second->close();
    }
}

void udp_listener::close() noexcept
{
    revoke();
    socket_.close();
}

std::unique_ptr<datagram_session> udp_target(pace::io_context& io, pace::udp::endpoint peer)
{
    return std::make_unique<fixed_socket>(io, std::move(peer));
}

pace::task<void> relay_udp(pace::tls::stream& stream, datagram_session& local)
{
    framed_stream wire(stream);
    co_await pump_datagrams(local, wire, std::chrono::minutes(1));
}
} // namespace tau::edge::services::tunnel
