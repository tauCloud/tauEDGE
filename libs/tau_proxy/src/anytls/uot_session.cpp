#include "uot_session.hpp"

#include <algorithm>
#include <cstring>
#include <stdexcept>
#include <system_error>

#include <tau/proxy/anytls/uot.hpp>

namespace tau::proxy::anytls::detail
{
namespace
{
constexpr std::size_t read_chunk = 16 * 1024;

[[noreturn]] void throw_ended(const char* what)
{
    throw std::system_error(std::make_error_code(std::errc::operation_canceled), what);
}
} // namespace

uot_session::uot_session(std::unique_ptr<stream> inner, bool connected, destination fixed) noexcept
    : inner_(std::move(inner))
    , connected_(connected)
    , fixed_(std::move(fixed))
{
}

uot_session::~uot_session()
{
    close();
}

pace::task<std::unique_ptr<uot_session>> uot_session::accept(std::unique_ptr<stream> inner, bool legacy)
{
    auto session = std::make_unique<uot_session>(std::move(inner), false, destination{});
    if (legacy)
    {
        co_return session;
    }
    while (true)
    {
        auto decoded = uot::decode_request(session->rx_.data());
        if (decoded)
        {
            session->connected_ = decoded->request.is_connect;
            session->fixed_ = std::move(decoded->request.destination);
            session->rx_.consume(decoded->consumed);
            co_return session;
        }
        if (decoded.error() != decode_error::need_more)
        {
            throw std::system_error(
                std::make_error_code(std::errc::protocol_error),
                "anytls: invalid UDP-over-TCP request"
            );
        }
        if (!co_await session->fill())
        {
            throw std::system_error(
                std::make_error_code(std::errc::connection_reset),
                "anytls: stream ended before the UDP-over-TCP request"
            );
        }
    }
}

pace::task<std::unique_ptr<uot_session>> uot_session::open(
    std::unique_ptr<stream> inner,
    bool connected,
    destination target
)
{
    std::vector<std::byte> request;
    uot::encode_request(request, {connected, target});
    co_await inner->write_all(request);
    co_return std::make_unique<uot_session>(std::move(inner), connected, std::move(target));
}

pace::task<bool> uot_session::fill()
{
    const auto space = rx_.prepare(read_chunk);
    std::size_t size = 0;
    try
    {
        size = co_await inner_->read_some(space);
    }
    catch (...)
    {
        rx_.cancel();
        throw;
    }
    rx_.commit(size);
    co_return size > 0;
}

pace::task<datagram_session::received> uot_session::receive(std::span<std::byte> buffer)
{
    while (true)
    {
        if (closed_)
        {
            throw_ended("anytls: datagram session closed");
        }
        auto header = uot::decode_packet_header(rx_.data(), connected_);
        if (header)
        {
            const std::size_t total = header->consumed + header->length;
            if (rx_.size() >= total)
            {
                const auto payload = rx_.data().subspan(header->consumed, header->length);
                const auto size = std::min(buffer.size(), payload.size());
                std::memcpy(buffer.data(), payload.data(), size);
                rx_.consume(total);
                co_return received{size, connected_ ? fixed_ : std::move(header->peer)};
            }
        }
        else if (header.error() != decode_error::need_more)
        {
            close();
            throw_ended("anytls: invalid UDP-over-TCP packet");
        }
        bool more = false;
        try
        {
            more = co_await fill();
        }
        catch (const std::exception&)
        {
            more = false;
        }
        if (!more)
        {
            close();
            throw_ended("anytls: datagram session ended");
        }
    }
}

pace::task<void> uot_session::send(const destination& peer, std::span<const std::byte> payload)
{
    if (closed_)
    {
        throw_ended("anytls: datagram session closed");
    }
    if (payload.size() > 0xffff)
    {
        co_return; // Does not fit the 16-bit length: dropped, as UDP would.
    }
    tx_.clear();
    try
    {
        uot::encode_packet_header(tx_, connected_, peer, static_cast<std::uint16_t>(payload.size()));
    }
    catch (const std::length_error&)
    {
        co_return; // A domain longer than 255 bytes cannot be addressed.
    }
    tx_.insert(tx_.end(), payload.begin(), payload.end());
    bool failed = false;
    try
    {
        co_await inner_->write_all(tx_);
    }
    catch (const std::exception&)
    {
        failed = true;
    }
    if (failed)
    {
        close();
        throw_ended("anytls: datagram session ended");
    }
}

void uot_session::close() noexcept
{
    if (!closed_)
    {
        closed_ = true;
        inner_->close();
    }
}

pace::io_context& uot_session::context() const noexcept
{
    return inner_->context();
}
} // namespace tau::proxy::anytls::detail
