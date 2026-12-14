#include "vision_stream.hpp"

#include <algorithm>
#include <cstring>
#include <stdexcept>

#include <tau/proxy/vless/client.hpp>
#include <tau/proxy/vless/detail/io.hpp>
#include <tau/proxy/vless/mux.hpp>

namespace tau::proxy::vless
{
namespace
{
using detail::read_buffer;

/// The request-header and response-header handling every client connection shares: the request goes out with the
/// first write (or alone before the first read), the response is consumed by the first read.
class client_connection
{
public:
    client_connection(std::unique_ptr<tau::proxy::stream> transport, std::vector<std::byte> request)
        : transport_(std::move(transport))
        , rx_(1024)
        , response_(request.empty()) // Vision consumes the response itself.
        , request_(std::move(request))
        , request_done_(transport_->context())
    {
    }

protected:
    /// Writes `frame`, prefixed by the request header if it has not gone out yet. `frame` may be modified.
    pace::task<void> write_frame(std::vector<std::byte>& frame)
    {
        if (state_ == request_state::pending)
        {
            state_ = request_state::sent;
            frame.insert(frame.begin(), request_.begin(), request_.end());
            request_.clear();
            co_await transport_->write_all(frame);
            co_return;
        }
        co_await wait_request_sent();
        co_await transport_->write_all(frame);
    }

    /// Writes `bytes` (borrowed), prefixed by the request header if needed.
    pace::task<void> write_bytes(std::span<const std::byte> bytes)
    {
        if (state_ == request_state::pending)
        {
            state_ = request_state::sent;
            request_.insert(request_.end(), bytes.begin(), bytes.end());
            auto combined = std::move(request_);
            request_.clear();
            co_await transport_->write_all(combined);
            co_return;
        }
        co_await wait_request_sent();
        co_await transport_->write_all(bytes);
    }

    /// Before a read: sends the request header alone if no write did, then consumes the response header. Returns
    /// false at end of stream before any response byte.
    pace::task<bool> prepare_read()
    {
        if (state_ == request_state::pending)
        {
            state_ = request_state::sending;
            auto header = std::move(request_);
            request_.clear();
            co_await transport_->write_all(header);
            state_ = request_state::sent;
            request_done_.notify();
        }
        while (!response_)
        {
            const auto parsed = decode_response(rx_.data());
            if (parsed)
            {
                rx_.consume(*parsed);
                response_ = true;
                break;
            }
            if (parsed.error() != parse_error::need_more)
            {
                detail::throw_protocol_error("VLESS: invalid response header");
            }
            if (co_await rx_.fill(*transport_, 512) == 0)
            {
                if (rx_.empty())
                {
                    co_return false;
                }
                detail::throw_protocol_error("VLESS: truncated response header");
            }
        }
        co_return true;
    }

    pace::task<void> shutdown_transport()
    {
        if (state_ == request_state::pending)
        {
            std::vector<std::byte> empty;
            co_await write_frame(empty);
        }
        else
        {
            co_await wait_request_sent();
        }
        co_await transport_->shutdown_write();
    }

    void close_transport() noexcept
    {
        transport_->close();
        request_done_.close();
    }

    std::unique_ptr<tau::proxy::stream> transport_;
    read_buffer rx_;
    bool response_ = false;

private:
    enum class request_state
    {
        pending,
        sending,
        sent
    };

    pace::task<void> wait_request_sent()
    {
        while (state_ == request_state::sending)
        {
            if (!co_await request_done_.wait())
            {
                detail::throw_canceled("VLESS: connection closed");
            }
        }
    }

    std::vector<std::byte> request_;
    request_state state_ = request_state::pending;
    detail::event request_done_;
};

class client_stream final
    : public tau::proxy::stream
    , private client_connection
{
public:
    using client_connection::client_connection;

    pace::task<std::size_t> read_some(std::span<std::byte> buffer) override
    {
        if (!response_ || !rx_.empty())
        {
            if (!co_await prepare_read())
            {
                co_return 0;
            }
            if (!rx_.empty())
            {
                co_return rx_.take(buffer);
            }
        }
        co_return co_await transport_->read_some(buffer);
    }

    pace::task<void> write_all(std::span<const std::byte> bytes) override
    {
        co_await write_bytes(bytes);
    }

    pace::task<void> shutdown_write() override
    {
        co_await shutdown_transport();
    }

    void close() noexcept override
    {
        close_transport();
    }

    [[nodiscard]] pace::io_context& context() const noexcept override
    {
        return transport_->context();
    }
};

/// The udp command: length-prefixed packets to one destination.
class client_udp_session final
    : public datagram_session
    , private client_connection
{
public:
    client_udp_session(
        std::unique_ptr<tau::proxy::stream> transport,
        std::vector<std::byte> request,
        destination target
    )
        : client_connection(std::move(transport), std::move(request))
        , target_(std::move(target))
    {
    }

    pace::task<received> receive(std::span<std::byte> buffer) override
    {
        if (!co_await prepare_read())
        {
            detail::throw_canceled("VLESS: UDP session ended");
        }
        for (;;)
        {
            const auto packet = decode_packet(rx_.data());
            if (packet)
            {
                const auto size = (std::min)(buffer.size(), packet->payload.size());
                std::memcpy(buffer.data(), packet->payload.data(), size);
                rx_.consume(packet->consumed);
                co_return received{size, target_};
            }
            if (co_await rx_.fill(*transport_) == 0)
            {
                detail::throw_canceled("VLESS: UDP session ended");
            }
        }
    }

    pace::task<void> send(const destination& peer, std::span<const std::byte> payload) override
    {
        if (peer != target_ || payload.size() > max_packet_size)
        {
            co_return;
        }
        tx_.clear();
        encode_packet(tx_, payload);
        co_await write_frame(tx_);
    }

    void close() noexcept override
    {
        close_transport();
    }

    [[nodiscard]] pace::io_context& context() const noexcept override
    {
        return transport_->context();
    }

private:
    destination target_;
    std::vector<std::byte> tx_;
};

/// XUDP: one Mux.Cool session (id 0) with per-packet addresses.
class client_xudp_session final
    : public datagram_session
    , private client_connection
{
public:
    client_xudp_session(
        std::unique_ptr<tau::proxy::stream> transport,
        std::vector<std::byte> request,
        destination target
    )
        : client_connection(std::move(transport), std::move(request))
        , target_(std::move(target))
    {
    }

    pace::task<received> receive(std::span<std::byte> buffer) override
    {
        if (!co_await prepare_read())
        {
            detail::throw_canceled("VLESS: XUDP session ended");
        }
        for (;;)
        {
            const auto frame = mux::decode_frame(rx_.data());
            if (!frame)
            {
                if (frame.error() != parse_error::need_more)
                {
                    detail::throw_protocol_error("VLESS: invalid XUDP frame");
                }
                if (co_await rx_.fill(*transport_) == 0)
                {
                    detail::throw_canceled("VLESS: XUDP session ended");
                }
                continue;
            }
            const auto& meta = frame->metadata;
            if (meta.status == mux::session_status::end || (meta.options & mux::option_error) != 0)
            {
                detail::throw_canceled("VLESS: XUDP session ended by the server");
            }
            if (meta.status == mux::session_status::new_session)
            {
                detail::throw_protocol_error("VLESS: unexpected XUDP New frame");
            }
            if (meta.status == mux::session_status::keep && meta.has_data())
            {
                const auto size = (std::min)(buffer.size(), frame->payload.size());
                std::memcpy(buffer.data(), frame->payload.data(), size);
                received result{size, meta.network ? meta.target : target_};
                rx_.consume(frame->consumed);
                co_return result;
            }
            rx_.consume(frame->consumed);
        }
    }

    pace::task<void> send(const destination& peer, std::span<const std::byte> payload) override
    {
        if (payload.size() > 65535)
        {
            co_return;
        }
        mux::frame_metadata meta;
        meta.session_id = 0;
        meta.status = started_ ? mux::session_status::keep : mux::session_status::new_session;
        meta.options = mux::option_data;
        meta.network = mux::network::udp;
        meta.target = peer;
        started_ = true;
        tx_.clear();
        mux::encode_frame(tx_, meta, payload);
        co_await write_frame(tx_);
    }

    void close() noexcept override
    {
        close_transport();
    }

    [[nodiscard]] pace::io_context& context() const noexcept override
    {
        return transport_->context();
    }

private:
    destination target_;
    std::vector<std::byte> tx_;
    bool started_ = false;
};

std::vector<std::byte> request_bytes(const client_options& options, command cmd, const destination& target)
{
    request_header header;
    header.id = options.id;
    header.flow = options.flow;
    header.command = cmd;
    header.target = target;
    std::vector<std::byte> out;
    encode_request(out, header);
    return out;
}
} // namespace

client::client(client_options options)
    : options_(std::move(options))
{
    if (!options_.flow.empty() && options_.flow != flow_vision)
    {
        throw std::invalid_argument("VLESS client: unknown flow");
    }
}

pace::task<std::unique_ptr<tau::proxy::stream>> client::connect(
    std::unique_ptr<xtls_connection> transport,
    destination target
) const
{
    if (options_.flow != flow_vision)
    {
        co_return co_await connect(std::unique_ptr<tau::proxy::stream>(std::move(transport)), std::move(target));
    }
    if (!transport->is_tls13())
    {
        throw std::invalid_argument("VLESS client: xtls-rprx-vision needs TLS 1.3");
    }
    auto request = request_bytes(options_, command::tcp, target);
    co_return detail::make_vision_client_stream(std::move(transport), std::move(request), options_.id);
}

pace::task<std::unique_ptr<tau::proxy::stream>> client::connect(
    std::unique_ptr<tau::proxy::stream> transport,
    destination target
) const
{
    if (!options_.flow.empty())
    {
        throw std::invalid_argument("VLESS client: xtls-rprx-vision needs an xtls_connection");
    }
    auto request = request_bytes(options_, command::tcp, target);
    co_return std::make_unique<client_stream>(std::move(transport), std::move(request));
}

pace::task<std::unique_ptr<tau::proxy::stream>> client::connect(pace::tcp::endpoint server, destination target) const
{
    auto transport = co_await pace::tcp::connect(server);
    transport.set_no_delay();
    co_return co_await connect(make_stream(std::move(transport)), std::move(target));
}

pace::task<std::unique_ptr<datagram_session>> client::open_datagram(
    std::unique_ptr<xtls_connection> transport,
    destination target
) const
{
    if (options_.flow == flow_vision && !transport->is_tls13())
    {
        throw std::invalid_argument("VLESS client: xtls-rprx-vision needs TLS 1.3");
    }
    if (options_.flow == flow_vision && options_.packet_encoding == packet_encoding::xudp)
    {
        auto request = request_bytes(options_, command::mux, {});
        auto vision = detail::make_vision_client_stream(std::move(transport), std::move(request), options_.id);
        co_return std::make_unique<client_xudp_session>(std::move(vision), std::vector<std::byte>{}, std::move(target));
    }
    // The UDP command itself never carries Vision.
    const client udp({.id = options_.id, .flow = {}, .packet_encoding = options_.packet_encoding});
    co_return co_await udp.open_datagram(std::unique_ptr<tau::proxy::stream>(std::move(transport)), std::move(target));
}

pace::task<std::unique_ptr<datagram_session>> client::open_datagram(
    std::unique_ptr<tau::proxy::stream> transport,
    destination target
) const
{
    if (!options_.flow.empty())
    {
        throw std::invalid_argument("VLESS client: xtls-rprx-vision needs an xtls_connection");
    }
    if (options_.packet_encoding == packet_encoding::xudp)
    {
        auto request = request_bytes(options_, command::mux, {});
        co_return std::make_unique<client_xudp_session>(std::move(transport), std::move(request), std::move(target));
    }
    auto request = request_bytes(options_, command::udp, target);
    co_return std::make_unique<client_udp_session>(std::move(transport), std::move(request), std::move(target));
}

pace::task<std::unique_ptr<datagram_session>> client::open_datagram(
    pace::tcp::endpoint server,
    destination target
) const
{
    auto transport = co_await pace::tcp::connect(server);
    transport.set_no_delay();
    co_return co_await open_datagram(make_stream(std::move(transport)), std::move(target));
}
} // namespace tau::proxy::vless
