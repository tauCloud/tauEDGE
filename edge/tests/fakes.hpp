#pragma once

// In-memory stand-ins for what an inbound hands to a session_handler, and small loopback servers, for the
// edge/core outbound, relay and DNS hijack tests.

#include <pace/net.hpp>
#include <pace/runtime.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#include <edge/core/outbound.hpp>

namespace tau::edge::testing
{
using bytes = std::vector<std::byte>;

inline bytes to_bytes(std::string_view text)
{
    const auto view = pace::as_bytes(text);
    return {view.begin(), view.end()};
}

inline std::string to_text(std::span<const std::byte> data)
{
    return std::string(pace::as_string_view(data));
}

/// One end of an in-memory byte stream. Two ends share two channels, one per direction.
class fake_stream final : public stream
{
public:
    fake_stream(pace::io_context& io, pace::channel<bytes> in, pace::channel<bytes> out)
        : io_(io)
        , in_(std::move(in))
        , out_(std::move(out))
    {
    }

    pace::task<std::size_t> read_some(std::span<std::byte> buffer) override
    {
        if (closed_)
        {
            throw std::system_error(std::make_error_code(std::errc::operation_canceled));
        }
        if (offset_ == pending_.size())
        {
            auto chunk = co_await in_.receive();
            if (closed_)
            {
                throw std::system_error(std::make_error_code(std::errc::operation_canceled));
            }
            if (!chunk)
            {
                co_return 0;
            }
            pending_ = std::move(*chunk);
            offset_ = 0;
        }
        const auto count = std::min(buffer.size(), pending_.size() - offset_);
        std::copy_n(pending_.begin() + static_cast<std::ptrdiff_t>(offset_), count, buffer.begin());
        offset_ += count;
        co_return count;
    }

    pace::task<void> write_all(std::span<const std::byte> data) override
    {
        if (closed_ || write_shut_)
        {
            throw std::system_error(std::make_error_code(std::errc::broken_pipe));
        }
        if (data.empty())
        {
            co_return;
        }
        if (co_await out_.send(bytes(data.begin(), data.end())) == pace::send_status::closed)
        {
            throw std::system_error(std::make_error_code(std::errc::broken_pipe));
        }
    }

    pace::task<void> shutdown_write() override
    {
        write_shut_ = true;
        out_.close();
        co_return;
    }

    void close() noexcept override
    {
        closed_ = true;
        in_.close();
        out_.close();
    }

    [[nodiscard]] pace::io_context& context() const noexcept override
    {
        return io_;
    }

private:
    pace::io_context& io_;
    pace::channel<bytes> in_;
    pace::channel<bytes> out_;
    bytes pending_;
    std::size_t offset_ = 0;
    bool closed_ = false;
    bool write_shut_ = false;
};

/// Two connected ends: what one writes the other reads.
inline std::pair<std::unique_ptr<fake_stream>, std::unique_ptr<fake_stream>> make_stream_pair(pace::io_context& io)
{
    pace::channel<bytes> forward(io, 64);
    pace::channel<bytes> backward(io, 64);
    return {std::make_unique<fake_stream>(io, forward, backward), std::make_unique<fake_stream>(io, backward, forward)};
}

struct fake_datagram
{
    target peer;
    bytes payload;
};

/// The inbound side of a UDP session: the test injects what the client sends and reads what the handler sends back.
class fake_datagram_session final : public datagram_session
{
public:
    explicit fake_datagram_session(pace::io_context& io)
        : io_(io)
        , inbox_(io, 64)
        , outbox_(io, 64)
    {
    }

    /// The client sends `payload` to `peer`.
    void inject(target peer, bytes payload)
    {
        (void)inbox_.try_send(fake_datagram{std::move(peer), std::move(payload)});
    }

    /// The next datagram the handler sent to the client; nothing once the session closed.
    pace::task<std::optional<fake_datagram>> next_sent()
    {
        co_return co_await outbox_.receive();
    }

    [[nodiscard]] bool closed() const noexcept
    {
        return closed_;
    }

    pace::task<received> receive(std::span<std::byte> buffer) override
    {
        if (closed_)
        {
            throw std::system_error(std::make_error_code(std::errc::operation_canceled));
        }
        auto item = co_await inbox_.receive();
        if (closed_ || !item)
        {
            throw std::system_error(std::make_error_code(std::errc::operation_canceled));
        }
        const auto count = std::min(buffer.size(), item->payload.size());
        std::copy_n(item->payload.begin(), count, buffer.begin());
        co_return received{.size = count, .peer = std::move(item->peer)};
    }

    pace::task<void> send(const target& peer, std::span<const std::byte> payload) override
    {
        if (closed_)
        {
            throw std::system_error(std::make_error_code(std::errc::operation_canceled));
        }
        (void)outbox_.try_send(fake_datagram{peer, bytes(payload.begin(), payload.end())});
        co_return;
    }

    void close() noexcept override
    {
        closed_ = true;
        inbox_.close();
        outbox_.close();
    }

    [[nodiscard]] pace::io_context& context() const noexcept override
    {
        return io_;
    }

private:
    pace::io_context& io_;
    pace::channel<fake_datagram> inbox_;
    pace::channel<fake_datagram> outbox_;
    bool closed_ = false;
};

/// Records what reaches it instead of handling it.
class recording_handler final : public session_handler
{
public:
    pace::task<void> handle_stream(session_meta session, std::unique_ptr<stream> client) override
    {
        streams.push_back(std::move(session));
        client->close();
        co_return;
    }

    pace::task<void> handle_datagram(session_meta session, std::unique_ptr<datagram_session> client) override
    {
        datagrams.push_back(std::move(session));
        client->close();
        co_return;
    }

    std::vector<session_meta> streams;
    std::vector<session_meta> datagrams;
};

inline pace::task<void> echo_connection(pace::tcp::stream peer)
{
    try
    {
        std::array<std::byte, 4096> buffer{};
        while (const auto count = co_await peer.read_some(buffer))
        {
            co_await peer.write_all(std::span(buffer).first(count));
        }
        co_await peer.shutdown_write();
    }
    catch (const std::exception&)
    {
        // A test that is done with the connection; nothing to report.
    }
}

/// Echoes every connection until the context stops. Owns the listener.
inline pace::task<void> tcp_echo_server(pace::tcp::listener listener)
{
    try
    {
        while (true)
        {
            listener.context().spawn(echo_connection(co_await listener.accept()));
        }
    }
    catch (const std::exception&)
    {
    }
}

/// Echoes every datagram to its sender until the context stops. Owns the socket.
inline pace::task<void> udp_echo_server(pace::udp::socket socket)
{
    try
    {
        std::array<std::byte, 2048> buffer{};
        while (true)
        {
            const auto datagram = co_await socket.receive_from(buffer);
            co_await socket.send_to(std::span(buffer).first(datagram.size), datagram.sender);
        }
    }
    catch (const std::exception&)
    {
    }
}
} // namespace tau::edge::testing
