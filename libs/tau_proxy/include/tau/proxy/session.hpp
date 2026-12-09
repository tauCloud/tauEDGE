#pragma once

#include <pace/net/stream_io.hpp>
#include <pace/runtime/io_context.hpp>
#include <pace/runtime/task.hpp>

#include <cstddef>
#include <memory>
#include <span>
#include <string>
#include <type_traits>
#include <utility>

#include <tau/proxy/address.hpp>

namespace tau::proxy
{
/// A type-erased pace::byte_stream: what servers hand out and clients return. It satisfies pace::byte_stream itself.
// Replace with pace::any_stream once a PACE release ships it (it is on PACE main after 1.0.0).
class stream
{
public:
    virtual ~stream() = default;

    virtual pace::task<std::size_t> read_some(std::span<std::byte> buffer) = 0;
    virtual pace::task<void> write_all(std::span<const std::byte> bytes) = 0;
    virtual pace::task<void> shutdown_write() = 0;
    virtual void close() noexcept = 0;
    [[nodiscard]] virtual pace::io_context& context() const noexcept = 0;
};

static_assert(pace::byte_stream<stream>);

/// Wraps any pace::byte_stream (TCP, TLS, QUIC stream, a protocol's own stream type) as a stream.
template <pace::byte_stream Stream>
class stream_adapter final : public stream
{
public:
    explicit stream_adapter(Stream inner)
        : inner_(std::move(inner))
    {
    }

    pace::task<std::size_t> read_some(std::span<std::byte> buffer) override
    {
        return inner_.read_some(buffer);
    }

    pace::task<void> write_all(std::span<const std::byte> bytes) override
    {
        return inner_.write_all(bytes);
    }

    pace::task<void> shutdown_write() override
    {
        return inner_.shutdown_write();
    }

    void close() noexcept override
    {
        inner_.close();
    }

    [[nodiscard]] pace::io_context& context() const noexcept override
    {
        return inner_.context();
    }

    [[nodiscard]] Stream& get() noexcept
    {
        return inner_;
    }

private:
    Stream inner_;
};

/// Erases `inner` into a heap-allocated stream.
template <pace::byte_stream Stream>
[[nodiscard]] std::unique_ptr<stream> make_stream(Stream inner)
{
    return std::make_unique<stream_adapter<std::remove_cvref_t<Stream>>>(std::move(inner));
}

/// A UDP-like session carried by a proxy protocol (VLESS UDP, Hysteria2 datagrams, UDP-over-TCP, ...). Full cone:
/// every datagram names its peer. The same type serves both ends: a client session sends to and receives from remote
/// peers; a server session receives what the client sends (`peer` is the destination) and sends replies back to the
/// client as if from `peer`. One receive and one send may be outstanding at a time; operations run on context().
class datagram_session
{
public:
    struct received
    {
        /// Bytes written to the buffer. A datagram larger than the buffer is truncated to it.
        std::size_t size = 0;
        /// The remote peer (client side) or the destination the client addressed (server side).
        destination peer;
    };

    virtual ~datagram_session() = default;

    /// Completes with the next datagram. Throws std::system_error(operation_canceled) after close() or when the
    /// session ended (idle timeout, transport error, peer closed it).
    virtual pace::task<received> receive(std::span<std::byte> buffer) = 0;
    /// Sends one datagram. Best effort, as UDP: one that cannot be sent (too large, congested) is dropped.
    virtual pace::task<void> send(const destination& peer, std::span<const std::byte> payload) = 0;
    /// Ends the session at once; a pending receive completes with operation_canceled.
    virtual void close() noexcept = 0;
    [[nodiscard]] virtual pace::io_context& context() const noexcept = 0;
};

/// What every protocol server hands to its caller for an authenticated request. Servers never route or dial: the
/// caller (tauEDGE's inbound adapter) does that with the stream or datagram session it receives.
class server_handler
{
public:
    virtual ~server_handler() = default;

    /// A proxied TCP-like stream to `target`. `user` is the authenticated user's name (the protocol's user table
    /// entry), empty when the protocol has no users. The server spawns the returned task and does not wait for it;
    /// the handler owns the stream and closes it when done.
    virtual pace::task<void> handle_stream(std::unique_ptr<stream> client, destination target, std::string user) = 0;
    /// A UDP-like session. Its datagrams name their own destinations.
    virtual pace::task<void> handle_datagram(std::unique_ptr<datagram_session> session, std::string user) = 0;
};
} // namespace tau::proxy
