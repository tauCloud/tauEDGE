#pragma once

#include <pace/net/stream_io.hpp>
#include <pace/runtime/io_context.hpp>
#include <pace/runtime/task.hpp>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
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

/// What a server knows about the connection a request arrived on. It is passed with every request of that
/// connection (every stream of an AnyTLS session or a VLESS Mux.Cool connection, every stream and UDP session of a
/// Hysteria 2 connection).
struct connection_info
{
    /// The client's address and port as the transport reports them; unset when the server was given a transport
    /// that does not say (a type-erased stream passed without it).
    std::optional<destination> source;

    /// The info of a connection from `address` (a numeric IPv4 or IPv6 address, unbracketed) and `port`; no source
    /// when the address does not parse.
    [[nodiscard]] static connection_info from(std::string_view address, std::uint16_t port)
    {
        connection_info info;
        if (auto parsed = parse_destination(address); parsed && !parsed->is_domain())
        {
            parsed->port = port;
            info.source = std::move(*parsed);
        }
        return info;
    }
};

/// What every protocol server hands to its caller for an authenticated request. Servers never route or dial: the
/// caller (tauEDGE's inbound adapter) does that with the stream or datagram session it receives.
///
/// The servers call handle_stream_from() and handle_datagram_from(); their default implementations drop the
/// connection_info and call handle_stream() and handle_datagram(), so a handler that does not need the client's
/// address implements only those two.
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

    /// handle_stream() with the connection the request arrived on.
    virtual pace::task<void> handle_stream_from(
        std::unique_ptr<stream> client,
        destination target,
        std::string user,
        connection_info from
    )
    {
        static_cast<void>(from);
        return handle_stream(std::move(client), std::move(target), std::move(user));
    }

    /// handle_datagram() with the connection the session arrived on.
    virtual pace::task<void> handle_datagram_from(
        std::unique_ptr<datagram_session> session,
        std::string user,
        connection_info from
    )
    {
        static_cast<void>(from);
        return handle_datagram(std::move(session), std::move(user));
    }
};
} // namespace tau::proxy
