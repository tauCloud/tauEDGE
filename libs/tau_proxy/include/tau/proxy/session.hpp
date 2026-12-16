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
#include <tau/transfer/connection.hpp>
#include <tau/transfer/datagram.hpp>
#include <tau/transfer/stream.hpp>

namespace tau::proxy
{
using transfer::make_stream;
using transfer::stream;
using transfer::stream_adapter;
using datagram_session = transfer::datagram_session<destination>;

/// What a server knows about the connection a request arrived on. It is passed with every request of that
/// connection (every stream of an AnyTLS session or a VLESS Mux.Cool connection, every stream and UDP session of a
/// Hysteria 2 connection).
struct connection_info
{
    /// The client's address and port as the transport reports them; unset when the server was given a transport
    /// that does not say (a type-erased stream passed without it).
    std::optional<destination> source;
    std::uint64_t connection_id = 0;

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
