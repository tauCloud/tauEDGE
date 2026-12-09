#include <pace/net/stream_io.hpp>
#include <pace/net/udp.hpp>
#include <pace/proxy/auth.hpp>
#include <pace/proxy/protocol.hpp>
#include <pace/proxy/stream.hpp>
#include <pace/runtime/operation.hpp>
#include <pace/runtime/task_group.hpp>

#include <algorithm>
#include <array>
#include <exception>
#include <format>
#include <memory>
#include <system_error>
#include <utility>
#include <vector>

#include <edge/core/datagram.hpp>
#include <edge/core/detail/session_text.hpp>
#include <edge/core/inbound/detail/protocols.hpp>
#include <edge/core/inbound/socks.hpp>
#include <edge/core/log.hpp>
#include <edge/core/stream.hpp>

// PACE has a complete SOCKS5 server (pace::proxy::serve), but it connects and relays by itself; there is no API that
// completes the server handshake and hands out (stream, target, user) or the UDP association. Until
// TabNahida/PACE#50 adds one, the handshake is assembled here from PACE's public frame codecs
// (pace::proxy::socks5::wire) and authentication policies (pace::proxy::authentication).

namespace tau::edge
{
namespace
{
namespace wire = pace::proxy::socks5::wire;
using pace::proxy::reply;

[[noreturn]] void throw_canceled()
{
    throw std::system_error(std::make_error_code(std::errc::operation_canceled));
}

target to_target(const pace::tcp::endpoint& endpoint)
{
    return {.host = detail::unmap_ipv4(endpoint.address), .port = endpoint.port};
}

/// Reads one complete SOCKS frame of at most `maximum` bytes, never past its end.
pace::task<std::vector<std::byte>> read_frame(pace::proxy::stream& control, wire::phase kind, std::size_t maximum)
{
    std::vector<std::byte> frame;
    while (true)
    {
        const auto size = wire::frame_size(kind, frame);
        if (size > maximum)
        {
            throw std::system_error(std::make_error_code(std::errc::message_size), "SOCKS5 frame too large");
        }
        if (frame.size() == size)
        {
            co_return frame;
        }
        const auto offset = frame.size();
        frame.resize(size);
        co_await pace::read_exact(control, std::span<std::byte>(frame).subspan(offset));
    }
}

/// Best effort: the connection ends after it either way.
pace::task<void> refuse(pace::proxy::stream& control, reply code)
{
    try
    {
        co_await pace::write(control, wire::encode_reply(code, {}));
    }
    catch (const std::exception&)
    {
    }
}

pace::proxy::handshake_options handshake_limits(const proxy_inbound_options& options)
{
    pace::proxy::handshake_options limits;
    limits.negotiation_timeout = options.handshake_timeout;
    limits.authentication_timeout = options.handshake_timeout;
    limits.request_timeout = options.handshake_timeout;
    return limits;
}

/// Method negotiation and authentication; returns the user (empty without users). PACE answers a client that
/// offers no acceptable method with 0xFF and a wrong password with status 1, then throws reply::denied.
pace::task<std::string> authenticate(
    const proxy_inbound_options& options,
    pace::proxy::stream& control,
    const pace::proxy::handshake_options& limits
)
{
    if (options.users.empty())
    {
        const pace::proxy::authentication policy{pace::proxy::no_auth{}};
        co_return co_await policy.negotiate(control, pace::proxy::role::server, limits);
    }
    const pace::proxy::authentication policy{pace::proxy::password_method{
        .verify = [users = &options.users](const pace::proxy::password_request& request)
        { return detail::check_user(*users, request.login.username, request.login.password); },
    }};
    co_return co_await policy.negotiate(control, pace::proxy::role::server, limits);
}

// ---- UDP ASSOCIATE -------------------------------------------------------------------------------------------

/// The relay socket of one association, shared by the datagram_session and the control connection's watcher.
struct udp_relay
{
    udp_relay(pace::udp::socket bound, std::string client_address, std::uint16_t declared_port)
        : socket(std::move(bound))
        , client_address(std::move(client_address))
        , declared_port(declared_port)
    {
    }

    pace::udp::socket socket;
    /// Datagrams are accepted from the control connection's client address only…
    std::string client_address;
    /// …and from this port when the request declared one.
    std::uint16_t declared_port = 0;
    /// The first accepted sender: replies go there, and later datagrams must come from it.
    std::optional<pace::udp::endpoint> client;
    std::vector<std::byte> buffer = std::vector<std::byte>(65536);
    bool closed = false;

    void close() noexcept
    {
        closed = true;
        socket.close();
    }
};

struct client_datagram
{
    target destination;
    std::vector<std::byte> payload;
};

/// The next datagram the client sends, decoded. `buffer` receives the payload (truncated to it); returns its size
/// and destination. Throws operation_canceled once the relay is closed.
pace::task<std::pair<std::size_t, target>> receive_from_client(
    std::shared_ptr<udp_relay> relay,
    std::span<std::byte> buffer
)
{
    while (true)
    {
        if (relay->closed)
        {
            throw_canceled();
        }
        std::error_code failure;
        pace::udp::datagram datagram;
        try
        {
            datagram = co_await relay->socket.receive_from(relay->buffer);
        }
        catch (const std::system_error& error)
        {
            failure = error.code();
        }
        if (relay->closed)
        {
            throw_canceled();
        }
        if (failure == std::errc::connection_reset || failure == std::errc::connection_refused)
        {
            continue; // Windows reports an earlier datagram's ICMP port unreachable on the next receive
        }
        if (failure)
        {
            throw std::system_error(failure, "SOCKS5 UDP receive");
        }
        const auto& sender = datagram.sender;
        if (datagram.truncated || detail::unmap_ipv4(sender.address) != relay->client_address
            || (relay->declared_port != 0 && sender.port != relay->declared_port)
            || (relay->client && (relay->client->address != sender.address || relay->client->port != sender.port)))
        {
            continue;
        }
        try
        {
            const auto fragment = wire::decode_udp(std::span<const std::byte>(relay->buffer).first(datagram.size));
            if (fragment.sequence != 0)
            {
                continue; // fragmentation is refused (RFC 1928 allows dropping fragments)
            }
            if (!relay->client)
            {
                relay->client = sender;
            }
            const auto size = std::min(buffer.size(), fragment.data.size());
            std::copy_n(fragment.data.begin(), size, buffer.begin());
            co_return std::pair{size, target{.host = fragment.target.host, .port = fragment.target.port}};
        }
        catch (const std::system_error&)
        {
            continue; // malformed: dropped
        }
    }
}

/// The inbound side of one association: what the client sends, and replies to it.
class socks_datagram final : public datagram_session
{
public:
    socks_datagram(std::shared_ptr<udp_relay> relay, client_datagram first)
        : relay_(std::move(relay))
        , first_(std::move(first))
    {
    }

    ~socks_datagram() override
    {
        relay_->close();
    }

    socks_datagram(const socks_datagram&) = delete;
    socks_datagram& operator=(const socks_datagram&) = delete;

    pace::task<received> receive(std::span<std::byte> buffer) override
    {
        if (relay_->closed)
        {
            throw_canceled();
        }
        if (first_)
        {
            auto first = std::exchange(first_, std::nullopt);
            const auto size = std::min(buffer.size(), first->payload.size());
            std::copy_n(first->payload.begin(), size, buffer.begin());
            co_return received{.size = size, .peer = std::move(first->destination)};
        }
        auto [size, destination] = co_await receive_from_client(relay_, buffer);
        co_return received{.size = size, .peer = std::move(destination)};
    }

    pace::task<void> send(const target& peer, std::span<const std::byte> payload) override
    {
        auto relay = relay_;
        if (relay->closed)
        {
            throw_canceled();
        }
        if (!relay->client)
        {
            co_return;
        }
        std::vector<std::vector<std::byte>> packets;
        try
        {
            packets = wire::encode_udp({.host = peer.host, .port = peer.port}, payload, 65507);
        }
        catch (const std::exception&)
        {
            co_return; // an invalid peer or an oversized payload: dropped, as UDP would
        }
        if (packets.size() != 1)
        {
            co_return; // would need fragmentation, which clients rarely reassemble
        }
        std::error_code failure;
        try
        {
            co_await relay->socket.send_to(packets.front(), *relay->client);
        }
        catch (const std::system_error& error)
        {
            failure = error.code();
        }
        if (relay->closed)
        {
            throw_canceled();
        }
        if (detail::is_cancellation(failure))
        {
            throw std::system_error(failure, "SOCKS5 UDP send");
        }
        if (failure)
        {
            log::debug("socks: UDP reply to the client dropped: {}", failure.message());
        }
    }

    void close() noexcept override
    {
        relay_->close();
    }

    [[nodiscard]] pace::io_context& context() const noexcept override
    {
        return relay_->socket.context();
    }

private:
    std::shared_ptr<udp_relay> relay_;
    std::optional<client_datagram> first_;
};

/// Ends the association when its control connection closes (or sends anything unexpected). Ends quietly when
/// cancelled.
pace::task<void> watch_control(pace::proxy::stream& control, std::shared_ptr<udp_relay> relay)
{
    try
    {
        std::array<std::byte, 512> ignored{};
        while (co_await control.read_some(ignored) != 0)
        {
        }
    }
    catch (const std::exception&)
    {
    }
    relay->close();
}

pace::task<void> serve_udp_associate(
    const detail::inbound_context& inbound,
    pace::proxy::stream control,
    std::string user,
    const pace::proxy::address& declared,
    pace::deadline handshake
)
{
    auto& io = control.context();
    const auto local = control.local_endpoint();
    auto relay = std::make_shared<udp_relay>(
        pace::udp::socket(io, {detail::unmap_ipv4(local.address), 0}),
        detail::unmap_ipv4(control.remote_endpoint().address),
        declared.port
    );
    const auto bound = relay->socket.local_endpoint();
    co_await pace::with_deadline(
        handshake,
        pace::write(control, wire::encode_reply(reply::success, {.host = bound.address, .port = bound.port}))
    );

    co_await pace::with_task_group(
        [&](pace::task_group& group) -> pace::task<void>
        {
            (void)group.spawn(watch_control(control, relay));
            client_datagram first;
            first.payload.resize(65536);
            auto [size, destination] = co_await receive_from_client(relay, first.payload);
            first.payload.resize(size);
            first.destination = std::move(destination);

            session_meta meta{
                .id = next_session_id(),
                .inbound_tag = inbound.options.tag,
                .inbound_type = std::string(inbound.type),
                .transport = network::udp,
                .source = {.host = detail::unmap_ipv4(relay->client->address), .port = relay->client->port},
                .destination = first.destination,
                .user = std::move(user),
            };
            co_await inbound.handler.handle_datagram(
                std::move(meta),
                std::make_unique<socks_datagram>(relay, std::move(first))
            );
            relay->close();
            group.cancel(); // stops the watcher; the control connection closes with this task
        }
    );
}

pace::task<void> serve_socks5(
    const detail::inbound_context& inbound,
    pace::proxy::stream control,
    pace::deadline handshake
)
{
    const auto& options = inbound.options;
    const auto limits = handshake_limits(options);
    std::string user = co_await pace::with_deadline(handshake, authenticate(options, control, limits));

    wire::request_frame request;
    std::exception_ptr malformed;
    std::error_code malformed_code;
    try
    {
        request = wire::decode_request(
            co_await pace::with_deadline(handshake, read_frame(control, wire::phase::request, limits.max_request_bytes))
        );
    }
    catch (const std::system_error& error)
    {
        if (detail::is_cancellation(error.code()) || error.code() == std::errc::connection_reset)
        {
            throw;
        }
        malformed = std::current_exception();
        malformed_code = error.code();
    }
    if (malformed)
    {
        // An unknown command or address type, or a malformed request: answered with the matching reply code.
        co_await pace::with_deadline(handshake, refuse(control, pace::proxy::to_reply(malformed_code)));
        std::rethrow_exception(malformed);
    }

    if (request.cmd == pace::proxy::command::udp_associate && options.udp)
    {
        co_await serve_udp_associate(inbound, std::move(control), std::move(user), request.target, handshake);
        co_return;
    }
    if (request.cmd != pace::proxy::command::connect)
    {
        co_await pace::with_deadline(handshake, refuse(control, reply::command_unsupported));
        co_return;
    }

    // Success before the handler connects, as sing-box does (see socks.hpp).
    const auto local = control.local_endpoint();
    co_await pace::with_deadline(
        handshake,
        pace::write(
            control,
            wire::encode_reply(reply::success, {.host = detail::unmap_ipv4(local.address), .port = local.port})
        )
    );
    session_meta meta{
        .id = next_session_id(),
        .inbound_tag = options.tag,
        .inbound_type = std::string(inbound.type),
        .transport = network::tcp,
        .source = to_target(control.remote_endpoint()),
        .destination = {.host = std::move(request.target.host), .port = request.target.port},
        .user = std::move(user),
    };
    co_await inbound.handler.handle_stream(std::move(meta), make_stream(std::move(control)));
}

// ---- SOCKS4/4a -----------------------------------------------------------------------------------------------

constexpr std::byte socks4_granted{0x5a};
constexpr std::byte socks4_rejected{0x5b};

/// A NUL-terminated field of at most 255 bytes, read byte by byte so nothing after it is consumed.
pace::task<std::string> read_socks4_string(pace::proxy::stream& control)
{
    std::string text;
    std::array<std::byte, 1> byte{};
    while (true)
    {
        co_await pace::read_exact(control, std::span<std::byte>(byte));
        if (byte[0] == std::byte{0})
        {
            co_return text;
        }
        if (text.size() == 255)
        {
            throw std::system_error(std::make_error_code(std::errc::message_size), "SOCKS4 field too long");
        }
        text.push_back(static_cast<char>(byte[0]));
    }
}

pace::task<void> socks4_reply(pace::proxy::stream& control, std::byte status)
{
    // VN 0, status, then DSTPORT and DSTIP, which clients ignore for CONNECT.
    std::vector<std::byte> reply(8, std::byte{0});
    reply[1] = status;
    co_await pace::write(control, std::move(reply));
}

pace::task<void> serve_socks4(
    const detail::inbound_context& inbound,
    pace::proxy::stream control,
    pace::deadline handshake
)
{
    std::array<std::byte, 8> head{};
    co_await pace::with_deadline(handshake, pace::read_exact(control, std::span<std::byte>(head)));
    co_await pace::with_deadline(handshake, read_socks4_string(control)); // the user ID, not authentication
    const auto port =
        static_cast<std::uint16_t>((std::to_integer<unsigned>(head[2]) << 8) | std::to_integer<unsigned>(head[3]));
    std::array<unsigned, 4> ip{};
    for (std::size_t i = 0; i < 4; ++i)
    {
        ip[i] = std::to_integer<unsigned>(head[4 + i]);
    }
    std::string host;
    if (ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] != 0)
    {
        host = co_await pace::with_deadline(handshake, read_socks4_string(control)); // SOCKS4a: a name follows
    }
    else
    {
        host = std::format("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]);
    }
    const bool connect = head[1] == std::byte{1};
    if (!connect || !inbound.options.users.empty() || host.empty() || port == 0)
    {
        co_await pace::with_deadline(handshake, socks4_reply(control, socks4_rejected));
        log::debug(
            "{}: SOCKS4 request refused ({})",
            inbound.options.tag,
            !connect ? "not CONNECT" : (!inbound.options.users.empty() ? "users configured" : "bad destination")
        );
        co_return;
    }
    co_await pace::with_deadline(handshake, socks4_reply(control, socks4_granted));
    session_meta meta{
        .id = next_session_id(),
        .inbound_tag = inbound.options.tag,
        .inbound_type = std::string(inbound.type),
        .transport = network::tcp,
        .source = to_target(control.remote_endpoint()),
        .destination = {.host = std::move(host), .port = port},
    };
    co_await inbound.handler.handle_stream(std::move(meta), make_stream(std::move(control)));
}
} // namespace

namespace detail
{
pace::task<void> serve_socks(
    const inbound_context& inbound,
    pace::tcp::stream client,
    std::byte version,
    pace::deadline handshake
)
{
    const std::array<std::byte, 1> replay{version};
    pace::proxy::stream control(std::move(client), replay);
    if (version == std::byte{5})
    {
        co_await serve_socks5(inbound, std::move(control), handshake);
    }
    else if (version == std::byte{4})
    {
        co_await serve_socks4(inbound, std::move(control), handshake);
    }
    else
    {
        log::debug("{}: not SOCKS (first byte {:#04x})", inbound.options.tag, std::to_integer<unsigned>(version));
    }
}
} // namespace detail

socks_inbound::socks_inbound(pace::io_context& io, proxy_inbound_options options, session_handler& handler)
    : proxy_inbound(io, std::move(options), handler, "socks")
{
}

pace::task<void> socks_inbound::serve(pace::tcp::stream client, pace::deadline handshake)
{
    std::array<std::byte, 1> version{};
    co_await pace::with_deadline(handshake, pace::read_exact(client, std::span<std::byte>(version)));
    const detail::inbound_context inbound{options(), handler(), type()};
    co_await detail::serve_socks(inbound, std::move(client), version[0], handshake);
}
} // namespace tau::edge
