#include <pace/net/stream_io.hpp>
#include <pace/proxy/server.hpp>
#include <pace/runtime/operation.hpp>

#include <array>
#include <deque>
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
#include <edge/core/prefixed_stream.hpp>
#include <edge/core/stream.hpp>
#include <tau/transfer/connection.hpp>

namespace tau::edge
{
namespace
{
using pace::proxy::reply;

target to_target(const pace::tcp::endpoint& endpoint)
{
    return {.host = detail::unmap_ipv4(endpoint.address), .port = endpoint.port};
}

pace::task<pace::proxy::server_request> accept_socks5(
    const proxy_inbound_options& options,
    pace::tcp::stream client,
    std::span<const std::byte> replay
)
{
    pace::proxy::handshake_options limits;
    limits.negotiation_timeout = options.handshake_timeout;
    limits.authentication_timeout = options.handshake_timeout;
    limits.request_timeout = options.handshake_timeout;
    if (options.users.empty())
    {
        return pace::proxy::accept_request(
            std::move(client),
            replay,
            pace::proxy::authentication{pace::proxy::no_auth{}},
            limits
        );
    }
    pace::proxy::authentication policy{pace::proxy::password_method{
        .verify = [users = &options.users](const pace::proxy::password_request& request)
        { return detail::check_user(*users, request.login.username, request.login.password); },
    }};
    return pace::proxy::accept_request(std::move(client), replay, std::move(policy), limits);
}

class socks_datagram final : public datagram_session
{
public:
    explicit socks_datagram(pace::proxy::server_udp_association relay)
        : relay_(std::move(relay))
    {
    }

    pace::task<received> receive(std::span<std::byte> buffer) override
    {
        auto packet = co_await relay_.receive_from(buffer);
        co_return received{packet.size, {std::move(packet.sender.host), packet.sender.port}};
    }

    pace::task<void> send(const target& peer, std::span<const std::byte> payload) override
    {
        try
        {
            co_await relay_.send_to(payload, {peer.host, peer.port});
        }
        catch (const std::system_error& error)
        {
            if (detail::is_cancellation(error.code()))
            {
                throw;
            }
            log::debug("socks: UDP reply to the client dropped: {}", error.what());
        }
    }

    void close() noexcept override
    {
        relay_.close();
    }

    [[nodiscard]] pace::io_context& context() const noexcept override
    {
        return relay_.context();
    }

private:
    pace::proxy::server_udp_association relay_;
};

pace::task<void> serve_udp_associate(
    const detail::inbound_context& inbound,
    pace::proxy::server_request& request,
    pace::deadline handshake
)
{
    // Only the TCP peer may send datagrams. Honor a declared port, never resolve or trust
    // a different address supplied in the command.
    request.target.host = request.source.address;
    pace::proxy::udp_relay_options options;
    options.reassemble = false;
    options.setup_timeout = detail::remaining(handshake);
    auto relay = co_await pace::with_deadline(handshake, pace::proxy::server_udp_association::open(request, options));
    auto first = co_await relay.receive();
    if (!relay.accept_client(first.source))
    {
        co_return;
    }
    session_meta meta{
        .id = next_session_id(),
        .inbound_tag = inbound.options.tag,
        .inbound_type = std::string(inbound.type),
        .transport = network::udp,
        .source = {detail::unmap_ipv4(first.source.address), first.source.port},
        .destination = {std::move(first.target.host), first.target.port},
        .user = std::move(request.user),
        .connection_id = transfer::next_connection_id(),
    };
    std::deque<prefixed_datagram_session::datagram> prefix;
    prefix.push_back({meta.destination, std::move(first.data)});
    auto session = std::make_unique<prefixed_datagram_session>(
        std::move(prefix),
        std::make_unique<socks_datagram>(std::move(relay))
    );
    co_await inbound.handler.handle_datagram(std::move(meta), std::move(session));
}

pace::task<void> serve_socks5(
    const detail::inbound_context& inbound,
    pace::tcp::stream client,
    std::span<const std::byte> replay,
    pace::deadline handshake
)
{
    const auto& options = inbound.options;
    auto request = co_await pace::with_deadline(handshake, accept_socks5(options, std::move(client), replay));
    if (request.cmd == pace::proxy::command::udp_associate && options.udp)
    {
        co_await serve_udp_associate(inbound, request, handshake);
        co_return;
    }
    if (request.cmd != pace::proxy::command::connect)
    {
        co_await pace::with_deadline(handshake, pace::proxy::send_reply(request.control, reply::command_unsupported));
        co_return;
    }
    // Reply before routing so the node can sniff the first payload bytes.
    const auto local = request.control.local_endpoint();
    co_await pace::with_deadline(
        handshake,
        pace::proxy::send_reply(request.control, reply::success, {detail::unmap_ipv4(local.address), local.port})
    );
    session_meta meta{
        .id = next_session_id(),
        .inbound_tag = options.tag,
        .inbound_type = std::string(inbound.type),
        .transport = network::tcp,
        .source = to_target(request.source),
        .destination = {std::move(request.target.host), request.target.port},
        .user = std::move(request.user),
        .connection_id = transfer::next_connection_id(),
    };
    co_await inbound.handler.handle_stream(std::move(meta), make_stream(std::move(request.control)));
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
    meta.connection_id = transfer::next_connection_id();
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
    if (version == std::byte{5})
    {
        co_await serve_socks5(inbound, std::move(client), replay, handshake);
    }
    else if (version == std::byte{4})
    {
        co_await serve_socks4(inbound, pace::proxy::stream(std::move(client), replay), handshake);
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
