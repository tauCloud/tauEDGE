#include <pace/proxy/client.hpp>
#include <pace/runtime/operation.hpp>

#include <format>
#include <stdexcept>
#include <system_error>
#include <utility>

#include <edge/core/detail/session_text.hpp>
#include <edge/core/detail/socks_datagram.hpp>
#include <edge/core/outbound/direct.hpp>
#include <edge/core/outbound/proxy_io.hpp>
#include <edge/core/outbound/socks.hpp>

// The SOCKS5 handshake and UDP association run over the selected detour using PACE wire codecs.

namespace tau::edge
{
namespace
{
using pace::proxy::address;
using pace::proxy::command;

/// Keep the routed transport and the outer deadline across every handshake phase.
pace::task<pace::proxy::connection> establish(
    outbound& detour,
    session_meta hop,
    command cmd,
    pace::proxy::address destination,
    const socks_options& options
)
{
    pace::any_stream transport(detail::owned_stream(co_await detour.connect(hop)));
    pace::proxy::handshake_options limits;
    limits.negotiation_timeout = options.connect_timeout;
    limits.authentication_timeout = options.connect_timeout;
    limits.request_timeout = options.connect_timeout;
    if (options.username.empty())
    {
        co_return co_await pace::proxy::open(
            std::move(transport),
            cmd,
            std::move(destination),
            pace::proxy::authentication{pace::proxy::no_auth{}},
            limits
        );
    }
    // Also offer no-auth for servers which do not require a login.
    pace::proxy::authentication auth{
        pace::proxy::no_auth{},
        pace::proxy::password_method{.login = {options.username, options.password}}
    };
    co_return co_await pace::proxy::open(std::move(transport), cmd, std::move(destination), std::move(auth), limits);
}

// Adapt the selected outbound without letting PACE open a second socket or resolve a name off-route.
struct relay_path
{
    std::unique_ptr<datagram_session> path;

    pace::task<std::size_t> send_to(std::span<const std::byte> bytes, address peer)
    {
        co_await path->send({std::move(peer.host), peer.port}, bytes);
        co_return bytes.size();
    }

    pace::task<pace::received_datagram<address>> receive_from(std::span<std::byte> buffer)
    {
        auto packet = co_await path->receive(buffer);
        if (const auto* verified = path->verified_peer())
        {
            packet.peer = *verified;
        }
        co_return pace::received_datagram<address>{packet.size, {std::move(packet.peer.host), packet.peer.port}};
    }

    void close() noexcept
    {
        path->close();
    }

    [[nodiscard]] pace::io_context& context() const noexcept
    {
        return path->context();
    }
};

pace::task<std::unique_ptr<datagram_session>> associate(
    outbound& detour,
    session_meta session,
    const socks_options& options
)
{
    // The client's UDP endpoint is not known before the detour sends from it: declare 0.0.0.0:0, which lets the
    // server accept the datagrams from the TCP connection's address (RFC 1928 §7).
    auto control = co_await establish(
        detour,
        detail::hop_session(session, options.server, network::tcp),
        command::udp_associate,
        {"0.0.0.0", 0},
        options
    );
    auto& relay = control.bound;
    if (detail::is_unspecified_host(relay.host))
    {
        // A server bound to the wildcard address answers with it: its relay is on the address we reached it at.
        relay.host = options.server.host;
    }
    if (relay.port == 0)
    {
        throw std::system_error(
            std::make_error_code(std::errc::protocol_error),
            "SOCKS5 server answered UDP ASSOCIATE with port 0"
        );
    }
    relay.host = detail::unmap_ipv4(std::move(relay.host));
    auto hop = detail::hop_session(session, {relay.host, relay.port}, network::udp);
    hop.fixed_destination = true;
    auto path = co_await detour.open_datagram(hop);
    using association = pace::proxy::udp_association;
    using session_type = detail::socks_datagram<association>;
    if (detail::is_numeric_host(relay.host))
    {
        co_return std::make_unique<session_type>(co_await association::attach(
            std::move(control),
            pace::any_datagram_transport<address>(relay_path{std::move(path)})
        ));
    }
    // A detached resolver could select a different target. Only a path which pins and checks
    // the actual remote endpoint may translate a reply back to the logical name.
    if (!path->verified_peer() || *path->verified_peer() != hop.destination)
    {
        path->close();
        control.transport.close();
        throw std::system_error(
            std::make_error_code(std::errc::operation_not_supported),
            "SOCKS5 named UDP relay requires a sender-verifying detour"
        );
    }
    pace::proxy::udp_relay_route route{.relay = relay, .path_verifies_name = true};
    co_return std::make_unique<session_type>(co_await association::attach(
        std::move(control),
        pace::any_datagram_transport<address>(relay_path{std::move(path)}),
        std::move(route)
    ));
}

void check_network(const socks_options& options, network wanted, std::string_view tag)
{
    if (options.only && *options.only != wanted)
    {
        throw std::system_error(
            std::make_error_code(std::errc::operation_not_supported),
            std::format("socks outbound \"{}\" carries {} only", tag, detail::network_name(*options.only))
        );
    }
}
} // namespace

socks_outbound::socks_outbound(std::string tag, socks_options options, outbound* detour)
    : tag_(std::move(tag))
    , options_(std::move(options))
    , detour_(detour)
{
    if (tag_.empty())
    {
        throw std::invalid_argument("socks outbound: empty tag");
    }
    if (options_.server.host.empty() || options_.server.port == 0)
    {
        throw std::invalid_argument("socks outbound: server address and port are required");
    }
    if (options_.username.size() > 255 || options_.password.size() > 255)
    {
        throw std::invalid_argument("socks outbound: username and password are at most 255 bytes");
    }
    if (options_.username.empty() != options_.password.empty())
    {
        throw std::invalid_argument("socks outbound: username and password go together (RFC 1929 needs both)");
    }
    if (options_.connect_timeout <= std::chrono::milliseconds::zero())
    {
        throw std::invalid_argument("socks outbound: connect_timeout must be positive");
    }
    if (!detour_)
    {
        own_detour_ = std::make_unique<direct_outbound>(tag_ + "/direct");
        detour_ = own_detour_.get();
    }
}

socks_outbound::~socks_outbound() = default;

std::string_view socks_outbound::tag() const noexcept
{
    return tag_;
}

pace::task<std::unique_ptr<stream>> socks_outbound::connect(const session_meta& session)
{
    check_network(options_, network::tcp, tag_);
    if (session.destination.host.empty() || session.destination.port == 0)
    {
        throw std::system_error(std::make_error_code(std::errc::invalid_argument), "socks: no TCP destination");
    }
    auto control = co_await pace::with_deadline(
        pace::deadline::after(options_.connect_timeout),
        establish(
            *detour_,
            detail::hop_session(session, options_.server, network::tcp),
            command::connect,
            {session.destination.host, session.destination.port},
            options_
        )
    );
    co_return make_stream(std::move(control.transport));
}

pace::task<std::unique_ptr<datagram_session>> socks_outbound::open_datagram(const session_meta& session)
{
    check_network(options_, network::udp, tag_);
    co_return co_await pace::with_deadline(
        pace::deadline::after(options_.connect_timeout),
        associate(*detour_, session, options_)
    );
}
} // namespace tau::edge
