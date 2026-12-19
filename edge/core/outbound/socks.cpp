#include <pace/proxy/client.hpp>
#include <pace/runtime/operation.hpp>

#include <algorithm>
#include <array>
#include <format>
#include <optional>
#include <stdexcept>
#include <system_error>
#include <utility>
#include <vector>

#include <edge/core/detail/session_text.hpp>
#include <edge/core/log.hpp>
#include <edge/core/outbound/direct.hpp>
#include <edge/core/outbound/proxy_io.hpp>
#include <edge/core/outbound/socks.hpp>

// The SOCKS5 handshake and UDP association run over the selected detour using PACE wire codecs.

namespace tau::edge
{
namespace
{
namespace wire = pace::proxy::socks5::wire;
using pace::proxy::command;

/// The largest SOCKS5 UDP packet: a 65,535-byte UDP payload.
constexpr std::size_t max_packet = 65535;

[[noreturn]] void throw_canceled()
{
    throw std::system_error(std::make_error_code(std::errc::operation_canceled));
}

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

/// What a UDP association's session and its control watcher share.
struct association
{
    association(std::unique_ptr<stream> control_stream, std::unique_ptr<datagram_session> datagram_path, target relay)
        : control(std::move(control_stream))
        , path(std::move(datagram_path))
        , relay_address(std::move(relay))
        , relay_numeric(detail::is_numeric_host(relay_address.host))
    {
    }

    void close() noexcept
    {
        if (std::exchange(closed, true))
        {
            return;
        }
        control->close();
        path->close();
    }

    /// Whether a datagram the path received came from the relay: anybody else could inject packets otherwise. A
    /// relay given by name (the server's name) is checked by port only.
    [[nodiscard]] bool from_relay(const target& peer) const
    {
        return peer.port == relay_address.port && (!relay_numeric || detail::same_host(peer.host, relay_address.host));
    }

    std::unique_ptr<stream> control;
    std::unique_ptr<datagram_session> path;
    target relay_address;
    bool relay_numeric;
    bool closed = false;
    wire::reassembler fragments;
    std::vector<std::byte> buffer = std::vector<std::byte>(max_packet);
};

/// The association lives as long as its TCP connection (RFC 1928 §7): the server closing it ends the session.
pace::task<void> watch_control(std::shared_ptr<association> state)
{
    try
    {
        std::array<std::byte, 256> discard{};
        while (co_await state->control->read_some(discard) != 0)
        {
        }
    }
    catch (...)
    {
        // A reset or our own close(): either way the association is over.
    }
    if (!state->closed)
    {
        log::debug("socks: the server closed a UDP association");
    }
    state->close();
}

class socks_datagram final : public datagram_session
{
public:
    explicit socks_datagram(std::shared_ptr<association> state)
        : state_(std::move(state))
    {
        state_->path->context().spawn(watch_control(state_));
    }

    ~socks_datagram() override
    {
        state_->close();
    }

    socks_datagram(const socks_datagram&) = delete;
    socks_datagram& operator=(const socks_datagram&) = delete;

    pace::task<received> receive(std::span<std::byte> buffer) override
    {
        const auto state = state_;
        while (true)
        {
            if (state->closed)
            {
                throw_canceled();
            }
            auto packet = co_await state->path->receive(state->buffer);
            if (state->closed)
            {
                throw_canceled();
            }
            if (!state->from_relay(packet.peer))
            {
                continue;
            }
            std::optional<pace::proxy::datagram> whole;
            try
            {
                const auto fragment = wire::decode_udp(std::span<const std::byte>(state->buffer).first(packet.size));
                whole = state->fragments.push(fragment);
            }
            catch (const std::exception& error)
            {
                log::debug("socks: malformed UDP packet from the relay dropped: {}", error.what());
                continue;
            }
            if (!whole)
            {
                continue; // a fragment of a datagram still incomplete
            }
            const auto count = std::min(buffer.size(), whole->data.size());
            std::copy_n(whole->data.begin(), count, buffer.begin());
            co_return received{.size = count, .peer = {std::move(whole->target.host), whole->target.port}};
        }
    }

    pace::task<void> send(const target& peer, std::span<const std::byte> payload) override
    {
        const auto state = state_;
        if (state->closed)
        {
            throw_canceled();
        }
        std::vector<std::vector<std::byte>> packets;
        try
        {
            packets = wire::encode_udp({peer.host, peer.port}, payload);
        }
        catch (const std::exception& error)
        {
            // Too large for one SOCKS5 packet, or a name longer than 255 bytes: dropped, as UDP would.
            log::debug("socks: UDP datagram to {} dropped: {}", detail::format_target(peer), error.what());
            co_return;
        }
        for (const auto& packet : packets)
        {
            co_await state->path->send(state->relay_address, packet);
        }
        if (state->closed)
        {
            throw_canceled();
        }
    }

    void close() noexcept override
    {
        state_->close();
    }

    [[nodiscard]] pace::io_context& context() const noexcept override
    {
        return state_->path->context();
    }

private:
    std::shared_ptr<association> state_;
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
    target relay{std::move(control.bound.host), control.bound.port};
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
    auto path = co_await detour.open_datagram(detail::hop_session(session, relay, network::udp));
    co_return std::make_unique<socks_datagram>(
        std::make_shared<association>(make_stream(std::move(control.transport)), std::move(path), std::move(relay))
    );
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
