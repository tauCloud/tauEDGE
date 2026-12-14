#include <pace/crypto/primitives.hpp>
#include <pace/http3.hpp>
#include <pace/runtime.hpp>
#include "detour.hpp"
#include "session.hpp"

#include <algorithm>
#include <stdexcept>
#include <system_error>

#include <tau/proxy/hysteria2/client.hpp>
#include <tau/proxy/hysteria2/protocol.hpp>

namespace tau::proxy::hysteria2
{
namespace
{
[[noreturn]] void fail(std::errc code, const std::string& what)
{
    throw std::system_error(std::make_error_code(code), what);
}

// One authenticated connection and the background work tied to it.
struct client_connection
{
    std::shared_ptr<detail::connection_state> state;
    handshake_info info;
    pace::cancellation_source hopping;

    ~client_connection()
    {
        hopping.request_cancellation();
    }
};

pace::task<void> receive_datagrams(std::shared_ptr<detail::connection_state> state)
{
    try
    {
        for (;;)
        {
            auto datagram = co_await state->transport().receive_datagram();
            (void)state->deliver(std::move(datagram), false);
        }
    }
    catch (...) // NOLINT(bugprone-empty-catch): the connection ended; its sessions end with it below
    {
    }
    state->close_sessions();
}
} // namespace

struct client::impl : std::enable_shared_from_this<impl>
{
    impl(pace::io_context& context, client_options settings, std::optional<datagram_transport> via = std::nullopt)
        : io(context)
        , options(std::move(settings))
        , detour(std::move(via))
    {
        if (detour)
        {
            if (!detour->open)
            {
                throw std::invalid_argument("Hysteria 2 detour without an open function");
            }
            if (!options.hop_ports.empty())
            {
                throw std::invalid_argument("Hysteria 2 port hopping needs the client's own UDP sockets");
            }
            if (detour->server.port == 0)
            {
                throw std::invalid_argument("Hysteria 2 server port must not be 0");
            }
            options.server.port = detour->server.port;
        }
        // A QUIC PING works even for TCP-only peers that cannot receive DATAGRAMs.
        if (options.keep_alive.count() > 0)
        {
            options.transport.keep_alive = options.keep_alive;
        }
        else
        {
            options.transport.keep_alive.reset();
        }
        tls.alpn = {"h3"};
        if (options.insecure)
        {
            tls.insecure_skip_verify = true;
        }
        else if (options.trust)
        {
            tls.trust = options.trust;
        }
        if (!options.obfs_password.empty())
        {
            transform = obfuscator(options.obfs_password);
        }
        if (!options.hop_ports.empty())
        {
            if (std::ranges::find(options.hop_ports, std::uint16_t{0}) != options.hop_ports.end())
            {
                throw std::invalid_argument("Hysteria 2 hop ports must not be 0");
            }
            if (options.hop_interval <= std::chrono::milliseconds::zero()
                || (options.hop_interval_max.count() != 0 && options.hop_interval_max < options.hop_interval))
            {
                throw std::invalid_argument("invalid Hysteria 2 hop interval");
            }
        }
        if (options.server.port == 0 && options.hop_ports.empty())
        {
            throw std::invalid_argument("Hysteria 2 server port must not be 0");
        }
    }

    [[nodiscard]] bool usable() const
    {
        return current && current->state->transport().is_open();
    }

    std::uint16_t pick_port() const
    {
        return options.hop_ports[detail::random_length(0, options.hop_ports.size())];
    }

    std::chrono::milliseconds pick_interval() const
    {
        if (options.hop_interval_max <= options.hop_interval)
        {
            return options.hop_interval;
        }
        const auto span = static_cast<std::size_t>((options.hop_interval_max - options.hop_interval).count());
        return options.hop_interval + std::chrono::milliseconds(detail::random_length(0, span + 1));
    }

    // The reference's pinSHA256 accepts any certificate in the chain. Check before sending credentials.
    void check_pin(const pace::quic::connection_base& connection) const
    {
        if (!options.pin_sha256)
        {
            return;
        }
        for (const auto& certificate : connection.peer_certificates())
        {
            const auto digest = pace::crypto::digest(pace::crypto::hash::sha256, certificate);
            if (std::ranges::equal(digest, *options.pin_sha256))
            {
                return;
            }
        }
        fail(std::errc::protocol_error, "no Hysteria 2 server certificate matches the pinned SHA-256");
    }

    pace::task<std::shared_ptr<client_connection>> dial()
    {
        if (detour)
        {
            // The QUIC peer address is nominal: every packet goes to detour->server through the session.
            pace::udp::endpoint peer;
            peer.port = detour->server.port;
            std::string name = options.server_name;
            if (detour->server.is_domain())
            {
                peer.address = "192.0.2.1";
                if (name.empty())
                {
                    name = std::get<std::string>(detour->server.host);
                }
            }
            else
            {
                peer.address = format_host(detour->server.host);
            }
            if (name.empty())
            {
                name = peer.address;
            }
            auto session = co_await detour->open();
            if (!session)
            {
                fail(std::errc::network_unreachable, "the Hysteria 2 detour opened no datagram session");
            }
            detail::detour_socket::offer({std::move(session), detour->server, peer});
            std::optional<detail::detour_connection> connection;
            try
            {
                connection.emplace(io, tls, transform, options.transport);
            }
            catch (...)
            {
                detail::detour_socket::withdraw();
                throw;
            }
            detail::detour_socket::withdraw();
            co_return co_await authenticate(std::move(*connection), std::move(peer), std::move(name));
        }
        auto peer = options.server;
        if (!options.hop_ports.empty())
        {
            peer.port = pick_port();
        }
        auto name = options.server_name.empty() ? peer.address : options.server_name;
        co_return co_await authenticate(
            quic_connection(io, tls, transform, options.transport),
            std::move(peer),
            std::move(name)
        );
    }

    template <class Connection>
    pace::task<std::shared_ptr<client_connection>> authenticate(
        Connection connection,
        pace::udp::endpoint peer,
        std::string name
    )
    {
        co_await connection.connect(peer, name);
        check_pin(connection);

        pace::http::request request;
        request.method = "POST";
        request.target = std::string(auth_path);
        request.headers.push_back({"hysteria-auth", options.auth, false});
        request.headers.push_back({"hysteria-cc-rx", std::to_string(options.down), false});
        request.headers.push_back(
            {"hysteria-padding", detail::random_padding(detail::random_length(256, 2048)), false}
        );
        // Borrow the typed transport so the negotiated bandwidth can select its controller after the exchange.
        auto exchange =
            co_await pace::http3::exchange_for_handoff(connection, std::string(auth_authority), std::move(request));
        auto& [response, handoff] = exchange;
        if (response.status != auth_ok_status || !handoff)
        {
            if (handoff)
            {
                connection.close(0x101);
            }
            fail(
                std::errc::permission_denied,
                "Hysteria 2 authentication failed (HTTP status " + std::to_string(response.status) + ")"
            );
        }
        handoff.reset(); // Release the borrow before moving the transport. HTTP/3's critical streams stay open.
        auto result = std::make_shared<client_connection>();
        result->info.udp_enabled = parse_bool(response.header(header_udp));
        if (const auto rx = parse_cc_rx(response.header(header_cc_rx)))
        {
            // actual tx = min(server rx, client tx); a server without a limit leaves the client's own.
            auto tx = *rx;
            if (tx == 0 || tx > options.up)
            {
                tx = options.up;
            }
            if (tx > 0)
            {
                connection.congestion().template use<brutal>(tx, !options.disable_loss_compensation);
            }
            result->info.tx = tx;
        }
        // "auto": the server asks for bandwidth detection, so BBR stays.
        result->state = std::make_shared<detail::connection_state>(std::move(connection), std::string());
        ++opened;
        if (result->info.udp_enabled)
        {
            io.spawn(receive_datagrams(result->state));
        }
        if (!options.hop_ports.empty())
        {
            io.spawn(hop(shared_from_this(), result->state, result->hopping.token()));
        }
        co_return result;
    }

    // Port hops of one connection, until it closes or is replaced.
    static pace::task<void> hop(
        std::shared_ptr<impl> self,
        std::weak_ptr<detail::connection_state> weak,
        pace::cancellation_token token
    )
    {
        try
        {
            co_await pace::with_cancellation(token, self->hop_loop(std::move(weak)));
        }
        catch (...) // NOLINT(bugprone-empty-catch): cancelled with its connection
        {
        }
    }

    pace::task<void> hop_loop(std::weak_ptr<detail::connection_state> weak)
    {
        for (;;)
        {
            co_await pace::sleep_for(pick_interval());
            auto state = weak.lock();
            if (!state || !state->transport().is_open())
            {
                co_return;
            }
            auto& transport = state->transport();
            // A peer following the most recent source port can still be replying to an older socket.
            // Repeatedly switching faster than the RTT then strands both replies and retransmissions.
            // Give outstanding packets time to drain. Keep hopping even under load or on a silent path.
            using namespace std::chrono_literals;
            constexpr auto step = 50ms;
            for (auto waited = 0ms; waited < 500ms && transport.statistics().bytes_in_flight != 0; waited += step)
            {
                co_await pace::sleep_for(step);
                if (!transport.is_open())
                {
                    co_return;
                }
            }
            auto local = transport.local_endpoint();
            local.port = 0;
            auto remote = transport.remote_endpoint();
            remote.port = pick_port();
            try
            {
                // quic-go peers may ignore PATH_CHALLENGE. Keep receiving on the previous socket for one interval.
                co_await transport.switch_route(std::move(local), std::move(remote), options.hop_interval);
            }
            catch (const std::system_error& error)
            {
                if (error.code() == std::errc::operation_canceled)
                {
                    throw;
                }
                // A failed switch leaves the current socket usable. Retry at the next interval.
            }
        }
    }

    pace::task<std::shared_ptr<client_connection>> connection()
    {
        for (;;)
        {
            if (closed)
            {
                fail(std::errc::operation_canceled, "Hysteria 2 client closed");
            }
            if (usable())
            {
                co_return current;
            }
            if (!connecting)
            {
                break;
            }
            // Another task is connecting: wait for its outcome, then look again.
            pace::channel<bool> done(io, 1);
            waiters.push_back(done);
            (void)co_await done.receive();
        }
        connecting = true;
        if (current)
        {
            current->state->close_sessions();
            current.reset();
        }
        std::exception_ptr failure;
        try
        {
            current = co_await dial();
        }
        catch (...)
        {
            failure = std::current_exception();
        }
        connecting = false;
        for (auto& waiter : std::exchange(waiters, {}))
        {
            (void)waiter.try_send(true);
        }
        if (failure)
        {
            std::rethrow_exception(failure);
        }
        if (closed)
        {
            current->state->transport().close(0x100);
            current.reset();
            fail(std::errc::operation_canceled, "Hysteria 2 client closed");
        }
        co_return current;
    }

    void close() noexcept
    {
        closed = true;
        if (current)
        {
            current->hopping.request_cancellation();
            current->state->close_sessions();
            current->state->transport().close(0x100);
            current.reset();
        }
        for (auto& waiter : std::exchange(waiters, {}))
        {
            waiter.close();
        }
    }

    pace::io_context& io;
    client_options options;
    pace::tls::config tls;
    obfuscator transform;
    std::shared_ptr<client_connection> current;
    bool connecting = false;
    bool closed = false;
    std::vector<pace::channel<bool>> waiters;
    std::size_t opened = 0;
    std::optional<datagram_transport> detour;
};

client::client(pace::io_context& io, client_options options)
    : impl_(std::make_shared<impl>(io, std::move(options)))
{
}

client::client(pace::io_context& io, client_options options, datagram_transport transport)
    : impl_(std::make_shared<impl>(io, std::move(options), std::move(transport)))
{
}

client::~client()
{
    impl_->close();
}

pace::task<handshake_info> client::handshake()
{
    auto self = impl_;
    auto connection = co_await self->connection();
    co_return connection->info;
}

pace::task<std::unique_ptr<stream>> client::connect(destination target)
{
    auto self = impl_;
    auto connection = co_await self->connection();
    auto state = connection->state;
    auto quic = co_await state->transport().open_stream();
    std::vector<std::byte> request;
    encode_tcp_request(request, format_address(target), detail::random_length(64, 512));
    co_await quic.write_all(request);
    auto result = std::make_unique<detail::client_stream>(state, std::move(quic), std::vector<std::byte>{}, false);
    if (!self->options.fast_open)
    {
        co_await result->read_response();
    }
    co_return result;
}

pace::task<std::unique_ptr<datagram_session>> client::open_datagram()
{
    auto self = impl_;
    auto connection = co_await self->connection();
    if (!connection->info.udp_enabled)
    {
        fail(std::errc::operation_not_supported, "the Hysteria 2 server does not allow UDP");
    }
    auto& state = connection->state;
    const auto id = state->next_session_id++;
    co_return std::make_unique<detail::udp_session>(state, state->add_session(id));
}

void client::close() noexcept
{
    impl_->close();
}

pace::io_context& client::context() const noexcept
{
    return impl_->io;
}

std::optional<handshake_info> client::info() const
{
    if (!impl_->usable())
    {
        return std::nullopt;
    }
    return impl_->current->info;
}

std::optional<pace::quic::transport_statistics> client::statistics() const
{
    if (!impl_->usable())
    {
        return std::nullopt;
    }
    return impl_->current->state->transport().statistics();
}

std::optional<pace::udp::endpoint> client::remote_endpoint() const
{
    if (!impl_->usable())
    {
        return std::nullopt;
    }
    return impl_->current->state->transport().remote_endpoint();
}

std::optional<pace::udp::endpoint> client::local_endpoint() const
{
    if (!impl_->usable())
    {
        return std::nullopt;
    }
    return impl_->current->state->transport().local_endpoint();
}

std::size_t client::connections() const noexcept
{
    return impl_->opened;
}
} // namespace tau::proxy::hysteria2
