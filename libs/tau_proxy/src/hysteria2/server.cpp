#include <pace/crypto/certificates.hpp>
#include <pace/crypto/primitives.hpp>
#include <pace/http3.hpp>
#include <pace/net/buffer.hpp>
#include <pace/runtime.hpp>
#include <pace/runtime/ascii.hpp>
#include "session.hpp"

#include <stdexcept>
#include <string>
#include <system_error>

#include <tau/proxy/hysteria2/protocol.hpp>
#include <tau/proxy/hysteria2/server.hpp>

namespace tau::proxy::hysteria2
{
namespace
{
// A failed connection or handler must not end its siblings.
pace::task<void> guarded(pace::task<void> work)
{
    try
    {
        co_await std::move(work);
    }
    catch (...) // NOLINT(bugprone-empty-catch): one peer's failure is that peer's business
    {
    }
}
} // namespace

pace::quic::transport_options server_options::default_transport()
{
    pace::quic::transport_options options;
    // A stream may fill a larger bandwidth-delay product, but all buffered
    // unacknowledged sends still share the 4 MiB connection budget.
    options.initial_max_stream_data = 1024 * 1024;
    options.request_ack_frequency = true;
    options.max_datagram_frame_size = 1200;
    // The official client may omit this parameter with Chrome emulation disabled. UDP is only
    // dispatched after Hysteria authentication. Explicit peer limits, including zero, still win.
    options.assume_peer_max_datagram_frame_size = 1200;
    return options;
}

struct server::impl : std::enable_shared_from_this<impl>
{
    impl(server_options settings, server_handler& handler_)
        : options(std::move(settings))
        , handler(handler_)
    {
        if (options.website && (!options.obfs_password.empty() || options.masquerade))
        {
            throw std::invalid_argument("shared HTTP/3 requires plain QUIC without a second web handler");
        }
        if (options.credentials)
        {
            tls.identity = options.credentials;
        }
        else
        {
            if (options.certificate_pem.empty() || options.private_key_pem.empty())
            {
                throw std::invalid_argument("Hysteria 2 server needs a certificate and a private key");
            }
            const auto& key = options.private_key_pem;
            tls.identity = std::make_shared<const pace::crypto::credentials>(
                pace::crypto::certificates_from_pem(options.certificate_pem),
                std::as_bytes(std::span(key.data(), key.size()))
            );
        }
        tls.alpn = {"h3"};
        if (!options.obfs_password.empty())
        {
            transform = obfuscator(options.obfs_password);
        }
    }

    // The user an Hysteria-Auth value names, or nullptr.
    [[nodiscard]] const user* authenticate(std::string_view auth) const noexcept
    {
        for (const auto& entry : options.users)
        {
            if (pace::crypto::constant_time_equal(pace::as_bytes(auth), pace::as_bytes(entry.password)))
            {
                return &entry;
            }
        }
        const auto colon = auth.find(':');
        if (colon == std::string_view::npos)
        {
            return nullptr;
        }
        const auto name = auth.substr(0, colon);
        const auto password = auth.substr(colon + 1);
        for (const auto& entry : options.users)
        {
            if (pace::ascii::iequals(name, entry.name)
                && pace::crypto::constant_time_equal(pace::as_bytes(password), pace::as_bytes(entry.password)))
            {
                return &entry;
            }
        }
        return nullptr;
    }

    struct authentication
    {
        bool ok = false;
        std::string user;
    };

    pace::http::response accept(
        const pace::http::request& request,
        const user& account,
        authentication& result,
        congestion_controller& congestion
    ) const
    {
        if (!options.ignore_client_bandwidth)
        {
            // actual tx = min(client rx, server max tx); 0 (unknown) uses the configured fallback.
            auto tx = parse_cc_rx(request.header(header_cc_rx)).value_or(0);
            if (options.up > 0 && tx > options.up)
            {
                tx = options.up;
            }
            if (tx > 0)
            {
                congestion.use<brutal>(tx, !options.disable_loss_compensation);
            }
            else if (options.use_cubic)
            {
                congestion.use<pace::quic::cc::cubic>();
            }
        }
        pace::http::response response;
        response.status = auth_ok_status;
        response.content_type.clear();
        response.headers.push_back({"hysteria-udp", options.disable_udp ? "false" : "true", false});
        response.headers.push_back(
            {"hysteria-cc-rx", options.ignore_client_bandwidth ? "auto" : std::to_string(options.down), false}
        );
        response.headers.push_back(
            {"hysteria-padding", detail::random_padding(detail::random_length(256, 2048)), false}
        );
        result.user = account.name;
        result.ok = true;
        response.handoff = true;
        return response;
    }

    [[nodiscard]] static bool is_auth_request(const pace::http::request& request) noexcept
    {
        const auto path = std::string_view(request.target).substr(0, request.target.find('?'));
        return request.method == "POST" && request.header("host") == auth_authority && path == auth_path;
    }

    pace::task<pace::http::response> masquerade(pace::http::request request) const
    {
        if (options.masquerade)
        {
            co_return co_await options.masquerade(std::move(request));
        }
        // What Go's http.NotFound answers.
        auto response = pace::http::text("404 page not found\n", 404);
        response.headers.push_back({"x-content-type-options", "nosniff", false});
        co_return response;
    }

    pace::task<void> handle_stream(std::shared_ptr<detail::connection_state> state, pace::quic::stream stream)
    {
        std::vector<std::byte> rest;
        std::optional<tcp_request> request;
        try
        {
            request = co_await detail::read_tcp_request(stream, rest);
        }
        catch (const std::system_error&)
        {
        }
        if (!request)
        {
            stream.close();
            co_return;
        }
        auto target = parse_address(request->address);
        if (!target)
        {
            std::vector<std::byte> refusal;
            encode_tcp_response(refusal, false, "invalid address", detail::random_length(128, 1024));
            co_await stream.write_all(refusal);
            stream.finish_write();
            co_return;
        }
        auto wrapped = std::make_unique<detail::server_stream>(state, std::move(stream), std::move(rest));
        co_await handler.handle_stream_from(std::move(wrapped), std::move(*target), state->user(), state->from());
    }

    pace::task<void> receive_datagrams(std::shared_ptr<detail::connection_state> state, pace::task_group& group)
    {
        const auto token = group.token();
        for (;;)
        {
            auto datagram = co_await state->transport().receive_datagram();
            auto created = state->deliver(std::move(datagram), true);
            if (created && !token.cancelled())
            {
                auto session = std::make_unique<detail::udp_session>(state, std::move(created));
                (void)group.spawn(
                    guarded(handler.handle_datagram_from(std::move(session), state->user(), state->from()))
                );
            }
        }
    }

    pace::task<void> expire_sessions(std::shared_ptr<detail::connection_state> state)
    {
        for (;;)
        {
            co_await pace::sleep_for(std::chrono::seconds(1));
            state->expire_sessions(options.udp_idle_timeout);
        }
    }

    template <class Connection>
    pace::task<void> serve_connection(Connection connection)
    {
        auto self = shared_from_this();
        connection_info from;
        try
        {
            const auto peer = connection.remote_endpoint();
            from = connection_info::from(peer.address, peer.port);
        }
        catch (const std::system_error&) // NOLINT(bugprone-empty-catch): the source stays unknown
        {
        }
        from.connection_id = transfer::next_connection_id();
        authentication result;
        pace::http::handler respond =
            [self, &result, &connection](pace::http::request request) -> pace::task<pace::http::response>
        {
            if (!result.ok && is_auth_request(request))
            {
                if (const auto* account = self->authenticate(request.header(header_auth)))
                {
                    co_return self->accept(request, *account, result, connection.congestion());
                }
            }
            auto response = co_await self->masquerade(std::move(request));
            response.handoff = false; // Only successful authentication can switch protocols.
            co_return response;
        };
        // Serve ordinary requests until a marked 233 is acknowledged. Handoff leaves early QUIC DATAGRAMs
        // queued for the application and omits SETTINGS_H3_DATAGRAM on both ends.
        pace::http3::server_options bounds;
        if (options.website)
        {
            // Handoff requires a buffered response. Keep the authentication endpoint separate from streaming
            // website requests. In particular a failed credential must never be forwarded to an HTTP backend.
            pace::http::router routes;
            auto site = options.website(connection.remote_endpoint());
            routes.post(std::string(auth_path), std::move(respond));
            for (const char* method : {"GET", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH"})
            {
                routes.add(method, std::string(auth_path), site);
            }
            routes.mount("/", std::move(site));
            respond = std::move(routes);
            bounds.bounds.max_concurrent_handlers = 8;
            bounds.request_timeout = std::chrono::minutes(5);
            bounds.send_timeout = std::chrono::seconds(30);
        }
        auto handoff = co_await pace::http3::serve_until_handoff(connection, std::move(respond), bounds);
        if (!handoff || !result.ok)
        {
            co_return;
        }
        handoff.reset(); // The connection must not move while HTTP/3 borrows it.
        auto state = std::make_shared<detail::connection_state>(std::move(connection), std::move(result.user));
        state->set_from(std::move(from));
        co_await pace::with_task_group(
            [&](pace::task_group& group) -> pace::task<void>
            {
                if (!options.disable_udp)
                {
                    (void)group.spawn(guarded(receive_datagrams(state, group)));
                    (void)group.spawn(guarded(expire_sessions(state)));
                }
                try
                {
                    for (;;)
                    {
                        auto stream = co_await state->transport().accept_stream();
                        if (stream.is_unidirectional())
                        {
                            continue;
                        }
                        (void)group.spawn(guarded(handle_stream(state, std::move(stream))));
                    }
                }
                catch (const std::system_error&) // NOLINT(bugprone-empty-catch): the connection ended
                {
                }
                state->close_sessions();
                group.cancel();
            }
        );
        state->close_sessions();
        state->transport().close(0x100);
    }

    template <class Listener>
    static pace::task<void> serve(std::shared_ptr<impl> self, Listener& listener)
    {
        co_await pace::with_task_group(
            [&](pace::task_group& group) -> pace::task<void>
            {
                for (;;)
                {
                    try
                    {
                        auto connection = co_await listener.accept();
                        (void)group.spawn(guarded(self->serve_connection(std::move(connection))));
                    }
                    catch (const std::system_error&)
                    {
                        break;
                    }
                }
                group.cancel();
            }
        );
    }

    server_options options;
    server_handler& handler;
    pace::tls::config tls;
    obfuscator transform;
};

server::server(server_options options, server_handler& handler)
    : impl_(std::make_shared<impl>(std::move(options), handler))
{
}

server::~server() = default;

std::unique_ptr<quic_listener> server::listen(pace::io_context& io, pace::udp::endpoint local) const
{
    return std::make_unique<quic_listener>(
        io,
        std::move(local),
        impl_->tls,
        pace::quic::cid::random{},
        impl_->transform,
        impl_->options.transport
    );
}

server::listener server::bind(pace::io_context& io, pace::udp::endpoint local) const
{
    if (impl_->transform.enabled())
    {
        return listen(io, std::move(local));
    }
    return std::make_unique<plain_listener>(io, std::move(local), impl_->tls, impl_->options.transport);
}

std::unique_ptr<injected_listener> server::listen_on(pace::io_context& io, pace::quic::io::injected port) const
{
    return std::make_unique<injected_listener>(
        io,
        impl_->tls,
        std::move(port),
        impl_->transform,
        impl_->options.transport
    );
}

pace::task<void> server::serve(quic_listener& listener)
{
    return impl::serve(impl_, listener);
}

pace::task<void> server::serve(injected_listener& listener)
{
    return impl::serve(impl_, listener);
}

pace::task<void> server::serve_connection(quic_connection connection)
{
    auto self = impl_;
    co_await self->serve_connection(std::move(connection));
}

pace::task<void> server::serve_connection(plain_connection connection)
{
    auto self = impl_;
    co_await self->serve_connection(std::move(connection));
}

pace::task<void> server::serve_connection(pace::quic::basic_connection<injected_policies> connection)
{
    auto self = impl_;
    co_await self->serve_connection(std::move(connection));
}
} // namespace tau::proxy::hysteria2
