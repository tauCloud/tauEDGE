#include <pace/http1/protocol.hpp>
#include <pace/http2/protocol.hpp>
#include <pace/http3/protocol.hpp>
#include <pace/runtime/ascii.hpp>
#include <pace/runtime/operation.hpp>
#include <pace/runtime/task_group.hpp>
#include <pace/tls/stream.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <ranges>
#include <utility>

#include <edge/core/inbound/tcp_inbound.hpp>
#include <edge/services/gateway/publisher.hpp>

namespace tau::edge::services::gateway
{
namespace
{
using namespace std::chrono_literals;
using pace::ascii::iequals;

bool has_upgrade_token(const pace::http1::request_head& head)
{
    for (const auto& field : head.headers)
    {
        if (iequals(field.name, "connection"))
        {
            for (auto part : field.value | std::views::split(','))
            {
                std::string_view token(part.begin(), part.end());
                const auto first = token.find_first_not_of(" \t");
                if (first != std::string_view::npos
                    && iequals(token.substr(first, token.find_last_not_of(" \t") - first + 1), "upgrade"))
                {
                    return true;
                }
            }
        }
    }
    return false;
}

pace::http1::admission admit(const pace::http1::request_head& head)
{
    if (iequals(head.method, "CONNECT"))
    {
        return pace::http1::admission::reject(pace::http::text("Method Not Allowed\n", 405));
    }
    const auto count = [&](std::string_view name)
    { return std::ranges::count_if(head.headers, [&](const auto& field) { return iequals(field.name, name); }); };
    const auto upgrades = count("upgrade");
    if (head.form != pace::http::target_form::origin || head.target.contains('#')
        || (upgrades != 0
            && (upgrades != 1 || head.method != "GET" || head.version != "HTTP/1.1" || head.chunked
                || head.content_length.value_or(0) != 0 || !iequals(head.header("upgrade"), "websocket")
                || !head.keep_alive || !has_upgrade_token(head) || head.header("sec-websocket-version") != "13"
                || !pace::http1::valid_websocket_key(head.header("sec-websocket-key"))
                || count("sec-websocket-key") != 1 || count("sec-websocket-version") != 1)))
    {
        return pace::http1::admission::reject(pace::http::text("Bad Request\n", 400));
    }
    return pace::http1::admission::accept();
}

class reverse_proxy final
    : public tcp_inbound
    , public http_publisher
{
public:
    reverse_proxy(
        pace::io_context& io,
        std::string tag,
        pace::tcp::endpoint listen,
        reverse_proxy_options options,
        session_handler& handler,
        bool dual_stack
    )
        : tcp_inbound(io, tag, std::move(listen), handler, 64, dual_stack)
        , http_publisher(std::move(tag), std::move(options), handler)
    {
    }

private:
    pace::task<void> handle_connection(pace::tcp::stream client) override
    {
        const auto remote = client.remote_endpoint();
        pace::http2::server_options h2;
        h2.request_timeout = 5min;
        h2.send_timeout = 30s;
        h2.bounds.max_concurrent_handlers = 8;
        if (options_.h2c)
        {
            co_await pace::http2::serve_connection(std::move(client), requests(remote), h2);
            co_return;
        }
        pace::http1::server_options server;
        server.admit = admit;
        server.header_timeout = 10s;
        server.request_timeout = 5min;
        server.send_timeout = 30s;
        if (!options_.credentials)
        {
            co_await pace::http1::serve_connection(std::move(client), requests(remote), std::move(server));
            co_return;
        }
        pace::tls::config tls;
        tls.identity = options_.credentials;
        auto trust = options_.client_trust;
        if (trust)
        {
            tls.trust = trust;
            tls.client_auth = pace::tls::client_authentication::require;
        }
        tls.alpn = options_.alpn;
        const bool allow_http1 = std::ranges::find(tls.alpn, "http/1.1") != tls.alpn.end();
        auto secured = co_await pace::with_deadline(
            pace::deadline::after(10s),
            pace::tls::accept(std::move(client), std::move(tls))
        );
        // A handshake may span a trust-store reload. Never assign its peer to the new policy.
        if (trust != options_.client_trust)
        {
            co_return;
        }
        std::optional<peer_key> identity;
        if (trust && secured.peer_verified() && !secured.peer_certificates().empty())
        {
            identity = pace::crypto::spki_sha256(secured.peer_certificates().front());
        }
        auto handle = requests(remote, identity);
        if (secured.selected_protocol() == "h2")
        {
            co_await pace::http2::serve_connection(std::move(secured), std::move(handle), h2);
        }
        else if (allow_http1)
        {
            co_await pace::http1::serve_connection(std::move(secured), std::move(handle), std::move(server));
        }
    }
};

class quic_publisher final
    : public inbound
    , public http_publisher
{
public:
    quic_publisher(
        pace::io_context& io,
        std::string tag,
        const pace::tcp::endpoint& listen,
        reverse_proxy_options options,
        session_handler& handler,
        bool dual_stack
    )
        : http_publisher(tag, std::move(options), handler)
        , tag_(std::move(tag))
    {
        if (!options_.credentials)
        {
            throw std::invalid_argument("HTTP/3 requires TLS credentials");
        }
        pace::tls::config tls;
        tls.alpn = {"h3"};
        tls.select_identity = [this](std::string_view, std::span<const std::byte>) { return options_.credentials; };
        pace::quic::transport_options transport;
        // Keep the address used by the session policy fixed for the lifetime of the connection.
        transport.active_migration = false;
        const auto bind = [&](pace::udp::endpoint ep)
        { sockets_.push_back(std::make_unique<pace::quic::listener>(io, std::move(ep), tls, transport)); };
        bind({listen.address, listen.port});
        if (dual_stack)
        {
            bind({"0.0.0.0", bound_address().port});
        }
    }

    const std::string& tag() const noexcept override
    {
        return tag_;
    }

    target bound_address() const override
    {
        auto ep = sockets_.front()->local_endpoint();
        return {std::move(ep.address), ep.port};
    }

    void stop() noexcept override
    {
        stop_.request_cancellation();
    }

    pace::task<void> run() override
    {
        if (std::exchange(started_, true))
        {
            throw std::logic_error("HTTP/3 listener runs once");
        }

        struct cleanup
        {
            quic_publisher& self;

            ~cleanup()
            {
                for (auto& socket : self.sockets_)
                {
                    socket->close();
                }
            }
        } close{*this};

        try
        {
            co_await pace::with_cancellation(
                stop_.token(),
                pace::with_task_group(
                    [this](pace::task_group& group)
                    {
                        if (sockets_.size() > 1)
                        {
                            (void)group.spawn(accept_loop(group, *sockets_.back()));
                        }
                        return accept_loop(group, *sockets_.front());
                    }
                )
            );
        }
        catch (const std::system_error& error)
        {
            if (error.code() != std::errc::operation_canceled || !stop_.token().cancelled())
            {
                throw;
            }
        }
    }

private:
    pace::task<void> accept_loop(pace::task_group& group, pace::quic::listener& listener)
    {
        for (;;)
        {
            auto incoming = co_await listener.accept();
            if (active_ >= 64)
            {
                incoming.close(0x107);
                continue;
            }
            ++active_;
            (void)group.spawn(serve(std::move(incoming)));
        }
    }

    pace::task<void> serve(pace::quic::connection incoming)
    {
        try
        {
            const auto peer = incoming.remote_endpoint();
            pace::http3::server_options h3;
            h3.request_timeout = 5min;
            h3.send_timeout = 30s;
            h3.bounds.max_concurrent_handlers = 8;
            co_await pace::http3::serve_connection(std::move(incoming), requests({peer.address, peer.port}), h3);
        }
        catch (const std::system_error&)
        {
            // Failure of one peer must not cancel the other connections or the listener.
        }
        --active_;
    }

    std::string tag_;
    std::vector<std::unique_ptr<pace::quic::listener>> sockets_;
    pace::cancellation_source stop_;
    std::size_t active_ = 0;
    bool started_ = false;
};
} // namespace

std::unique_ptr<inbound> make_reverse_proxy(
    pace::io_context& io,
    std::string tag,
    pace::tcp::endpoint listen,
    reverse_proxy_options options,
    session_handler& handler,
    bool dual_stack
)
{
    prepare(options);
    if (options.quic)
    {
        return std::make_unique<quic_publisher>(io, std::move(tag), listen, std::move(options), handler, dual_stack);
    }
    return std::make_unique<reverse_proxy>(
        io,
        std::move(tag),
        std::move(listen),
        std::move(options),
        handler,
        dual_stack
    );
}
} // namespace tau::edge::services::gateway
