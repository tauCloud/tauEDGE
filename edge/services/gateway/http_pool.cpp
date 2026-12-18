#include <pace/http1/protocol.hpp>
#include <pace/http2/protocol.hpp>
#include <pace/http3/protocol.hpp>
#include <pace/net/any_stream.hpp>
#include <pace/net/relay.hpp>
#include <pace/runtime/sync.hpp>
#include <pace/tls/stream.hpp>

#include <algorithm>
#include <chrono>
#include <utility>
#include <variant>

#include <edge/core/detail/owned_stream.hpp>
#include <edge/core/detail/quic_path.hpp>
#include <edge/core/detail/session_text.hpp>
#include <edge/services/gateway/http_pool.hpp>

namespace tau::edge::services::gateway
{
namespace
{
using namespace std::chrono_literals;

pace::task<pace::any_stream> dial_web_stream(
    session_handler& handler,
    session_meta session,
    std::string host,
    detail::backend_protocol protocol,
    std::shared_ptr<const pace::crypto::trust_store> trust
)
{
    using enum detail::backend_protocol;
    auto destination = session.destination.host;
    auto stream = co_await handler.connect_stream(std::move(session), std::move(host));
    if (!stream)
    {
        throw std::system_error(std::make_error_code(std::errc::connection_refused));
    }
    detail::owned_stream transport(std::move(stream));
    if (protocol == http || protocol == h2c)
    {
        co_return pace::any_stream(std::move(transport));
    }
    pace::tls::config tls;
    tls.trust = std::move(trust);
    tls.alpn = {protocol == h2 ? "h2" : "http/1.1"};
    pace::tls::stream secured(std::move(transport), std::move(tls), pace::tls::role::client);
    co_await secured.handshake(destination);
    if (protocol == h2 && secured.selected_protocol() != "h2")
    {
        throw pace::http::protocol_error("expected HTTP/2");
    }
    co_return pace::any_stream(std::move(secured));
}

// PACE reports EOF before the status line as a protocol error too. Distinguish an idle
// peer's FIN from a malformed or partial response without parsing the response ourselves.
struct observed_stream : pace::any_stream
{
    explicit observed_stream(pace::any_stream stream)
        : any_stream(std::move(stream))
    {
    }

    bool received = false;

    pace::task<std::size_t> read_some(std::span<std::byte> bytes)
    {
        const auto count = co_await any_stream::read_some(bytes);
        received |= count != 0;
        co_return count;
    }
};

using http1_client = pace::http1::basic_connection<pace::any_stream>;
using client = std::variant<http1_client, pace::http2::connection, pace::http3::connection>;
using trust_ptr = std::shared_ptr<const pace::crypto::trust_store>;

pace::task<void> upgrade_websocket(pace::any_stream stream, pace::http::request request, web_exchange& body)
{
    // PACE validates the 101, including the WebSocket challenge and selected subprotocol,
    // and transfers the transport with any buffered frame bytes to an owned tunnel.
    pace::http1::limits limits;
    limits.max_body_bytes = std::min(limits.max_body_bytes, body.download_left);
    http1_client origin(std::move(stream), limits);
    auto [response, tunnel] = co_await origin.request_upgrade(std::move(request));
    body.uploaded = true;
    if (!tunnel)
    {
        auto bytes = std::exchange(response.body, {});
        co_await body.start(std::move(response));
        if (!bytes.empty())
        {
            co_await body.write(bytes);
        }
        co_return;
    }
    auto client = co_await body.accept_upgrade(std::move(response));
    body.timer.cancel();
    constexpr pace::relay_options relaying{.idle_timeout = 10min, .linger = 5s};
    (void)co_await pace::relay(client, *tunnel, relaying);
}

struct pool_key
{
    std::shared_ptr<const void> scope;
    std::string host;
    target destination;
    detail::backend_protocol protocol;
    trust_ptr trust;
    bool operator==(const pool_key&) const = default;
};

pace::task<client> dial(session_handler& handler, session_meta session, const pool_key& key)
{
    using enum detail::backend_protocol;
    const auto authority = detail::format_target(key.destination);
    if (key.protocol == h3)
    {
        pace::tls::config tls;
        tls.trust = key.trust;
        tls.alpn = {"h3"};
        auto path = co_await handler.connect_datagram(std::move(session), key.host);
        if (!path)
        {
            throw std::system_error(std::make_error_code(std::errc::connection_refused));
        }
        auto transport = co_await detail::connect_quic(std::move(path), key.destination, std::move(tls));
        co_return client(std::in_place_type<pace::http3::connection>, std::move(transport), authority);
    }
    auto stream = co_await dial_web_stream(handler, std::move(session), key.host, key.protocol, key.trust);
    if (key.protocol == h2 || key.protocol == h2c)
    {
        auto scheme = key.protocol == h2 ? pace::http::scheme::https : pace::http::scheme::http;
        co_return client(
            std::in_place_type<pace::http2::connection>,
            pace::http::tunnel::own(std::move(stream)),
            authority,
            scheme
        );
    }
    co_return client(std::in_place_type<http1_client>, observed_stream(std::move(stream)));
}

pace::task<void> exchange(client& transport, pace::http::request& request, web_exchange& body)
{
    pace::http::request_stream flow;
    flow.content_length = body.length;
    flow.upload = [&body] { return body.upload(); };
    if (body.grpc)
    {
        flow.trailers = [&body] { return body.upload_trailers(); };
    }
    flow.receive = [&body](const pace::http::response& head, pace::http::body_reader& input) -> pace::task<void>
    {
        co_await body.start(head);
        for (;;)
        {
            auto chunk = co_await input.read();
            if (chunk.empty())
            {
                break;
            }
            co_await body.write(chunk);
        }
        if (body.grpc)
        {
            co_await body.finish(input.trailers());
        }
    };
    // Keep the request head for a single safe retry on a stale HTTP/1 keep-alive connection.
    if (auto* h1 = std::get_if<http1_client>(&transport))
    {
        h1->transport().target<observed_stream>()->received = false;
        request.keep_alive = true;
        co_await h1->request(request, std::move(flow));
    }
    else if (auto* h2 = std::get_if<pace::http2::connection>(&transport))
    {
        co_await h2->request(std::move(request), std::move(flow));
    }
    else
    {
        co_await std::get<pace::http3::connection>(transport).request(std::move(request), std::move(flow));
    }
    if (!body.committed)
    {
        throw pace::http::protocol_error("missing upstream response");
    }
}
} // namespace

struct http_pool::entry
{
    pool_key key;
    std::optional<client> transport;
    pace::async_mutex connecting{pace::this_context()};
    pace::io_context::timer_handle idle;
    std::size_t busy = 0;
    bool retired = false;

    bool open() const
    {
        return transport && std::visit([](const auto& c) { return c.is_open(); }, *transport);
    }
};

pace::task<void> http_pool::forward(
    session_handler& handler,
    pace::http::request request,
    session_meta session,
    std::string host,
    detail::backend_protocol protocol,
    trust_ptr trust,
    web_exchange& body
)
{
    using enum detail::backend_protocol;
    const bool multiplex = protocol == h2 || protocol == h2c || protocol == h3;
    if (!multiplex)
    {
        request.headers.push_back({"Host", detail::format_target(session.destination)});
    }
    if (!request.header("upgrade").empty())
    {
        // An Upgrade takes over both transports. Never borrow or populate a pool entry.
        auto stream =
            co_await dial_web_stream(handler, std::move(session), std::move(host), protocol, std::move(trust));
        co_await upgrade_websocket(std::move(stream), std::move(request), body);
        co_return;
    }
    const pool_key
        key{handler.http_pool_scope(session), std::move(host), session.destination, protocol, std::move(trust)};
    std::erase_if(
        entries,
        [&](const auto& item)
        { return item->retired || item->key.scope != key.scope || (!item->busy && !item->open()); }
    );
    std::shared_ptr<entry> selected;
    for (const auto& candidate : entries)
    {
        if (candidate->key == key && (multiplex || !candidate->busy))
        {
            selected = candidate;
            break;
        }
    }
    const bool reused = bool(selected);
    if (!selected)
    {
        selected = std::make_shared<entry>();
        selected->key = key;
        if (entries.size() >= 8)
        {
            auto idle = std::ranges::find_if(entries, [](const auto& item) { return !item->busy; });
            if (idle != entries.end())
            {
                entries.erase(idle);
            }
        }
        if (key.scope && entries.size() < 8)
        {
            entries.push_back(selected);
        }
    }
    selected->idle.cancel();
    ++selected->busy;
    try
    {
        // Share one handshake across simultaneous streams. A failed dial cannot publish a half-open client.
        {
            auto guard = co_await selected->connecting.scoped_lock();
            if (!reused)
            {
                selected->transport.emplace(co_await dial(handler, std::move(session), selected->key));
            }
            if (!selected->open())
            {
                throw std::system_error(std::make_error_code(std::errc::connection_reset));
            }
        }
        bool stale = false;
        try
        {
            co_await exchange(*selected->transport, request, body);
        }
        catch (const std::system_error& error)
        {
            // A peer may have sent FIN during keep-alive. Only reconnect once for a bodyless,
            // safe HTTP/1 exchange. Never replay a streamed upload or a committed response.
            if (!reused || multiplex || body.committed || body.length != 0
                || (request.method != "GET" && request.method != "HEAD")
                || std::get<http1_client>(*selected->transport).transport().target<observed_stream>()->received
                || (error.code() != std::errc::protocol_error && error.code() != std::errc::connection_reset
                    && error.code() != std::errc::broken_pipe && error.code() != std::errc::connection_aborted))
            {
                throw;
            }
            stale = true;
        }
        if (stale)
        {
            selected->transport.reset();
            session.id = next_session_id();
            if (key.scope != handler.http_pool_scope(session))
            {
                selected->retired = true;
            }
            selected->transport.emplace(co_await dial(handler, std::move(session), key));
            co_await exchange(*selected->transport, request, body);
        }
    }
    catch (...)
    {
        selected->retired = true;
        --selected->busy;
        std::erase(entries, selected);
        throw;
    }
    if (--selected->busy == 0)
    {
        if (selected->retired || !selected->open())
        {
            std::erase(entries, selected);
        }
        else if (key.scope)
        {
            selected->idle = pace::this_context().call_after(
                30s,
                [weak = std::weak_ptr(selected)]
                {
                    if (auto item = weak.lock())
                    {
                        item->retired = true;
                        item->transport.reset();
                        item->key.scope.reset();
                    }
                }
            );
        }
    }
}
} // namespace tau::edge::services::gateway
