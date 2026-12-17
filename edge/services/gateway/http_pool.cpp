#include <pace/http2/protocol.hpp>
#include <pace/http3/protocol.hpp>
#include <pace/runtime/sync.hpp>
#include <pace/tls/stream.hpp>

#include <algorithm>
#include <chrono>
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
using client = std::variant<pace::any_stream, pace::http2::connection, pace::http3::connection>;
using trust_ptr = std::shared_ptr<const pace::crypto::trust_store>;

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
    pace::tls::config tls;
    tls.trust = key.trust;
    if (key.protocol == h3)
    {
        tls.alpn = {"h3"};
        auto path = co_await handler.connect_datagram(std::move(session), key.host);
        if (!path)
        {
            throw std::system_error(std::make_error_code(std::errc::connection_refused));
        }
        auto transport = co_await detail::connect_quic(std::move(path), key.destination, std::move(tls));
        co_return client(std::in_place_type<pace::http3::connection>, std::move(transport), authority);
    }
    auto stream = co_await handler.connect_stream(std::move(session), key.host);
    if (!stream)
    {
        throw std::system_error(std::make_error_code(std::errc::connection_refused));
    }
    detail::owned_stream transport(std::move(stream));
    if (key.protocol == http)
    {
        co_return client(std::in_place_type<pace::any_stream>, std::move(transport));
    }
    tls.alpn = {key.protocol == h2 ? "h2" : "http/1.1"};
    pace::tls::stream secured(std::move(transport), std::move(tls), pace::tls::role::client);
    co_await secured.handshake(key.destination.host);
    if (key.protocol == h2)
    {
        if (secured.selected_protocol() != "h2")
        {
            throw pace::http::protocol_error("expected HTTP/2");
        }
        co_return client(std::in_place_type<pace::http2::connection>, std::move(secured), authority);
    }
    co_return client(std::in_place_type<pace::any_stream>, std::move(secured));
}

pace::task<bool> exchange(client& transport, pace::http::request& request, web_exchange& body)
{
    if (auto* stream = std::get_if<pace::any_stream>(&transport))
    {
        co_return co_await exchange_http1(*stream, request, body);
    }

    pace::http::request_stream flow;
    flow.content_length = body.length;
    flow.upload = [&body] { return body.upload(); };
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
    };
    if (auto* h2 = std::get_if<pace::http2::connection>(&transport))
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
    co_return true;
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
    const bool multiplex = protocol == detail::backend_protocol::h2 || protocol == detail::backend_protocol::h3;
    if (!multiplex)
    {
        request.headers.push_back({"Host", detail::format_target(session.destination)});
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
            if (!co_await exchange(*selected->transport, request, body))
            {
                selected->retired = true;
            }
        }
        catch (const std::system_error& error)
        {
            // A peer may have sent FIN during keep-alive. Only reconnect once for a bodyless,
            // safe HTTP/1 exchange. Never replay a streamed upload or a committed response.
            if (!reused || multiplex || body.committed || body.length != 0
                || (request.method != "GET" && request.method != "HEAD")
                || (error.code() != std::errc::connection_reset && error.code() != std::errc::broken_pipe
                    && error.code() != std::errc::connection_aborted))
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
            if (!co_await exchange(*selected->transport, request, body))
            {
                selected->retired = true;
            }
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
