#include <pace/http1/protocol.hpp>
#include <pace/net/any_stream.hpp>
#include <pace/runtime/ascii.hpp>
#include <pace/runtime/operation.hpp>
#include <pace/tls/stream.hpp>

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <set>
#include <stdexcept>
#include <string_view>
#include <system_error>
#include <utility>

#include <edge/core/detail/address.hpp>
#include <edge/core/detail/owned_stream.hpp>
#include <edge/core/detail/publishing.hpp>
#include <edge/core/detail/session_text.hpp>
#include <edge/core/inbound/tcp_inbound.hpp>
#include <edge/services/gateway/publisher.hpp>
#include <edge/services/gateway/reverse_proxy.hpp>

namespace tau::edge::services::gateway
{
namespace
{
using namespace std::chrono_literals;
using pace::ascii::iequals;

// PACE validates Host syntax and rejects duplicate fields. Check the port range and match only the host.
std::optional<std::string> request_host(std::string_view authority)
{
    const auto bracket = authority.find(']');
    const auto colon = authority.find(':', bracket == std::string_view::npos ? 0 : bracket + 1);
    if (colon != std::string_view::npos)
    {
        const auto port = authority.substr(colon + 1);
        std::uint16_t value = 0;
        const auto [end, error] = std::from_chars(port.data(), port.data() + port.size(), value);
        if (error != std::errc{} || end != port.data() + port.size() || value == 0)
        {
            return std::nullopt;
        }
        authority = authority.substr(0, colon);
    }
    if (authority.starts_with('[') && authority.ends_with(']'))
    {
        // A bracketed URI host may also be IPvFuture. Never turn it into an ordinary DNS route.
        authority = authority.substr(1, authority.size() - 2);
        if (!authority.contains(':') || !detail::is_numeric_host(authority))
        {
            return std::nullopt;
        }
    }
    return detail::canonical_route_host(authority);
}

pace::http1::admission admit(const pace::http1::request_head& head)
{
    if (iequals(head.method, "CONNECT"))
    {
        return pace::http1::admission::reject(pace::http::text("Method Not Allowed\n", 405));
    }
    if (head.form != pace::http::target_form::origin || head.target.contains('#')
        || std::ranges::any_of(head.headers, [](const auto& field) { return iequals(field.name, "upgrade"); }))
    {
        return pace::http1::admission::reject(pace::http::text("Bad Request\n", 400));
    }
    return pace::http1::admission::accept();
}

// Both HTTP legs have their own framing. Remove fields nominated by *every* Connection header, including
// ones that occur before that header. Identity headers from untrusted clients cannot describe the next hop.
void strip_headers(pace::http::header_map& fields, std::string* content_type = nullptr)
{
    static constexpr std::string_view managed[]{
        "connection",
        "keep-alive",
        "upgrade",
        "te",
        "trailer",
        "transfer-encoding",
        "content-length",
        "host",
        "expect",
        "proxy",
        "forwarded",
        "x-forwarded",
        "x-real-ip",
        "x-client-ip",
        "true-client-ip",
        "cf-connecting-ip",
        "x-original-url",
        "x-rewrite-url"
    };
    std::set<std::string> removed;
    for (const auto& field : fields)
    {
        if (!iequals(field.name, "connection"))
        {
            continue;
        }
        std::string_view rest = field.value;
        while (!rest.empty())
        {
            const auto comma = rest.find(',');
            const auto item = rest.substr(0, comma);
            const auto first = item.find_first_not_of(" \t");
            if (first != std::string_view::npos)
            {
                const auto token = item.substr(first, item.find_last_not_of(" \t") - first + 1);
                removed.insert(pace::ascii::to_lower(std::string(token)));
            }
            if (comma == std::string_view::npos)
            {
                break;
            }
            rest.remove_prefix(comma + 1);
        }
    }
    if (content_type && removed.contains("content-type"))
    {
        content_type->clear();
    }
    fields.erase_if(
        [&](const auto& field)
        {
            auto name = pace::ascii::to_lower(field.name);
            if (removed.contains(name))
            {
                return true;
            }
            // CGI-style backends map hyphens and underscores to the same environment variable.
            std::ranges::replace(name, '_', '-');
            return std::ranges::find(managed, name) != std::end(managed) || name.starts_with("proxy-")
                   || name.starts_with("x-forwarded-");
        }
    );
}

void check_backend(const target& backend)
{
    if (backend.host.empty() || !backend.port)
    {
        throw std::invalid_argument("reverse_proxy: missing backend host or port");
    }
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
        : tcp_inbound(io, std::move(tag), std::move(listen), handler, 64, dual_stack)
        , options_(std::move(options))
    {
    }

    void publish(reverse_proxy_options options) noexcept override
    {
        // An in-flight request already owns its destination, and each handshake holds its own shared identity.
        options_ = std::move(options);
    }

private:
    const target* match(std::string_view host, std::string_view path) const
    {
        for (const auto& route : options_.routes)
        {
            if (!route.host.empty() && route.host != host)
            {
                continue;
            }
            if (route.path == "/" || path == route.path
                || (path.starts_with(route.path) && path[route.path.size()] == '/'))
            {
                return &route.destination;
            }
        }
        return options_.fallback ? &*options_.fallback : nullptr;
    }

    pace::task<pace::http::response> forward(pace::http::request request, session_meta session, std::string host)
    {
        strip_headers(request.headers);
        request.headers.push_back({"Host", detail::format_target(session.destination)});
        request.version = "HTTP/1.1";
        request.keep_alive = false;
        request.chunked = false;
        request.trailers.clear();

        // No direct socket or DNS fallback. The node owns the route decision and the complete outbound chain.
        auto stream = co_await handler().connect_stream(std::move(session), std::move(host));
        if (!stream)
        {
            co_return pace::http::text("Bad Gateway\n", 502);
        }
        pace::http1::limits limits;
        limits.max_body_bytes = 8 * 1024 * 1024;
        pace::http1::basic_connection<pace::any_stream> backend(detail::owned_stream(std::move(stream)), limits);
        // Some custom transports wake pending reads only when closed.
        const auto token = co_await pace::this_task::cancellation();
        auto cancelled = context().on_cancel(token, [&](std::error_code) { backend.close(); });
        pace::http::response response;
        try
        {
            response = co_await backend.request(std::move(request));
        }
        catch (const std::system_error&)
        {
            // Closing the transport may report an I/O error instead of the expired request deadline.
            token.throw_if_cancelled();
            throw;
        }
        strip_headers(response.headers, &response.content_type);
        response.close = false;
        response.chunked = false;
        response.trailers.clear();
        co_return response;
    }

    pace::task<pace::http::response> dispatch(pace::http::request request, const target& source)
    {
        auto host = request_host(request.header("host"));
        const auto path =
            detail::canonical_route_path(std::string_view(request.target).substr(0, request.target.find('?')));
        if (!host || !path)
        {
            co_return pace::http::text("Bad Request\n", 400);
        }
        const auto* backend = match(*host, *path);
        if (!backend)
        {
            co_return pace::http::text("Not Found\n", 404);
        }
        session_meta session{
            .id = next_session_id(),
            .inbound_tag = tag(),
            .inbound_type = "reverse_proxy",
            .transport = network::tcp,
            .source = source,
            .destination = *backend,
            .fixed_destination = true,
        };
        try
        {
            co_return co_await pace::with_deadline(
                pace::deadline::after(30s),
                forward(std::move(request), std::move(session), std::move(*host))
            );
        }
        catch (const std::system_error& error)
        {
            if (error.code() == std::errc::operation_canceled)
            {
                throw;
            }
            if (error.code() == std::errc::timed_out)
            {
                co_return pace::http::text("Gateway Timeout\n", 504);
            }
            if (error.code() == std::errc::permission_denied || error.code() == std::errc::operation_not_permitted)
            {
                co_return pace::http::text("Forbidden\n", 403);
            }
            co_return pace::http::text("Bad Gateway\n", 502);
        }
        catch (const std::invalid_argument&)
        {
            co_return pace::http::text("Bad Request\n", 400);
        }
    }

    pace::task<void> handle_connection(pace::tcp::stream client) override
    {
        auto peer = client.remote_endpoint();
        const target source{detail::unmap_ipv4(std::move(peer.address)), peer.port};
        pace::http::handler requests = [this, &source](pace::http::request request)
        { return dispatch(std::move(request), source); };
        pace::http1::server_options server;
        server.admit = admit;
        server.header_timeout = 10s;
        server.request_timeout = 30s;
        server.send_timeout = 30s;
        if (options_.credentials)
        {
            pace::tls::config tls;
            tls.identity = options_.credentials;
            tls.alpn = {"http/1.1"};
            auto secured = co_await pace::with_deadline(
                pace::deadline::after(10s),
                pace::tls::accept(std::move(client), std::move(tls))
            );
            co_await pace::http1::serve_connection(std::move(secured), std::move(requests), std::move(server));
        }
        else
        {
            co_await pace::http1::serve_connection(std::move(client), std::move(requests), std::move(server));
        }
    }

    reverse_proxy_options options_;
};
} // namespace

void prepare(reverse_proxy_options& options)
{
    if (!options.fallback && options.routes.empty())
    {
        throw std::invalid_argument("reverse_proxy: missing route or default backend");
    }
    if (options.fallback)
    {
        check_backend(*options.fallback);
    }
    std::set<std::pair<std::string, std::string>> seen;
    for (auto& route : options.routes)
    {
        check_backend(route.destination);
        auto host = route.host.empty() ? std::optional(std::string{}) : detail::canonical_route_host(route.host);
        const auto path = detail::canonical_route_path(route.path);
        if (!host || !path || !seen.emplace(*host, *path).second)
        {
            throw std::invalid_argument("reverse_proxy: invalid or duplicate host and path");
        }
        route.host = std::move(*host);
        route.path.resize(path->size());
    }
    std::ranges::sort(
        options.routes,
        [](const http_route& a, const http_route& b)
        {
            if (a.host.empty() != b.host.empty())
            {
                return b.host.empty();
            }
            return a.path.size() > b.path.size();
        }
    );
}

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
