#include <pace/http1/protocol.hpp>
#include <pace/http2/protocol.hpp>
#include <pace/http3/protocol.hpp>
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
#include <edge/core/detail/quic_path.hpp>
#include <edge/core/detail/session_text.hpp>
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
            if (removed.contains(name) || (content_type && name == "alt-svc"))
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

void check_backend(const http_destination& backend)
{
    if (!backend.files && (backend.address.host.empty() || !backend.address.port))
    {
        throw std::invalid_argument("reverse_proxy: missing backend host or port");
    }
}

template <class Client>
pace::task<pace::http::response> exchange(Client& client, pace::http::request request)
{
    // Closing the transport also wakes custom outbound reads which cannot poll cancellation.
    const auto token = co_await pace::this_task::cancellation();
    auto cancelled = pace::this_context().on_cancel(token, [&](std::error_code) { client.close(); });
    try
    {
        auto response = co_await client.request(std::move(request));
        strip_headers(response.headers, &response.content_type);
        response.close = false;
        response.chunked = false;
        response.trailers.clear();
        co_return response;
    }
    catch (const std::system_error&)
    {
        token.throw_if_cancelled();
        throw;
    }
}

pace::task<pace::http::response> forward(
    session_handler& handler,
    pace::http::request request,
    session_meta session,
    std::string host,
    detail::backend_protocol protocol,
    std::shared_ptr<const pace::crypto::trust_store> trust
)
{
    using enum detail::backend_protocol;
    const auto destination = session.destination;
    const auto authority = detail::format_target(destination);
    strip_headers(request.headers);
    request.connection.reset();
    request.version.clear();
    request.keep_alive = false;
    request.chunked = false;
    request.trailers.clear();
    pace::tls::config tls;
    tls.trust = std::move(trust);
    constexpr auto limit = 8 * 1024 * 1024;
    if (protocol == h3)
    {
        tls.alpn = {"h3"};
        auto path = co_await handler.connect_datagram(std::move(session), std::move(host));
        if (!path)
        {
            co_return pace::http::text("Bad Gateway\n", 502);
        }
        auto transport = co_await detail::connect_quic(std::move(path), destination, std::move(tls));
        pace::http3::limits bounds;
        bounds.max_body_bytes = limit;
        pace::http3::connection client(std::move(transport), authority, bounds);
        co_return co_await exchange(client, std::move(request));
    }

    auto stream = co_await handler.connect_stream(std::move(session), std::move(host));
    if (!stream)
    {
        co_return pace::http::text("Bad Gateway\n", 502);
    }
    detail::owned_stream transport(std::move(stream));
    pace::http1::limits bounds;
    bounds.max_body_bytes = limit;
    if (protocol != h2)
    {
        request.headers.push_back({"Host", authority});
        request.version = "HTTP/1.1";
    }
    if (protocol == http)
    {
        pace::http1::basic_connection<pace::any_stream> client(std::move(transport), bounds);
        co_return co_await exchange(client, std::move(request));
    }

    tls.alpn = {protocol == h2 ? "h2" : "http/1.1"};
    pace::tls::stream secured(std::move(transport), std::move(tls), pace::tls::role::client);
    co_await secured.handshake(destination.host);
    if (protocol == h2)
    {
        if (secured.selected_protocol() != "h2")
        {
            co_return pace::http::text("Bad Gateway\n", 502);
        }
        pace::http2::limits limits;
        limits.max_body_bytes = limit;
        pace::http2::connection client(std::move(secured), authority, limits);
        co_return co_await exchange(client, std::move(request));
    }
    pace::http1::basic_connection<pace::tls::stream> client(std::move(secured), bounds);
    co_return co_await exchange(client, std::move(request));
}
} // namespace

http_publisher::http_publisher(std::string tag, reverse_proxy_options options, session_handler& handler)
    : options_(std::move(options))
    , tag_(std::move(tag))
    , handler_(handler)
{
}

void http_publisher::publish(reverse_proxy_options options) noexcept
{
    options_ = std::move(options);
}

pace::http::handler http_publisher::requests(const pace::tcp::endpoint& peer)
{
    const target source{detail::unmap_ipv4(peer.address), peer.port};
    return [this, source, connection = next_connection_id()](pace::http::request request)
    { return respond(std::move(request), source, connection); };
}

pace::task<pace::http::response> http_publisher::respond(
    pace::http::request request,
    target source,
    std::uint64_t connection
)
{
    const auto alt_svc = options_.alt_svc;
    auto response = co_await dispatch(std::move(request), std::move(source), connection);
    if (!alt_svc.empty())
    {
        response.headers.push_back({"Alt-Svc", alt_svc});
    }
    co_return response;
}

const http_destination* http_publisher::match(std::string_view host, std::string_view path) const
{
    for (const auto& route : options_.routes)
    {
        if (!route.host.empty() && route.host != host)
        {
            continue;
        }
        if (route.path == "/" || path == route.path || (path.starts_with(route.path) && path[route.path.size()] == '/'))
        {
            return &route.destination;
        }
    }
    return options_.fallback ? &*options_.fallback : nullptr;
}

pace::task<pace::http::response> http_publisher::dispatch(
    pace::http::request request,
    target source,
    std::uint64_t connection
)
{
    if (iequals(request.method, "CONNECT") || !request.connect_protocol.empty())
    {
        co_return pace::http::text("Method Not Allowed\n", 405);
    }
    if (request.form != pace::http::target_form::origin || request.target.contains('#')
        || !request.header("upgrade").empty())
    {
        co_return pace::http::text("Bad Request\n", 400);
    }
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
    // Copy the service handle before suspending. Reload may replace the entire route table.
    if (backend->files)
    {
        auto files = *backend->files;
        auto response = co_await files(std::move(request));
        if (response.header("x-content-type-options").empty())
        {
            response.headers.push_back({"X-Content-Type-Options", "nosniff"});
        }
        co_return response;
    }
    const auto protocol = backend->protocol;
    session_meta session{
        .id = next_session_id(),
        .inbound_tag = tag_,
        .inbound_type = "reverse_proxy",
        .transport = protocol == detail::backend_protocol::h3 ? network::udp : network::tcp,
        .source = source,
        .destination = backend->address,
        .fixed_destination = true,
        .connection_id = connection,
    };
    try
    {
        co_return co_await pace::with_deadline(
            pace::deadline::after(30s),
            forward(handler_, std::move(request), std::move(session), std::move(*host), protocol, options_.trust)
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

} // namespace tau::edge::services::gateway
