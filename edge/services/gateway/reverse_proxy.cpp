#include <pace/http1/protocol.hpp>
#include <pace/runtime/ascii.hpp>
#include <pace/runtime/operation.hpp>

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
#include <edge/core/detail/publishing.hpp>
#include <edge/core/detail/session_text.hpp>
#include <edge/services/gateway/http_pool.hpp>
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

bool grpc_content_type(std::string_view value)
{
    auto type = value.substr(0, value.find_first_of("+; "));
    return iequals(type, "application/grpc");
}

// Both HTTP legs have their own framing. Remove fields nominated by *every* Connection header, including
// ones that occur before that header. Identity headers from untrusted clients cannot describe the next hop.
std::set<std::string> strip_headers(pace::http::header_map& fields, std::string* content_type = nullptr)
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
                   || name.starts_with("x-forwarded-") || name.starts_with("hysteria-");
        }
    );
    return removed;
}

void prepare_request(pace::http::request& request, bool websocket, bool grpc)
{
    const auto nominated = strip_headers(request.headers);
    request.connection.reset();
    request.version.clear();
    request.chunked = false;
    request.trailers.clear();
    if (websocket)
    {
        // Reject malformed offers before admitting a new upstream session.
        if (!nominated.contains("upgrade") || nominated.contains("close")
            || !pace::http1::valid_websocket_key(request.header("sec-websocket-key"))
            || request.header("sec-websocket-version") != "13")
        {
            throw std::invalid_argument("invalid WebSocket Upgrade");
        }
        request.headers.erase_if([](const auto& f) { return iequals(f.name, "sec-websocket-extensions"); });
        request.headers.push_back({"Upgrade", "websocket"});
        request.keep_alive = true;
    }
    else if (grpc)
    {
        request.headers.push_back({"te", "trailers"});
    }
}

void check_backend(const http_destination& backend)
{
    if (!backend.files && (backend.address.host.empty() || !backend.address.port))
    {
        throw std::invalid_argument("reverse_proxy: missing backend host or port");
    }
}

std::optional<std::size_t> content_length(std::string_view value)
{
    if (value.empty())
    {
        return {};
    }
    std::size_t length{};
    auto [end, error] = std::from_chars(value.data(), value.data() + value.size(), length);
    if (error != std::errc{} || end != value.data() + value.size())
    {
        throw pace::http::protocol_error("invalid content length");
    }
    return length;
}
} // namespace

void web_exchange::progress()
{
    timer = pace::this_context().call_after(30s, [source = stop] { source.request_timeout(); });
}

pace::task<std::string> web_exchange::upload()
{
    if (uploaded)
    {
        co_return std::string{};
    }
    auto chunk = co_await input.read();
    if (chunk.size() > upload_left)
    {
        bad_upload = true;
        throw pace::http::protocol_error(std::errc::message_size, "request limit");
    }
    upload_left -= chunk.size();
    uploaded = chunk.empty();
    progress();
    co_return chunk;
}

pace::task<pace::http::tunnel> web_exchange::accept_upgrade(pace::http::response response)
{
    const auto nominated = strip_headers(response.headers, &response.content_type);
    if (nominated.contains("sec-websocket-accept") || nominated.contains("sec-websocket-protocol"))
    {
        throw pace::http::protocol_error("hop-by-hop WebSocket negotiation");
    }
    response.headers.push_back({"Upgrade", "websocket"});
    committed = true;
    co_return co_await output.accept_tunnel(std::move(response));
}

pace::task<void> web_exchange::start(pace::http::response response)
{
    auto declared = content_length(response.header("content-length"));
    if (head || response.status == 204 || response.status == 205 || response.status == 304)
    {
        if (declared && response.status != 204 && response.status != 205)
        {
            response.representation_length = *declared;
        }
        declared = 0;
    }
    if (declared && *declared > download_left)
    {
        throw pace::http::protocol_error(std::errc::message_size, "response limit");
    }
    strip_headers(response.headers, &response.content_type);
    response.chunked = false;
    response.close = false;
    response.trailers.clear();
    if (!alt_svc.empty())
    {
        response.headers.push_back({"Alt-Svc", alt_svc});
    }
    committed = true;
    progress();
    co_await output.start(std::move(response), declared);
}

pace::task<void> web_exchange::write(std::string_view bytes)
{
    if (bytes.size() > download_left)
    {
        throw pace::http::protocol_error(std::errc::message_size, "response limit");
    }
    download_left -= bytes.size();
    co_await output.write(bytes);
    progress();
}

pace::http::header_map web_exchange::upload_trailers() const
{
    auto fields = input.trailers();
    strip_headers(fields);
    return fields;
}

pace::task<void> web_exchange::finish(pace::http::header_map trailers)
{
    std::string ignored;
    strip_headers(trailers, &ignored);
    co_await output.finish(std::move(trailers));
}

pace::task<void> web_exchange::reply(pace::http::response response)
{
    timer.cancel();
    if (!alt_svc.empty())
    {
        response.headers.push_back({"Alt-Svc", alt_svc});
    }
    auto bytes = std::exchange(response.body, {});
    co_await output.start(std::move(response), bytes.size());
    if (!head && !bytes.empty())
    {
        co_await output.write(bytes);
    }
}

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
    return [this, source, pool = std::make_shared<http_pool>()](
               pace::http::request request,
               pace::http::body_reader& input,
               pace::http::body_writer& output
           ) { return dispatch(std::move(request), source, *pool, input, output); };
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

pace::task<void> http_publisher::dispatch(
    pace::http::request request,
    target source,
    http_pool& pool,
    pace::http::body_reader& input,
    pace::http::body_writer& output
)
{
    web_exchange body{
        input,
        output,
        options_.alt_svc,
        request.method == "HEAD",
        content_length(request.header("content-length")),
        options_.max_request_bytes.value_or(SIZE_MAX),
        options_.max_response_bytes.value_or(SIZE_MAX)
    };
    if (request.version.starts_with("HTTP/1.") && !request.chunked && !body.length)
    {
        body.length = 0;
    }
    if (iequals(request.method, "CONNECT") || !request.connect_protocol.empty())
    {
        co_await body.reply(pace::http::text("Method Not Allowed\n", 405));
        co_return;
    }
    auto host = request_host(request.header("host"));
    const auto path =
        detail::canonical_route_path(std::string_view(request.target).substr(0, request.target.find('?')));
    if (!host || !path || request.form != pace::http::target_form::origin || request.target.contains('#'))
    {
        co_await body.reply(pace::http::text("Bad Request\n", 400));
        co_return;
    }
    const auto* backend = match(*host, *path);
    if (!backend)
    {
        co_await body.reply(pace::http::text("Not Found\n", 404));
        co_return;
    }
    using enum detail::backend_protocol;
    const bool websocket = request.headers.find("upgrade") != request.headers.end();
    const auto protocol = backend->protocol;
    body.grpc = grpc_content_type(request.header("content-type"));
    if ((websocket && (backend->files || (protocol != http && protocol != https)))
        || (body.grpc
            && (backend->files || request.version != "HTTP/2" || request.method != "POST"
                || (protocol != h2 && protocol != h2c))))
    {
        co_await body.reply(pace::http::text("Unsupported protocol for route\n", 400));
        co_return;
    }
    if (backend->files)
    {
        auto files = *backend->files;
        auto response = co_await files(std::move(request));
        if (response.header("x-content-type-options").empty())
        {
            response.headers.push_back({"X-Content-Type-Options", "nosniff"});
        }
        co_await body.reply(std::move(response));
        co_return;
    }
    if (body.length && *body.length > body.upload_left)
    {
        co_await body.reply(pace::http::text("Content Too Large\n", 413));
        co_return;
    }
    session_meta session{
        .id = next_session_id(),
        .inbound_tag = tag_,
        .inbound_type = "reverse_proxy",
        .transport = protocol == detail::backend_protocol::h3 ? network::udp : network::tcp,
        .source = std::move(source),
        .destination = backend->address,
        .fixed_destination = true,
        .connection_id = pool.connection,
    };
    auto failure = pace::http::text("Bad Gateway\n", 502);
    body.progress();
    try
    {
        prepare_request(request, websocket, body.grpc);
        co_await pace::with_cancellation(
            body.stop.token(),
            pool.forward(
                handler_,
                std::move(request),
                std::move(session),
                std::move(*host),
                protocol,
                options_.trust,
                body
            )
        );
        if (!body.uploaded)
        {
            input.abandon();
        }
        co_return;
    }
    catch (const std::system_error& error)
    {
        // After the head has gone out, signal truncation by closing/resetting the stream.
        if (body.committed)
        {
            throw;
        }
        if (body.bad_upload)
        {
            failure = pace::http::text("Content Too Large\n", 413);
        }
        else if (body.stop.token().cancelled() || error.code() == std::errc::timed_out)
        {
            failure = pace::http::text("Gateway Timeout\n", 504);
        }
        else if (error.code() == std::errc::permission_denied || error.code() == std::errc::operation_not_permitted)
        {
            failure = pace::http::text("Forbidden\n", 403);
        }
    }
    catch (const std::invalid_argument&)
    {
        if (body.committed)
        {
            throw;
        }
        failure = pace::http::text("Bad Request\n", 400);
    }
    (co_await pace::this_task::cancellation()).throw_if_cancelled();
    co_await body.reply(std::move(failure));
}

void prepare(reverse_proxy_options& options)
{
    if (options.h2c && (options.quic || options.credentials))
    {
        throw std::invalid_argument("reverse_proxy: h2c requires cleartext TCP");
    }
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
