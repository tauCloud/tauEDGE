#include <pace/net/any_stream.hpp>
#include <pace/runtime/ascii.hpp>
#include <pace/runtime/operation.hpp>
#include <pace/tls/stream.hpp>

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <format>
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
#include <edge/services/gateway/asset_cache.hpp>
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

// PACE handles hop-by-hop fields and framing. Also strip node credentials, untrusted identity
// and rewrite hints, including the underscore equivalents seen by CGI applications.
void filter_fields(pace::http::header_map& fields, bool response)
{
    static constexpr std::string_view managed[]{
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
    fields.erase_if(
        [&](const auto& field)
        {
            auto name = pace::ascii::to_lower(field.name);
            std::ranges::replace(name, '_', '-');
            return std::ranges::find(managed, name) != std::end(managed) || name.starts_with("proxy-")
                   || name.starts_with("x-forwarded-") || name.starts_with("hysteria-")
                   || (response ? name == "alt-svc" : name == "sec-websocket-extensions");
        }
    );
}

std::string_view scheme(detail::backend_protocol protocol)
{
    using enum detail::backend_protocol;
    switch (protocol)
    {
        case http:
            return "http";
        case https:
            return "https";
        case h2:
            return "h2";
        case h2c:
            return "h2c";
        case h3:
            return "h3";
    }
    throw std::invalid_argument("invalid backend protocol");
}

struct policy_denied : std::exception
{
};

// Lives through one invocation of the streaming handler. PACE owns the resulting transport,
// never a reference to this request, after it returns the connection to its pool.
struct request_policy
{
    session_handler& handler;
    site_statistics& counters;
    session_meta session;
    std::string host;
    std::shared_ptr<const pace::crypto::trust_store> trust;
    std::shared_ptr<const pace::crypto::credentials> upstream_identity;
    std::uint64_t upstream_generation;
    std::string alt_svc;
    std::optional<std::size_t> upload_limit;
    std::size_t download_limit;
    std::optional<http_origin> origin;
    // The incoming request may have been moved or destroyed by the time the response finishes.
    std::string origin_path;
    directory_entry::pointer entry;
    const std::shared_ptr<const pace::crypto::trust_store>& active_trust;
    std::shared_ptr<const pace::crypto::trust_store> accepted_trust;
    std::optional<std::int64_t> reader_expiry;
    std::optional<std::chrono::steady_clock::time_point> started{};
    bool completed = false;
    bool failed = false;
    bool denied = false;
    asset_exchange* exchange = nullptr;

    bool authorized() const
    {
        using namespace std::chrono;
        return active_trust == accepted_trust
               && (!reader_expiry || floor<seconds>(system_clock::now()).time_since_epoch().count() < *reader_expiry);
    }

    bool current() const
    {
        if (!authorized())
        {
            return false;
        }
        return !origin || (entry ? entry->current(*origin, origin_path) : handler.origin_current(*origin, origin_path));
    }

    ~request_policy()
    {
        if (!started)
        {
            return;
        }
        using namespace std::chrono;
        const auto us = static_cast<std::uint64_t>(duration_cast<microseconds>(steady_clock::now() - *started).count());
        const bool success = completed && !failed;
        --counters.pending;
        counters.upstream_us += us;
        if (!success)
        {
            ++counters.upstream_errors;
        }
        if (origin)
        {
            entry ? entry->finish(*origin, us, success) : handler.origin_finished(*origin, us, success);
        }
    }

    template <class Transport>
    pace::task<std::unique_ptr<Transport>> dial(
        pace::task<std::unique_ptr<Transport>> (session_handler::*connect)(session_meta, std::string)
    )
    {
        if (!current())
        {
            throw std::system_error(std::make_error_code(std::errc::host_unreachable));
        }
        auto attempt = session;
        attempt.id = next_session_id();
        try
        {
            auto transport = co_await (handler.*connect)(std::move(attempt), host);
            if (!transport)
            {
                throw std::system_error(std::make_error_code(std::errc::connection_refused));
            }
            co_return transport;
        }
        catch (const std::system_error& error)
        {
            denied = error.code() == std::errc::permission_denied || error.code() == std::errc::operation_not_permitted;
            throw;
        }
    }

    pace::task<pace::any_stream> connect(const pace::gateway::upstream_target& upstream)
    {
        if (upstream_identity
            && (!upstream.secure || !iequals(upstream.host, session.destination.host)
                || upstream.port != session.destination.port))
        {
            throw std::invalid_argument("reverse_proxy: unexpected peer origin");
        }
        detail::owned_stream transport(co_await dial(&session_handler::connect_stream));
        if (!upstream.secure)
        {
            co_return pace::any_stream(std::move(transport));
        }
        pace::tls::config tls;
        tls.trust = trust;
        tls.identity = upstream_identity;
        tls.alpn = {upstream.protocol == pace::gateway::upstream_protocol::http2 ? "h2" : "http/1.1"};
        pace::tls::stream secured(std::move(transport), std::move(tls), pace::tls::role::client);
        co_await secured.handshake(upstream.host);
        co_return pace::any_stream(std::move(secured));
    }

    pace::task<pace::quic::connection_base> connect_quic()
    {
        pace::tls::config tls;
        tls.trust = trust;
        tls.alpn = {"h3"};
        auto path = co_await dial(&session_handler::connect_datagram);
        co_return co_await detail::connect_quic(std::move(path), session.destination, std::move(tls));
    }

    pace::task<pace::gateway::upstream_route> route(const pace::http::request& request)
    {
        pace::gateway::upstream_route route;
        try
        {
            const auto scope = co_await handler.authorize_http(session, host);
            // The policy check or request body may span a reload or the end of a grant.
            if (!authorized())
            {
                route.rejection = pace::http::text("Forbidden\n", 403);
                co_return route;
            }
            if (!current())
            {
                route.rejection = pace::http::text("Origin changed\n", 503);
                co_return route;
            }
            if (scope)
            {
                route.reuse_scope = std::format(
                    "{}:{}:{}:{}:{}",
                    session.connection_id,
                    upstream_generation,
                    scope->generation,
                    origin ? origin->site_version : 0,
                    host
                );
                if (exchange)
                {
                    route.rejection = exchange->lookup(*scope, session, origin, request);
                    if (route.rejection)
                    {
                        co_return route;
                    }
                }
            }
        }
        catch (const std::system_error& error)
        {
            if (error.code() != std::errc::permission_denied)
            {
                throw;
            }
            route.rejection = pace::http::text("Forbidden\n", 403);
            if (!alt_svc.empty())
            {
                route.rejection->headers.push_back({"Alt-Svc", alt_svc});
            }
            co_return route;
        }
        // Multiple requests can select the same origin before their request bodies end.
        // Reserve the slot again at admission; a cache hit consumes no upstream capacity.
        if (origin && !(entry ? entry->start(*origin) : handler.origin_started(*origin)))
        {
            route.rejection = pace::http::text("Origin busy\n", 503);
            co_return route;
        }
        started = std::chrono::steady_clock::now();
        ++counters.pending;
        ++counters.upstream_requests;
        route.max_request_bytes = upload_limit;
        route.max_response_bytes = download_limit;
        route.connect = [this](const auto& upstream) { return connect(upstream); };
        route.connect_quic = [this](const auto&) { return connect_quic(); };
        route.response_headers = [this](unsigned status, pace::http::header_map& fields)
        {
            // PACE maps all failed dials to 502. Translate only a local policy refusal before commit.
            if (denied)
            {
                throw policy_denied{};
            }
            failed = failed || status >= 500;
            filter_fields(fields, true);
            if (status >= 200 && !alt_svc.empty())
            {
                fields.push_back({"Alt-Svc", alt_svc});
            }
        };
        co_return route;
    }
};
} // namespace

class web_proxy
{
    // Private to this handler. Carry the per-request decision through PACE's route callback
    // without sharing mutable state between concurrent streams or adding any wire headers.
    struct context : pace::http::connection_info
    {
        request_policy& policy;
    };

    static pace::http::handler make_handler(const http_destination& backend)
    {
        pace::gateway::reverse_proxy_options options;
        options.strip_prefix = false;
        // HTTP/1 reuse scopes are bound to downstream connections. Keep
        // PACE's smaller idle pool so retired clients do not pin 64 sockets.
        // Multiplexed pools also use this limit for active reuse scopes.
        using enum detail::backend_protocol;
        if (backend.protocol == h2 || backend.protocol == h2c || backend.protocol == h3)
        {
            options.max_idle_connections = options.max_connections;
        }
        options.max_response_bytes = SIZE_MAX;
        options.stream_idle_timeout = 30s;
        options.tunnel_idle_timeout = 10min;
        options.fail_timeout = 0s;
        options.route = [](const pace::http::request& request) -> pace::task<pace::gateway::upstream_route>
        { return static_cast<const context&>(*request.connection).policy.route(request); };
        auto url = std::format("{}://{}", scheme(backend.protocol), detail::format_target(backend.address));
        return pace::gateway::reverse_proxy("/", {url}, std::move(options)).as_handler();
    }

    pace::http::handler handler_;

public:
    explicit web_proxy(const http_destination& backend)
        : handler_(make_handler(backend))
    {
    }

    pace::task<void> serve(
        pace::http::request request,
        request_policy& policy,
        pace::http::body_reader& input,
        pace::http::body_writer& output
    ) const
    {
        request.connection = std::make_shared<context>(
            context{request.connection ? *request.connection : pace::http::connection_info{}, policy}
        );
        // handler::operator() is buffered. Select the same streaming entry as PACE's server.
        auto* stream = pace::http::detail::select_stream(handler_, request);
        if (!stream)
        {
            throw std::logic_error("reverse proxy requires a streaming handler");
        }
        co_await (*stream)(std::move(request), input, output);
        policy.completed = true;
    }
};

namespace
{
void prepare_backend(http_destination& backend)
{
    backend.tags.clear();
    for (const auto& tunnel : backend.tunnels)
    {
        backend.tags.push_back(tunnel.tag);
    }
    if (backend.files || !backend.tunnels.empty())
    {
        return;
    }
    if (backend.address.host.empty() || !backend.address.port)
    {
        throw std::invalid_argument("reverse_proxy: missing backend host or port");
    }
    backend.proxy = std::make_shared<web_proxy>(backend);
}
} // namespace

http_publisher::http_publisher(std::string tag, reverse_proxy_options options, session_handler& handler)
    : options_(std::move(options))
    , tag_(std::move(tag))
    , handler_(handler)
{
}

site_statistics http_publisher::statistics() const
{
    auto result = counters_;
    const auto add = [&](const http_destination& destination)
    {
        if (destination.cache)
        {
            const auto stats = destination.cache->storage();
            result.cache_bytes += stats.bytes;
            result.cache_entries += stats.entries;
        }
    };
    if (options_.fallback)
    {
        add(*options_.fallback);
    }
    for (const auto& route : options_.routes)
    {
        add(route.destination);
    }
    return result;
}

void http_publisher::publish(reverse_proxy_options options) noexcept
{
    // PACE keeps worker state for each used service until the listening context stops.
    // Keep unchanged services across reloads. The new generation still gets fresh transports.
    // A reload can rotate a PEM in place without changing the route generation.
    if (options_.upstream_identity || options.upstream_identity || options_.trust || options.trust)
    {
        ++upstream_generation_;
    }
    auto retain = [](http_destination& next, const http_destination& prior)
    {
        if (next.proxy && prior.proxy && next.protocol == prior.protocol && next.address == prior.address)
        {
            next.proxy = prior.proxy;
        }
        for (auto& candidate : next.tunnels)
        {
            if (auto found = std::ranges::find(prior.tunnels, candidate.tag, &tunnel_origin::tag);
                found != prior.tunnels.end())
            {
                candidate.address = std::move(found->address);
                candidate.proxy = std::move(found->proxy);
            }
        }
    };
    if (options.fallback && options_.fallback)
    {
        retain(*options.fallback, *options_.fallback);
    }
    for (std::size_t i = 0; i < std::min(options.routes.size(), options_.routes.size()); ++i)
    {
        retain(options.routes[i].destination, options_.routes[i].destination);
    }
    // Retire outstanding requests before publishing new grants. Carry version
    // watermarks and admission counters across a reload only for identical grants.
    for (const auto& [tag, prior] : options_.subscriptions)
    {
        prior->retire();
        if (auto next = options.subscriptions.find(tag); next != options.subscriptions.end())
        {
            next->second->inherit(*prior);
        }
    }
    options_ = std::move(options);
}

pace::http::handler http_publisher::requests(const pace::tcp::endpoint& peer, std::optional<peer_key> identity)
{
    const target source{detail::unmap_ipv4(peer.address), peer.port};
    return [this, source, identity, connection = next_connection_id(), client_trust = options_.client_trust](
               pace::http::request request,
               pace::http::body_reader& input,
               pace::http::body_writer& output
           ) { return dispatch(std::move(request), source, connection, identity, client_trust, input, output); };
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
    std::uint64_t connection,
    std::optional<peer_key> identity,
    std::shared_ptr<const pace::crypto::trust_store> client_trust,
    pace::http::body_reader& input,
    pace::http::body_writer& output
)
{
    auto reply =
        [&, head = request.method == "HEAD", alt = options_.alt_svc](pace::http::response response) -> pace::task<void>
    {
        if (!alt.empty())
        {
            response.headers.push_back({"Alt-Svc", alt});
        }
        auto bytes = std::exchange(response.body, {});
        co_await output.start(std::move(response), bytes.size());
        if (!head && !bytes.empty())
        {
            co_await output.write(bytes);
        }
    };
    // An open HTTP/1.1 or HTTP/2 connection cannot inherit a new peer policy.
    // Require a fresh TLS handshake before serving even a static file or cache hit.
    if (client_trust != options_.client_trust)
    {
        co_await reply(pace::http::text("Peer trust changed, reconnect\n", 403));
        co_return;
    }
    if (iequals(request.method, "CONNECT") || !request.connect_protocol.empty())
    {
        co_await reply(pace::http::text("Method Not Allowed\n", 405));
        co_return;
    }
    auto host = request_host(request.header("host"));
    const auto path =
        detail::canonical_route_path(std::string_view(request.target).substr(0, request.target.find('?')));
    if (!host || !path || request.form != pace::http::target_form::origin || request.target.contains('#'))
    {
        co_await reply(pace::http::text("Bad Request\n", 400));
        co_return;
    }
    const auto* backend = match(*host, *path);
    if (!backend)
    {
        co_await reply(pace::http::text("Not Found\n", 404));
        co_return;
    }
    using enum detail::backend_protocol;
    const bool websocket = request.headers.find("upgrade") != request.headers.end();
    // Grants apply to the matched route. Never fall through to a broader route after a denial.
    std::optional<std::int64_t> reader_expiry;
    if (!backend->readers.empty())
    {
        const auto reader = identity ? backend->readers.find(*identity) : backend->readers.end();
        const auto now =
            std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now()).time_since_epoch().count();
        if (reader == backend->readers.end() || (reader->second.expires_at && now >= *reader->second.expires_at)
            || (request.method != "GET" && request.method != "HEAD") || websocket)
        {
            co_await reply(pace::http::text("Forbidden\n", 403));
            co_return;
        }
        reader_expiry = reader->second.expires_at;
    }
    const auto protocol = backend->protocol;
    const bool grpc = grpc_content_type(request.header("content-type"));
    if ((websocket && (backend->files || (protocol != http && protocol != https)))
        || (grpc
            && (backend->files || request.version != "HTTP/2" || request.method != "POST"
                || (protocol != h2 && protocol != h2c))))
    {
        co_await reply(pace::http::text("Unsupported protocol for route\n", 400));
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
        co_await reply(std::move(response));
        co_return;
    }
    auto proxy = backend->proxy;
    auto address = backend->address;
    std::optional<http_origin> origin;
    if (!backend->tunnels.empty())
    {
        // Re-evaluate membership on every request, even on a warm downstream connection.
        // Once selected, never replay a failed request to another origin.
        origin = backend->directory.empty()
                     ? handler_.select_origin(backend->tags, *path)
                     : directory_entry::select(backend->directory, *path, handler_.local_region());
        const auto selected =
            origin ? std::ranges::find(backend->tunnels, origin->tag, &tunnel_origin::tag) : backend->tunnels.end();
        if (selected == backend->tunnels.end())
        {
            co_await reply(pace::http::text("No registered origin\n", 503));
            co_return;
        }
        if (!selected->proxy || selected->address != origin->address)
        {
            http_destination local;
            local.address = origin->address;
            selected->proxy = std::make_shared<web_proxy>(local);
            selected->address = origin->address;
        }
        if (!backend->last_tunnel.empty() && backend->last_tunnel != origin->tag)
        {
            ++counters_.switches;
        }
        backend->last_tunnel = origin->tag;
        address = origin->address;
        proxy = selected->proxy;
    }
    auto limit = options_.max_response_bytes.value_or(SIZE_MAX);
    if (websocket)
    {
        limit = std::min<std::size_t>(limit, 1024 * 1024);
    }
    request_policy policy{
        handler_,
        counters_,
        {.inbound_tag = tag_,
         .inbound_type = "reverse_proxy",
         .transport = protocol == h3 ? network::udp : network::tcp,
         .source = std::move(source),
         .destination = std::move(address),
         .fixed_destination = true,
         .registered_origin = origin ? origin->tag : std::string{},
         .connection_id = connection},
        std::move(*host),
        options_.trust,
        options_.upstream_identity,
        upstream_generation_,
        options_.alt_svc,
        options_.max_request_bytes,
        limit,
        origin,
        origin ? std::string(*path) : std::string{},
        backend->directory.empty() ? nullptr : options_.subscriptions.at(origin->tag),
        options_.client_trust,
        std::move(client_trust),
        reader_expiry
    };
    auto cache = backend->cache;
    const bool eligible = cache && asset_exchange::eligible(request);
    filter_fields(request.headers, false);
    try
    {
        if (eligible)
        {
            // A GET can still carry unframed DATA on HTTP/2 and HTTP/3. Replay the first
            // read to PACE on a miss, preserving bodies and trailers on uncacheable GETs.
            auto first = co_await input.read();
            const bool empty = first.empty();
            auto replay = pace::http::detail::body_access::reader(
                [&input, &first, empty]() -> pace::task<std::string>
                {
                    if (empty || !first.empty())
                    {
                        co_return std::exchange(first, {});
                    }
                    co_return co_await input.read();
                },
                input.trailers(),
                [&input] { input.abandon(); },
                input.buffered_limit()
            );
            if (!empty || !input.trailers().empty())
            {
                co_await proxy->serve(std::move(request), policy, replay, output);
                co_return;
            }
            asset_exchange exchange(*cache, counters_);
            policy.exchange = &exchange;
            auto observed = exchange.observe(output);
            co_await proxy->serve(std::move(request), policy, replay, observed);
            exchange.commit(policy.current());
            co_return;
        }
        co_await proxy->serve(std::move(request), policy, input, output);
        co_return;
    }
    catch (const policy_denied&)
    {
    }
    co_await reply(pace::http::text("Forbidden\n", 403));
}

void prepare(reverse_proxy_options& options)
{
    if (options.client_trust && (!options.credentials || options.quic || !options.alt_svc.empty()))
    {
        throw std::invalid_argument("reverse_proxy: client authentication requires a dedicated TLS TCP listener");
    }
    if (options.upstream_identity)
    {
        if (!options.trust || options.quic || !options.alt_svc.empty()
            || options.routes.size() + options.fallback.has_value() != 1)
        {
            throw std::invalid_argument("reverse_proxy: client identity requires one trusted TLS origin");
        }
        const auto& peer = options.fallback ? *options.fallback : options.routes.front().destination;
        if (peer.files || !peer.tunnels.empty()
            || (peer.protocol != detail::backend_protocol::https && peer.protocol != detail::backend_protocol::h2))
        {
            throw std::invalid_argument("reverse_proxy: client identity requires an HTTPS or h2 origin");
        }
    }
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
        prepare_backend(*options.fallback);
    }
    const auto restricted =
        std::ranges::any_of(options.routes, [](const auto& route) { return !route.destination.readers.empty(); });
    if ((options.fallback && !options.fallback->readers.empty())
        || (restricted && (!options.client_trust || options.fallback)))
    {
        throw std::invalid_argument("reverse_proxy: reader grants require a dedicated mTLS route");
    }
    std::map<peer_key, std::string> identities;
    std::set<std::pair<std::string, std::string>> seen;
    for (auto& route : options.routes)
    {
        if (restricted && route.destination.readers.empty())
        {
            throw std::invalid_argument("reverse_proxy: a restricted listener requires readers on every route");
        }
        for (const auto& [key, reader] : route.destination.readers)
        {
            if (identities.emplace(key, reader.node).first->second != reader.node)
            {
                throw std::invalid_argument("reverse_proxy: one public key cannot identify two nodes");
            }
        }
        prepare_backend(route.destination);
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
