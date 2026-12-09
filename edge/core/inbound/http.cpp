#include <pace/http/body.hpp>
#include <pace/http/router.hpp>
#include <pace/http/types.hpp>
#include <pace/http1/protocol.hpp>
#include <pace/runtime/ascii.hpp>

#include <algorithm>
#include <array>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include <edge/core/inbound/detail/protocols.hpp>
#include <edge/core/inbound/http.hpp>
#include <edge/core/stream.hpp>

// PACE's HTTP/1 server parses and validates the requests (limits, framing, smuggling checks) and hands the
// connection over: accept_tunnel() for CONNECT, takeover() for forwarded requests. PACE has no HTTP proxy server
// that hands out (stream, target, user) instead of answering itself; TabNahida/PACE#51 asks for one, and for the
// details worked around here (the original request-target form, an owned tunnel, base64).

namespace tau::edge
{
namespace
{
using pace::ascii::iequals;

/// What the requests of one connection share.
struct http_connection
{
    const detail::inbound_context& inbound;
    target source;
    /// The user the last admitted request authenticated as.
    std::string user;
};

/// A tunnel taken from PACE's HTTP/1 server, which first delivers `prefix` (the rewritten request head of a
/// forwarded request). Borrowed from the server's connection task: valid until the handler returns.
class tunnel_stream final : public stream
{
public:
    tunnel_stream(pace::http::tunnel tunnel, std::string prefix)
        : tunnel_(std::move(tunnel))
        , prefix_(std::move(prefix))
    {
    }

    pace::task<std::size_t> read_some(std::span<std::byte> buffer) override
    {
        if (offset_ < prefix_.size() && !buffer.empty())
        {
            const auto count = std::min(buffer.size(), prefix_.size() - offset_);
            std::copy_n(reinterpret_cast<const std::byte*>(prefix_.data()) + offset_, count, buffer.begin());
            offset_ += count;
            return ready(count);
        }
        return tunnel_.read_some(buffer);
    }

    pace::task<void> write_all(std::span<const std::byte> bytes) override
    {
        return tunnel_.write_all(bytes);
    }

    pace::task<void> shutdown_write() override
    {
        return tunnel_.shutdown_write();
    }

    void close() noexcept override
    {
        tunnel_.close();
    }

    [[nodiscard]] pace::io_context& context() const noexcept override
    {
        return tunnel_.context();
    }

private:
    static pace::task<std::size_t> ready(std::size_t count)
    {
        co_return count;
    }

    pace::http::tunnel tunnel_;
    std::string prefix_;
    std::size_t offset_ = 0;
};

std::string_view trim(std::string_view text) noexcept
{
    while (!text.empty() && (text.front() == ' ' || text.front() == '\t'))
    {
        text.remove_prefix(1);
    }
    while (!text.empty() && (text.back() == ' ' || text.back() == '\t'))
    {
        text.remove_suffix(1);
    }
    return text;
}

/// The user a `Proxy-Authorization: Basic …` value names, when it is one of `users`.
std::optional<std::string> authorized_user(std::string_view value, const std::vector<proxy_user>& users)
{
    value = trim(value);
    constexpr std::string_view scheme = "basic";
    if (value.size() <= scheme.size() || !iequals(value.substr(0, scheme.size()), scheme)
        || (value[scheme.size()] != ' ' && value[scheme.size()] != '\t'))
    {
        return std::nullopt;
    }
    const auto decoded = detail::decode_base64(trim(value.substr(scheme.size())));
    if (!decoded)
    {
        return std::nullopt;
    }
    const auto colon = decoded->find(':');
    if (colon == std::string::npos)
    {
        return std::nullopt;
    }
    auto username = decoded->substr(0, colon);
    if (!detail::check_user(users, username, std::string_view(*decoded).substr(colon + 1)))
    {
        return std::nullopt;
    }
    return username;
}

pace::http::response proxy_authentication_required()
{
    pace::http::response answer{
        .status = 407,
        .body = "Proxy Authentication Required\n",
        .close = true,
    };
    answer.headers.push_back({"Proxy-Authenticate", R"(Basic realm="tauEDGE")"});
    return answer;
}

/// A short answer that closes the connection.
pace::task<void> respond(const pace::http::body_writer& writer, unsigned status, std::string text)
{
    co_await writer.start(pace::http::response{.status = status, .close = true}, text.size());
    co_await writer.write(text);
}

/// Lowercase comma-separated tokens of every Connection field.
std::vector<std::string> connection_tokens(const pace::http::header_map& headers)
{
    std::vector<std::string> tokens;
    for (const auto& field : headers)
    {
        if (!iequals(field.name, "connection"))
        {
            continue;
        }
        std::string_view rest = field.value;
        while (!rest.empty())
        {
            const auto comma = rest.find(',');
            auto token = trim(rest.substr(0, comma));
            if (!token.empty())
            {
                std::string lower(token);
                std::ranges::transform(lower, lower.begin(), [](char c) { return pace::ascii::to_lower(c); });
                tokens.push_back(std::move(lower));
            }
            rest = comma == std::string_view::npos ? std::string_view{} : rest.substr(comma + 1);
        }
    }
    return tokens;
}

/// The request head in origin form for the origin server: hop-by-hop and proxy fields removed, and
/// `Connection: close` (or `Connection: Upgrade` for an upgrade) added. The framing fields stay, since the body
/// follows unchanged.
std::string origin_form_head(const pace::http::request& request)
{
    const auto named = connection_tokens(request.headers);
    const bool upgrade = !request.header("Upgrade").empty() && std::ranges::find(named, "upgrade") != named.end();
    constexpr std::array<std::string_view, 6> hop_by_hop{
        "connection",
        "proxy-connection",
        "keep-alive",
        "proxy-authorization",
        "proxy-authenticate",
        "te",
    };
    std::string head = request.method + ' ' + request.target + ' ' + request.version + "\r\n";
    for (const auto& field : request.headers)
    {
        const bool removed =
            std::ranges::any_of(hop_by_hop, [&](std::string_view name) { return iequals(field.name, name); })
            || (iequals(field.name, "upgrade") && !upgrade)
            || (!iequals(field.name, "upgrade")
                && std::ranges::any_of(named, [&](const std::string& name) { return iequals(field.name, name); }));
        if (!removed)
        {
            head.append(field.name).append(": ").append(field.value).append("\r\n");
        }
    }
    head.append(upgrade ? "Connection: Upgrade\r\n\r\n" : "Connection: close\r\n\r\n");
    return head;
}

pace::task<void> handle_request(
    http_connection& connection,
    pace::http::request request,
    pace::http::body_reader&,
    pace::http::body_writer& writer
)
{
    const auto& inbound = connection.inbound;
    session_meta meta{
        .inbound_tag = inbound.options.tag,
        .inbound_type = std::string(inbound.type),
        .transport = network::tcp,
        .source = connection.source,
        .user = connection.user,
    };
    if (request.method == "CONNECT")
    {
        auto destination = detail::parse_authority(request.target, 0);
        if (!destination)
        {
            co_await respond(writer, 400, "Bad CONNECT target\n");
            co_return;
        }
        // 200 before the handler connects, as sing-box does (see http.hpp).
        auto tunnel = co_await writer.accept_tunnel(pace::http::response{.status = 200});
        meta.id = next_session_id();
        meta.destination = std::move(*destination);
        co_await inbound.handler.handle_stream(
            std::move(meta),
            std::make_unique<tunnel_stream>(std::move(tunnel), std::string{})
        );
        co_return;
    }

    // PACE reports an absolute-form https:// target through the request's default authority port.
    if (request.connection && request.connection->authority_default_port == 443)
    {
        co_await respond(writer, 400, "Use CONNECT for https\n");
        co_return;
    }
    auto destination = detail::parse_authority(request.header("Host"), 80);
    if (!destination)
    {
        co_await respond(writer, 400, "Missing or bad Host\n");
        co_return;
    }
    auto head = origin_form_head(request);
    auto tunnel = co_await writer.takeover(); // the body and everything after it, unparsed
    meta.id = next_session_id();
    meta.destination = std::move(*destination);
    co_await inbound.handler.handle_stream(
        std::move(meta),
        std::make_unique<tunnel_stream>(std::move(tunnel), std::move(head))
    );
}
} // namespace

namespace detail
{
pace::task<void> serve_http(
    const inbound_context& inbound,
    pace::tcp::stream client,
    std::span<const std::byte> pre_read,
    pace::deadline handshake
)
{
    http_connection connection{
        .inbound = inbound,
        .source = {.host = unmap_ipv4(client.remote_endpoint().address), .port = client.remote_endpoint().port},
        .user = {},
    };
    pace::http1::server_options server;
    server.header_timeout = remaining(handshake);
    server.request_timeout = remaining(handshake);
    if (!inbound.options.users.empty())
    {
        server.admit = [state = &connection](const pace::http1::request_head& head) -> pace::http1::admission
        {
            auto user = authorized_user(head.header("Proxy-Authorization"), state->inbound.options.users);
            if (!user)
            {
                return pace::http1::admission::reject(proxy_authentication_required());
            }
            state->user = std::move(*user);
            return pace::http1::admission::accept();
        };
    }
    pace::http::handler handle(
        [state =
             &connection](pace::http::request request, pace::http::body_reader& reader, pace::http::body_writer& writer)
        { return handle_request(*state, std::move(request), reader, writer); }
    );
    co_await pace::http1::serve_connection(std::move(client), std::move(handle), std::move(server), pre_read);
}
} // namespace detail

http_inbound::http_inbound(pace::io_context& io, proxy_inbound_options options, session_handler& handler)
    : proxy_inbound(io, std::move(options), handler, "http")
{
}

pace::task<void> http_inbound::serve(pace::tcp::stream client, pace::deadline handshake)
{
    const detail::inbound_context inbound{options(), handler(), type()};
    co_await detail::serve_http(inbound, std::move(client), {}, handshake);
}
} // namespace tau::edge
