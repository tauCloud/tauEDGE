#include <pace/net/buffer.hpp>
#include <pace/runtime/operation.hpp>

#include <format>
#include <stdexcept>
#include <system_error>
#include <utility>

#include <edge/core/detail/session_text.hpp>
#include <edge/core/outbound/direct.hpp>
#include <edge/core/outbound/http.hpp>
#include <edge/core/outbound/proxy_io.hpp>

namespace tau::edge
{
namespace
{
bool has_line_break(std::string_view text)
{
    return text.find_first_of("\r\n") != std::string_view::npos;
}

std::string connect_request(const target& destination, const http_options& options, const std::string& authorization)
{
    const auto authority = detail::format_target(destination);
    std::string request = std::format("CONNECT {0} HTTP/1.1\r\nHost: {0}\r\n", authority);
    if (!authorization.empty())
    {
        request += std::format("Proxy-Authorization: {}\r\n", authorization);
    }
    for (const auto& [name, value] : options.headers)
    {
        request += std::format("{}: {}\r\n", name, value);
    }
    request += "\r\n";
    return request;
}

pace::task<std::unique_ptr<stream>> tunnel(
    outbound& detour,
    session_meta hop,
    std::string request,
    const http_options& options
)
{
    auto connection = co_await detour.connect(hop);
    if (options.tls.enabled)
    {
        connection = co_await detail::start_tls(std::move(connection), options.tls, options.server.host);
    }
    std::exception_ptr failure;
    try
    {
        co_await connection->write_all(pace::as_bytes(request));
        auto head = co_await detail::read_http_head(*connection);
        const auto status = detail::parse_http_status(head.text);
        if (status < 200 || status > 299)
        {
            const auto line = head.text.substr(0, head.text.find("\r\n"));
            const auto code =
                status == 407 || status == 403 ? std::errc::permission_denied : std::errc::connection_refused;
            throw std::system_error(std::make_error_code(code), std::format("HTTP proxy answered \"{}\"", line));
        }
        // Bytes the proxy sent after its answer (a server that speaks first) belong to the tunnel.
        co_return detail::with_replay(std::move(connection), std::move(head.extra));
    }
    catch (...)
    {
        failure = std::current_exception();
    }
    connection->close();
    std::rethrow_exception(failure);
}
} // namespace

http_outbound::http_outbound(std::string tag, http_options options, outbound* detour)
    : tag_(std::move(tag))
    , options_(std::move(options))
    , detour_(detour)
{
    if (tag_.empty())
    {
        throw std::invalid_argument("http outbound: empty tag");
    }
    if (options_.server.host.empty() || options_.server.port == 0)
    {
        throw std::invalid_argument("http outbound: server address and port are required");
    }
    if (options_.connect_timeout <= std::chrono::milliseconds::zero())
    {
        throw std::invalid_argument("http outbound: connect_timeout must be positive");
    }
    if (has_line_break(options_.username) || has_line_break(options_.password))
    {
        throw std::invalid_argument("http outbound: username and password must not contain CR or LF");
    }
    for (const auto& [name, value] : options_.headers)
    {
        if (name.empty() || has_line_break(name) || name.find(':') != std::string::npos || has_line_break(value))
        {
            throw std::invalid_argument(std::format("http outbound: invalid header \"{}\"", name));
        }
    }
    if (!options_.username.empty())
    {
        authorization_ = "Basic " + detail::base64(options_.username + ":" + options_.password);
    }
    if (!detour_)
    {
        own_detour_ = std::make_unique<direct_outbound>(tag_ + "/direct");
        detour_ = own_detour_.get();
    }
}

http_outbound::~http_outbound() = default;

std::string_view http_outbound::tag() const noexcept
{
    return tag_;
}

pace::task<std::unique_ptr<stream>> http_outbound::connect(const session_meta& session)
{
    if (session.destination.host.empty() || session.destination.port == 0)
    {
        throw std::system_error(std::make_error_code(std::errc::invalid_argument), "http: no TCP destination");
    }
    co_return co_await pace::with_deadline(
        pace::deadline::after(options_.connect_timeout),
        tunnel(
            *detour_,
            detail::hop_session(session, options_.server, network::tcp),
            connect_request(session.destination, options_, authorization_),
            options_
        )
    );
}

pace::task<std::unique_ptr<datagram_session>> http_outbound::open_datagram(const session_meta&)
{
    throw std::system_error(
        std::make_error_code(std::errc::operation_not_supported),
        std::format("http outbound \"{}\": HTTP CONNECT carries no UDP", tag_)
    );
    co_return nullptr;
}
} // namespace tau::edge
