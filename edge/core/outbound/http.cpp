#include <pace/proxy/client.hpp>
#include <pace/runtime/operation.hpp>

#include <format>
#include <optional>
#include <stdexcept>
#include <system_error>
#include <utility>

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

pace::task<std::unique_ptr<stream>> tunnel(
    outbound& detour,
    session_meta hop,
    pace::proxy::address destination,
    const http_options& options
)
{
    auto connection = co_await detour.connect(hop);
    if (options.tls.enabled)
    {
        connection = co_await detail::start_tls(std::move(connection), options.tls, options.server.host);
    }
    std::optional<pace::proxy::credentials> login;
    if (!options.username.empty())
    {
        login.emplace(options.username, options.password);
    }
    pace::http::header_map fields;
    for (const auto& [name, value] : options.headers)
    {
        fields.push_back({name, value});
    }
    pace::proxy::handshake_options limits;
    limits.request_timeout = options.connect_timeout;
    try
    {
        auto tunnel = co_await pace::proxy::http_connect(
            pace::any_stream(detail::owned_stream(std::move(connection))),
            std::move(destination),
            std::move(login),
            limits,
            std::move(fields)
        );
        co_return make_stream(std::move(tunnel));
    }
    catch (const pace::proxy::connect_refused& error)
    {
        const auto code = error.status() == 407 || error.status() == 403 ? std::errc::permission_denied
                                                                         : std::errc::connection_refused;
        throw std::system_error(std::make_error_code(code), std::format("HTTP proxy returned {}", error.status()));
    }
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
            {session.destination.host, session.destination.port},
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
