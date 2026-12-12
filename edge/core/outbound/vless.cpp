#include <pace/runtime/operation.hpp>

#include <stdexcept>
#include <system_error>
#include <utility>

#include <edge/core/detail/owned_stream.hpp>
#include <edge/core/detail/proxy_types.hpp>
#include <edge/core/outbound/direct.hpp>
#include <edge/core/outbound/proxy_io.hpp>
#include <edge/core/outbound/vless.hpp>
#include <tau/proxy/vless/tls.hpp>

namespace tau::edge
{
namespace
{
tau::proxy::vless::client_options client_options_of(const vless_options& options)
{
    if (options.flow == tau::proxy::vless::flow_vision && !options.tls.enabled)
    {
        throw std::invalid_argument("vless outbound: the xtls-rprx-vision flow needs TLS 1.3");
    }
    tau::proxy::vless::client_options settings;
    settings.id = options.id;
    settings.flow = options.flow;
    settings.packet_encoding = options.packet_encoding;
    return settings;
}

pace::task<std::unique_ptr<stream>> reach(
    outbound& detour,
    session_meta hop,
    const outbound_tls_options& tls,
    std::string server_host
)
{
    auto connection = co_await detour.connect(hop);
    if (tls.enabled)
    {
        connection = co_await detail::start_tls(std::move(connection), tls, std::move(server_host));
    }
    co_return connection;
}

tau::proxy::destination destination_of(const session_meta& session)
{
    if (session.destination.host.empty() || session.destination.port == 0)
    {
        throw std::system_error(std::make_error_code(std::errc::invalid_argument), "vless: no destination");
    }
    return detail::to_destination(session.destination);
}
} // namespace

vless_outbound::vless_outbound(std::string tag, vless_options options, outbound* detour)
    : tag_(std::move(tag))
    , options_(std::move(options))
    , client_(client_options_of(options_))
    , detour_(detour)
{
    if (tag_.empty())
    {
        throw std::invalid_argument("vless outbound: empty tag");
    }
    if (options_.server.host.empty() || options_.server.port == 0)
    {
        throw std::invalid_argument("vless outbound: server address and port are required");
    }
    if (options_.connect_timeout <= std::chrono::milliseconds::zero())
    {
        throw std::invalid_argument("vless outbound: connect_timeout must be positive");
    }
    if (!detour_)
    {
        own_detour_ = std::make_unique<direct_outbound>(tag_ + "/direct");
        detour_ = own_detour_.get();
    }
}

vless_outbound::~vless_outbound() = default;

std::string_view vless_outbound::tag() const noexcept
{
    return tag_;
}

pace::task<std::unique_ptr<stream>> vless_outbound::transport(const session_meta& session)
{
    auto hop = detail::hop_session(session, options_.server, network::tcp);
    co_return co_await pace::with_deadline(
        pace::deadline::after(options_.connect_timeout),
        reach(*detour_, std::move(hop), options_.tls, options_.server.host)
    );
}

pace::task<std::unique_ptr<tau::proxy::vless::xtls_connection>> vless_outbound::vision_transport(
    const session_meta& session
)
{
    auto hop = detail::hop_session(session, options_.server, network::tcp);
    co_return co_await pace::with_deadline(
        pace::deadline::after(options_.connect_timeout),
        [&]() -> pace::task<std::unique_ptr<tau::proxy::vless::xtls_connection>>
        {
            auto connection = co_await detour_->connect(hop);
            const auto& tls = options_.tls;
            co_return co_await tau::proxy::vless::start_tls13(
                detail::owned_stream(std::move(connection)),
                detail::make_client_tls_config(tls),
                pace::tls::role::client,
                tls.server_name.empty() ? options_.server.host : tls.server_name
            );
        }
    );
}

pace::task<std::unique_ptr<stream>> vless_outbound::connect(const session_meta& session)
{
    auto destination = destination_of(session);
    if (options_.flow == tau::proxy::vless::flow_vision)
    {
        auto opened = co_await client_.connect(co_await vision_transport(session), std::move(destination));
        co_return std::make_unique<detail::from_proxy_stream>(std::move(opened));
    }
    auto connection = co_await transport(session);
    std::unique_ptr<tau::proxy::stream> carrier = std::make_unique<detail::to_proxy_stream>(std::move(connection));
    auto opened = co_await client_.connect(std::move(carrier), std::move(destination));
    co_return std::make_unique<detail::from_proxy_stream>(std::move(opened));
}

pace::task<std::unique_ptr<datagram_session>> vless_outbound::open_datagram(const session_meta& session)
{
    auto destination = destination_of(session);
    if (options_.flow == tau::proxy::vless::flow_vision)
    {
        auto opened = co_await client_.open_datagram(co_await vision_transport(session), std::move(destination));
        co_return std::make_unique<detail::from_proxy_datagram>(std::move(opened));
    }
    auto connection = co_await transport(session);
    std::unique_ptr<tau::proxy::stream> carrier = std::make_unique<detail::to_proxy_stream>(std::move(connection));
    auto opened = co_await client_.open_datagram(std::move(carrier), std::move(destination));
    co_return std::make_unique<detail::from_proxy_datagram>(std::move(opened));
}
} // namespace tau::edge
