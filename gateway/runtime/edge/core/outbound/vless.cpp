#include <pace/runtime/operation.hpp>

#include <edge/core/detail/proxy_types.hpp>
#include <edge/core/outbound/proxy_io.hpp>
#include <edge/core/outbound/vless.hpp>

namespace tau::edge
{
vless_outbound::vless_outbound(std::string tag, vless_options options, outbound* detour)
    : tag_(std::move(tag))
    , options_(std::move(options))
    , client_({.id = options_.id, .flow = {}})
    , detour_(detour)
{
    if (tag_.empty() || !options_.server.port || options_.tls.insecure || !options_.tls.enabled
        || options_.connect_timeout.count() <= 0)
    {
        throw std::invalid_argument("invalid VLESS gateway or TLS settings");
    }
    (void)detail::to_destination(options_.server);
    tls_ = detail::make_client_tls_config(options_.tls);
    if ((!options_.tls.certificate_path.empty() || !options_.tls.certificate_pem.empty()) && !tls_.trust)
    {
        throw std::invalid_argument("empty VLESS CA file");
    }
    if (options_.tls.server_name.empty())
    {
        options_.tls.server_name = options_.server.host;
    }
    if (!detour_)
    {
        direct_ = std::make_unique<direct_outbound>(tag_ + "/direct");
        detour_ = direct_.get();
    }
}

pace::task<std::unique_ptr<stream>> vless_outbound::transport(session_meta hop)
{
    auto channel = co_await detour_->connect(hop);
    co_return co_await detail::start_tls(std::move(channel), tls_, options_.tls.server_name);
}

pace::task<std::unique_ptr<stream>> vless_outbound::connect(const session_meta& session)
{
    auto channel = co_await pace::with_deadline(
        pace::deadline::after(options_.connect_timeout),
        transport(detail::hop_session(session, options_.server, network::tcp))
    );
    co_return co_await client_.connect(std::move(channel), detail::to_destination(session.destination));
}

pace::task<std::unique_ptr<datagram_session>> vless_outbound::open_datagram(const session_meta& session)
{
    auto channel = co_await pace::with_deadline(
        pace::deadline::after(options_.connect_timeout),
        transport(detail::hop_session(session, options_.server, network::tcp))
    );
    auto result = co_await client_.open_datagram(std::move(channel), detail::to_destination(session.destination));
    co_return std::make_unique<detail::from_proxy_datagram>(std::move(result));
}
} // namespace tau::edge
