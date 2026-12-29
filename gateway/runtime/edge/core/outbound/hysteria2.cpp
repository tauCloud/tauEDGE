#include <pace/dns/resolver.hpp>
#include <pace/runtime/operation.hpp>
#include <pace/runtime/this_context.hpp>
#include <pace/tls.hpp>

#include <algorithm>

#include <edge/core/detail/address.hpp>
#include <edge/core/detail/owned_stream.hpp>
#include <edge/core/detail/proxy_types.hpp>
#include <edge/core/outbound/hysteria2.hpp>

namespace tau::edge
{
namespace hy = tau::proxy::hysteria2;

hysteria2_outbound::hysteria2_outbound(std::string tag, hysteria2_options options, outbound* detour)
    : tag_(std::move(tag))
    , options_(std::move(options))
    , trust_(detail::make_client_tls_config(options_.tls).trust)
    , detour_(detour)
{
    if (!options_.connections || options_.connections > load::capacity || tag_.empty() || !options_.server.port
        || options_.password.empty() || options_.tls.insecure || options_.connect_timeout.count() <= 0
        || ((!options_.tls.certificate_path.empty() || !options_.tls.certificate_pem.empty()) && !trust_))
    {
        throw std::invalid_argument("invalid Hysteria 2 server, credentials or TLS settings");
    }
    (void)detail::to_destination(options_.server);
}

static pace::task<std::unique_ptr<tau::proxy::datagram_session>> open_path(
    outbound* detour,
    target server,
    std::shared_ptr<void> lease
)
{
    session_meta hop{};
    hop.id = next_session_id();
    hop.destination = std::move(server);
    hop.transport = network::udp;
    hop.fixed_destination = true;
    auto session = co_await detour->open_datagram(hop);
    co_return std::make_unique<detail::to_proxy_datagram>(std::move(session), std::move(lease));
}

pace::task<hysteria2_outbound::client*> hysteria2_outbound::pool(std::size_t index)
{
    auto& io = pace::this_context();
    if (auto* cached = clients_.find(io, index))
    {
        co_return cached;
    }
    hy::client_options config;
    const auto& server = options_.server;
    config.server_name = options_.tls.server_name.empty() ? server.host : options_.tls.server_name;
    config.trust = trust_;
    config.auth = options_.password;
    config.use_cubic = options_.use_cubic;
    config.up = options_.up;
    config.down = options_.down;
    if (detour_)
    {
        hy::datagram_transport path;
        path.server = detail::to_destination(server);
        path.open = [out = detour_, server, lease = lifetime_] { return open_path(out, server, lease); };
        co_return &clients_.insert(io, std::make_unique<client>(io, std::move(config), std::move(path)));
    }
    config.server.port = server.port;
    if (detail::is_numeric_host(server.host))
    {
        config.server.address = server.host;
    }
    else if (names_)
    {
        auto answer = co_await names_->resolve(server.host, std::nullopt);
        config.server.address = std::move(answer.addresses.front());
    }
    else
    {
        pace::dns::resolver system(io);
        auto answer = co_await system.resolve(server.host);
        config.server.address = std::move(answer.addresses.front().text);
    }
    co_return &clients_.insert(io, std::make_unique<client>(io, std::move(config)), index);
}

hysteria2_outbound::load* hysteria2_outbound::path_load()
{
    // Explicit rates and detours share a single transport budget.
    if (options_.connections == 1 || detour_ || options_.up || options_.down)
    {
        return nullptr;
    }
    auto& io = pace::this_context();
    if (auto* active = loads_.find(io))
    {
        return active;
    }
    return &loads_.insert(io, std::make_unique<load>());
}

pace::task<std::unique_ptr<stream>> hysteria2_outbound::connect(const session_meta& session)
{
    auto deadline = pace::deadline::after(options_.connect_timeout);
    std::size_t index = 0;
    std::shared_ptr<void> reservation;
    if (auto* active = path_load())
    {
        // Keep path zero available to live DATAGRAM sessions. Existing streams stay
        // put. After the last association expires all slots participate again.
        auto& slots = active->tcp;
        const auto first = slots.begin() + (active->udp.use_count() > 1 ? 1 : 0);
        auto weight = [](const auto& item) { return item ? item.use_count() - 1 : 0L; };
        auto slot = std::ranges::min_element(first, slots.begin() + options_.connections, {}, weight);
        index = slot - slots.begin();
        if (!*slot)
        {
            *slot = std::make_shared<int>(0);
        }
        reservation = *slot;
    }
    auto* quic = co_await pace::with_deadline(deadline, pool(index));
    auto connected = co_await pace::with_deadline(deadline, quic->connect(detail::to_destination(session.destination)));
    if (!reservation)
    {
        co_return connected;
    }
    co_return make_stream(detail::owned_stream(std::move(connected), std::move(reservation)));
}

pace::task<std::unique_ptr<datagram_session>> hysteria2_outbound::open_datagram(const session_meta&)
{
    auto deadline = pace::deadline::after(options_.connect_timeout);
    // Reserve before dialing so concurrent TCP opens observe the reservation.
    auto* active = path_load();
    auto lease = active ? active->udp : std::shared_ptr<void>{};
    auto* quic = co_await pace::with_deadline(deadline, pool());
    auto opened = co_await pace::with_deadline(deadline, quic->open_datagram());
    co_return std::make_unique<detail::from_proxy_datagram>(std::move(opened), std::move(lease));
}
} // namespace tau::edge
