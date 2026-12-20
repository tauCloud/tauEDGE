#include <pace/crypto/certificates.hpp>
#include <pace/dns/resolver.hpp>
#include <pace/runtime/operation.hpp>
#include <pace/runtime/this_context.hpp>

#include <optional>
#include <stdexcept>
#include <system_error>
#include <utility>

#include <edge/core/detail/proxy_types.hpp>
#include <edge/core/outbound/hysteria2.hpp>
#include <edge/core/outbound/proxy_io.hpp>
#include <tau/proxy/hysteria2/client.hpp>
#include <tau/proxy/hysteria2/salamander.hpp>

namespace tau::edge
{
namespace
{
/// Opens a datagram path to the server through the detour, for one connection attempt.
pace::task<std::unique_ptr<tau::proxy::datagram_session>> open_path(
    outbound* detour,
    session_meta hop,
    std::shared_ptr<void> lease
)
{
    auto path = co_await detour->open_datagram(hop);
    co_return std::make_unique<detail::to_proxy_datagram>(std::move(path), std::move(lease));
}

tau::proxy::destination destination_of(const session_meta& session)
{
    if (session.destination.host.empty() || session.destination.port == 0)
    {
        throw std::system_error(std::make_error_code(std::errc::invalid_argument), "hysteria2: no destination");
    }
    return detail::to_destination(session.destination);
}
} // namespace

hysteria2_outbound::hysteria2_outbound(std::string tag, hysteria2_options options, outbound* detour, resolver* names)
    : tag_(std::move(tag))
    , options_(std::move(options))
    , detour_(detour)
    , names_(names)
    , lifetime_(detour ? std::make_shared<detour_lifetime>() : nullptr)
{
    if (tag_.empty())
    {
        throw std::invalid_argument("hysteria2 outbound: empty tag");
    }
    if (options_.server.host.empty() || options_.server.port == 0)
    {
        throw std::invalid_argument("hysteria2 outbound: server address and port are required");
    }
    if (options_.password.empty())
    {
        throw std::invalid_argument("hysteria2 outbound: a password is required");
    }
    if (options_.connect_timeout <= std::chrono::milliseconds::zero())
    {
        throw std::invalid_argument("hysteria2 outbound: connect_timeout must be positive");
    }
    if (!options_.obfs_password.empty()
        && options_.obfs_password.size() < tau::proxy::hysteria2::salamander::min_password_size)
    {
        throw std::invalid_argument("hysteria2 outbound: the obfs password needs at least 4 bytes");
    }
    if (detour_ && !options_.hop_ports.empty())
    {
        throw std::invalid_argument("hysteria2 outbound: port hopping needs the outbound's own socket (no detour)");
    }
    if (!options_.hop_ports.empty() && options_.hop_interval <= std::chrono::milliseconds::zero())
    {
        throw std::invalid_argument("hysteria2 outbound: hop_interval must be positive");
    }
    static_cast<void>(detail::to_destination(options_.server)); // a valid host
    trusted_pem_ = detail::trusted_pem(options_.tls);
}

hysteria2_outbound::~hysteria2_outbound() = default;

std::string_view hysteria2_outbound::tag() const noexcept
{
    return tag_;
}

void hysteria2_outbound::set_name_resolver(resolver* names) noexcept
{
    names_.store(names, std::memory_order_release);
}

bool hysteria2_outbound::try_retire() noexcept
{
    // Closing the clients can leave PACE's QUIC tasks using the datagram session until the transport drains.
    return clients_.try_retire() && lifetime_.use_count() <= 1;
}

pace::task<std::string> hysteria2_outbound::server_address()
{
    const auto& host = options_.server.host;
    if (detail::is_numeric_host(host))
    {
        co_return host;
    }
    if (auto* names = names_.load(std::memory_order_acquire))
    {
        auto found = co_await names->resolve(host, std::nullopt);
        co_return std::move(found.addresses.front());
    }
    pace::dns::resolver system(pace::this_context());
    auto found = co_await system.resolve(host);
    co_return std::move(found.addresses.front().text);
}

pace::task<tau::proxy::hysteria2::client*> hysteria2_outbound::client()
{
    auto& io = pace::this_context();
    if (auto* existing = clients_.find(io))
    {
        co_return existing;
    }
    tau::proxy::hysteria2::client_options settings;
    settings.server_name = options_.tls.server_name;
    if (settings.server_name.empty() && !detail::is_numeric_host(options_.server.host))
    {
        settings.server_name = options_.server.host;
    }
    settings.insecure = options_.tls.insecure;
    if (!trusted_pem_.empty())
    {
        const auto roots = pace::crypto::certificates_from_pem(trusted_pem_);
        settings.trust = pace::crypto::trust_store(pace::crypto::trust_roots::none).with_roots(roots);
    }
    settings.auth = options_.password;
    settings.obfs_password = options_.obfs_password;
    settings.up = options_.up;
    settings.down = options_.down;
    std::unique_ptr<tau::proxy::hysteria2::client> made;
    if (options_.realm)
    {
        tau::proxy::hysteria2::datagram_transport transport;
        transport.server = detail::to_destination(options_.server);
        transport.open = [options = *options_.realm, server = transport.server]()
        { return detail::open_realm(options, server); };
        made = std::make_unique<tau::proxy::hysteria2::client>(io, std::move(settings), std::move(transport));
    }
    else if (detour_)
    {
        session_meta hop{
            .id = 0,
            .inbound_tag = tag_,
            .inbound_type = {},
            .transport = network::udp,
            .source = {},
            .destination = options_.server,
            .user = {},
            .fixed_destination = true,
        };
        tau::proxy::hysteria2::datagram_transport transport;
        transport.server = detail::to_destination(options_.server);
        transport.open = [detour = detour_, hop, lease = lifetime_]()
        {
            auto attempt = hop;
            attempt.id = next_session_id();
            return open_path(detour, std::move(attempt), lease);
        };
        made = std::make_unique<tau::proxy::hysteria2::client>(io, std::move(settings), std::move(transport));
    }
    else
    {
        auto address = co_await server_address();
        settings.server.address = std::move(address);
        settings.server.port = options_.server.port;
        settings.hop_ports = options_.hop_ports;
        settings.hop_interval = options_.hop_interval;
        made = std::make_unique<tau::proxy::hysteria2::client>(io, std::move(settings));
    }
    co_return &clients_.insert(io, std::move(made));
}

pace::task<std::unique_ptr<stream>> hysteria2_outbound::connect(const session_meta& session)
{
    auto destination = destination_of(session);
    const auto until = pace::deadline::after(options_.connect_timeout);
    auto* connection = co_await pace::with_deadline(until, client());
    auto opened = co_await pace::with_deadline(until, connection->connect(std::move(destination)));
    co_return opened;
}

pace::task<std::unique_ptr<datagram_session>> hysteria2_outbound::open_datagram(const session_meta& session)
{
    static_cast<void>(destination_of(session));
    const auto until = pace::deadline::after(options_.connect_timeout);
    auto* connection = co_await pace::with_deadline(until, client());
    auto opened = co_await pace::with_deadline(until, connection->open_datagram());
    co_return std::make_unique<detail::from_proxy_datagram>(std::move(opened));
}
} // namespace tau::edge
