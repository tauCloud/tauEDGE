#include <pace/runtime/operation.hpp>
#include <pace/runtime/this_context.hpp>

#include <stdexcept>
#include <system_error>
#include <utility>

#include <edge/core/detail/proxy_types.hpp>
#include <edge/core/outbound/anytls.hpp>
#include <edge/core/outbound/direct.hpp>
#include <edge/core/version.hpp>
#include <tau/proxy/anytls/client.hpp>

namespace tau::edge
{
namespace
{
/// Opens a transport to the server through the detour, for a new AnyTLS session.
pace::task<std::unique_ptr<tau::proxy::stream>> dial(outbound* detour, session_meta hop)
{
    co_return co_await detour->connect(hop);
}

void check_destination(const session_meta& session, std::string_view tag)
{
    if (session.destination.host.empty() || session.destination.port == 0)
    {
        throw std::system_error(
            std::make_error_code(std::errc::invalid_argument),
            std::string(tag) + ": no destination"
        );
    }
}
} // namespace

anytls_outbound::anytls_outbound(std::string tag, anytls_options options, outbound* detour)
    : tag_(std::move(tag))
    , options_(std::move(options))
    , detour_(detour)
{
    if (tag_.empty())
    {
        throw std::invalid_argument("anytls outbound: empty tag");
    }
    if (options_.server.host.empty() || options_.server.port == 0)
    {
        throw std::invalid_argument("anytls outbound: server address and port are required");
    }
    if (options_.password.empty())
    {
        throw std::invalid_argument("anytls outbound: a password is required");
    }
    if (options_.connect_timeout <= std::chrono::milliseconds::zero())
    {
        throw std::invalid_argument("anytls outbound: connect_timeout must be positive");
    }
    static_cast<void>(detail::to_destination(options_.server)); // a valid host
    if (options_.client_name.empty())
    {
        options_.client_name = std::string(product) + "/" + std::string(version);
    }
    // Check roots once when constructing the pipeline. All workers share the same immutable store.
    trust_ = detail::make_client_tls_config(options_.tls).trust;
    if (!options_.tls.certificate_path.empty() && !trust_)
    {
        throw std::invalid_argument("anytls outbound: empty CA file");
    }
    if (!detour_)
    {
        own_detour_ = std::make_unique<direct_outbound>(tag_ + "/direct");
        detour_ = own_detour_.get();
    }
}

anytls_outbound::~anytls_outbound() = default;

bool anytls_outbound::try_retire() noexcept
{
    return clients_.try_retire();
}

std::string_view anytls_outbound::tag() const noexcept
{
    return tag_;
}

tau::proxy::anytls::client& anytls_outbound::client()
{
    auto& io = pace::this_context();
    if (auto* existing = clients_.find(io))
    {
        return *existing;
    }
    tau::proxy::anytls::client_options settings;
    settings.password = options_.password;
    settings.server = detail::to_destination(options_.server);
    // Each new session reaches the server through the detour; its log lines carry this outbound's tag.
    settings.dial = [detour = detour_, server = options_.server, tag = tag_]()
    {
        session_meta hop{
            .id = next_session_id(),
            .inbound_tag = tag,
            .inbound_type = {},
            .transport = network::tcp,
            .source = {},
            .destination = server,
            .user = {},
        };
        return dial(detour, std::move(hop));
    };
    settings.tls.enabled = true;
    settings.tls.server_name = options_.tls.server_name;
    settings.tls.alpn = options_.tls.alpn;
    settings.tls.insecure = options_.tls.insecure;
    settings.tls.config.trust = trust_;
    settings.client_name = options_.client_name;
    settings.idle_session_check_interval = options_.idle_session_check_interval;
    settings.idle_session_timeout = options_.idle_session_timeout;
    settings.min_idle_sessions = options_.min_idle_sessions;
    return clients_.insert(io, std::make_unique<tau::proxy::anytls::client>(io, std::move(settings)));
}

pace::task<std::unique_ptr<stream>> anytls_outbound::connect(const session_meta& session)
{
    check_destination(session, tag_);
    auto destination = detail::to_destination(session.destination);
    auto& pool = client();
    auto opened = co_await pace::with_deadline(
        pace::deadline::after(options_.connect_timeout),
        pool.connect(std::move(destination))
    );
    co_return opened;
}

pace::task<std::unique_ptr<datagram_session>> anytls_outbound::open_datagram(const session_meta& session)
{
    check_destination(session, tag_);
    auto destination = detail::to_destination(session.destination);
    auto& pool = client();
    auto opened = co_await pace::with_deadline(
        pace::deadline::after(options_.connect_timeout),
        pool.open_datagram(std::move(destination))
    );
    co_return std::make_unique<detail::from_proxy_datagram>(std::move(opened));
}
} // namespace tau::edge
