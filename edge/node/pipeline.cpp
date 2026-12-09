#include <format>
#include <stdexcept>
#include <utility>
#include <vector>

#include <edge/core/detail/session_text.hpp>
#include <edge/core/log.hpp>
#include <edge/node/pipeline.hpp>

namespace tau::edge::node
{
/// One debug line per session, so a node's log shows what entered the tunnel (the end-to-end tests rely on it).
class pipeline::session_logger final : public session_handler
{
public:
    explicit session_logger(session_handler& inner)
        : inner_(inner)
    {
    }

    pace::task<void> handle_stream(session_meta session, std::unique_ptr<stream> client) override
    {
        log_session(session);
        return inner_.handle_stream(std::move(session), std::move(client));
    }

    pace::task<void> handle_datagram(session_meta session, std::unique_ptr<datagram_session> client) override
    {
        log_session(session);
        return inner_.handle_datagram(std::move(session), std::move(client));
    }

private:
    static void log_session(const session_meta& session)
    {
        log::debug(
            "[{}] {} {} {} -> {}",
            session.id,
            session.inbound_tag,
            detail::network_name(session.transport),
            detail::format_target(session.source),
            detail::format_target(session.destination)
        );
    }

    session_handler& inner_;
};

std::optional<std::size_t> find_tun_inbound(const config::edge_config& config) noexcept
{
    for (std::size_t i = 0; i < config.inbound.size(); ++i)
    {
        if (config.inbound[i].type == "tun")
        {
            return i;
        }
    }
    return std::nullopt;
}

tau::tun::stack_config apply_stack_limits(const config::inbound_config& inbound, tau::tun::stack_config base)
{
    if (!inbound.stack)
    {
        return base;
    }
    const auto& limits = *inbound.stack;
    if (limits.max_tcp_connections)
    {
        base.tcp.max_connections = *limits.max_tcp_connections;
    }
    if (limits.max_udp_sessions)
    {
        base.udp.max_sessions = *limits.max_udp_sessions;
    }
    if (limits.tcp_send_buffer)
    {
        base.tcp.send_buffer = *limits.tcp_send_buffer;
    }
    if (limits.tcp_receive_buffer)
    {
        base.tcp.receive_buffer = *limits.tcp_receive_buffer;
    }
    if (limits.max_reassembly_bytes)
    {
        base.max_reassembly_bytes = *limits.max_reassembly_bytes;
    }
    return base;
}

config::outbound_config default_outbound(const config::edge_config& config)
{
    if (config.outbound && !config.outbound->empty())
    {
        return config.outbound->front();
    }
    return config::outbound_config{.tag = "direct", .type = "direct"};
}

direct_settings make_direct_settings(
    const config::edge_config& config,
    const config::outbound_config& outbound,
    bool system_vpn
)
{
    if (outbound.type != "direct")
    {
        throw std::invalid_argument(
            std::format("outbound \"{}\": unsupported type \"{}\"", outbound.tag, outbound.type)
        );
    }
    direct_settings settings;
    if (!outbound.tag.empty())
    {
        settings.tag = outbound.tag;
    }
    if (outbound.connect_timeout)
    {
        const auto timeout = config::parse_duration(*outbound.connect_timeout);
        if (!timeout || timeout->count() <= 0)
        {
            throw std::invalid_argument(
                std::format("outbound \"{}\": invalid connect_timeout \"{}\"", settings.tag, *outbound.connect_timeout)
            );
        }
        settings.options.connect_timeout = *timeout;
    }

    const auto tun_index = find_tun_inbound(config);
    const config::inbound_config* tun = tun_index ? &config.inbound[*tun_index] : nullptr;
    bool policy_mark = false;
    if (outbound.routing_mark)
    {
        settings.options.egress.mark = *outbound.routing_mark;
    }
    else if (tun && tun->policy_routing && !system_vpn)
    {
        settings.options.egress.mark = tun->policy_routing->fwmark;
        policy_mark = true;
    }

    const auto bind = outbound.bind_interface.value_or("");
    if (bind == "none")
    {
        settings.egress = egress_mode::none;
    }
    else if (bind == "auto" || bind.empty())
    {
        // The system's VPN framework (Android protect(), iOS Network Extension) keeps the node's sockets out of the
        // tunnel itself, and default_interface() is not available there.
        const bool wanted = !system_vpn && (bind == "auto" || (tun && !policy_mark));
        settings.egress = wanted ? egress_mode::follow_default : egress_mode::none;
    }
    else
    {
        settings.egress = egress_mode::fixed;
        settings.interface_name = bind;
    }
    return settings;
}

pipeline::pipeline(const config::inbound_config* tun, direct_settings direct)
    : direct_(std::make_unique<direct_outbound>(std::move(direct.tag), std::move(direct.options)))
    , relay_(std::make_unique<relay_handler>(*direct_))
{
    session_handler* inner = relay_.get();
    if (tun && tun->dns_hijack && !tun->dns_hijack->empty())
    {
        dns_forwarder_options options;
        for (const auto& upstream : *tun->dns_hijack)
        {
            options.upstreams.push_back(parse_dns_upstream(upstream));
        }
        forwarder_ = std::make_unique<dns_forwarder>(*direct_, std::move(options));
        hijack_ = std::make_unique<dns_hijack>(*relay_, *forwarder_);
        inner = hijack_.get();
    }
    logger_ = std::make_unique<session_logger>(*inner);
}

pipeline::~pipeline() = default;

session_handler& pipeline::handler() noexcept
{
    return *logger_;
}

direct_outbound& pipeline::direct() noexcept
{
    return *direct_;
}

bool pipeline::hijacks_dns() const noexcept
{
    return hijack_ != nullptr;
}
} // namespace tau::edge::node
