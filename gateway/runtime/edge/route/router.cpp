#include <pace/runtime/operation.hpp>

#include <algorithm>
#include <array>
#include <deque>
#include <exception>
#include <stdexcept>
#include <system_error>
#include <utility>

#include <edge/core/detail/session_text.hpp>
#include <edge/core/log.hpp>
#include <edge/core/outbound/direct.hpp>
#include <edge/core/prefixed_stream.hpp>
#include <edge/route/router.hpp>

namespace tau::edge::route
{
namespace
{
/// The most a stream sniffer looks at: enough for a ClientHello with post-quantum key shares.
constexpr std::size_t max_peek = 16 * 1024;
/// The most datagrams a datagram sniffer looks at (a QUIC ClientHello spans two or three).
constexpr std::size_t max_peek_datagrams = 8;
constexpr std::size_t max_datagram = 65535;

/// Closes whatever reaches it: the inner handler of a hijack-dns session, which never uses it.
class closing_handler final : public session_handler
{
public:
    pace::task<void> handle_stream(session_meta, std::unique_ptr<stream> client) override
    {
        client->close();
        co_return;
    }

    pace::task<void> handle_datagram(session_meta, std::unique_ptr<datagram_session> client) override
    {
        client->close();
        co_return;
    }
};

std::string_view action_name(const route_decision& decision)
{
    switch (decision.action)
    {
        case action_type::route:
            return decision.outbound;
        case action_type::reject:
            return "reject";
        case action_type::hijack_dns:
            return "hijack-dns";
    }
    return "?";
}

/// Rethrows when the calling task itself was cancelled or ran out of time (not just the sniffing deadline).
pace::task<void> throw_if_own_cancellation()
{
    const auto token = co_await pace::this_task::cancellation();
    if (token.cancelled())
    {
        throw std::system_error(token.error(), "sniff");
    }
}

/// Reads the client's first bytes until a sniffer decides, the deadline passes, or max_peek. The bytes read are
/// returned for replay.
pace::task<std::vector<std::byte>> peek_stream(
    stream& client,
    std::chrono::milliseconds timeout,
    std::uint16_t port,
    sniff_result& result
)
{
    std::vector<std::byte> bytes;
    const auto until = pace::deadline::after(timeout);
    std::array<std::byte, 4096> chunk{};
    while (bytes.size() < max_peek)
    {
        std::optional<std::size_t> got;
        const auto room = std::span<std::byte>(chunk).first(std::min(chunk.size(), max_peek - bytes.size()));
        try
        {
            // The read stores its count before the boundary checks the deadline: a read that completes just as
            // the deadline passes must not lose its bytes.
            co_await pace::with_deadline(until, [&]() -> pace::task<void> { got = co_await client.read_some(room); });
        }
        catch (const std::system_error& error)
        {
            if (!got && !detail::is_cancellation(error.code()))
            {
                throw;
            }
        }
        if (!got)
        {
            co_await throw_if_own_cancellation();
            break; // the sniffing deadline
        }
        if (*got == 0)
        {
            break;
        }
        bytes.insert(bytes.end(), room.begin(), room.begin() + static_cast<std::ptrdiff_t>(*got));
        if (sniff_stream(bytes, port, result) != sniff_status::need_more)
        {
            break;
        }
    }
    co_return bytes;
}

pace::task<std::deque<prefixed_datagram_session::datagram>> peek_datagrams(
    datagram_session& client,
    std::chrono::milliseconds timeout,
    sniff_result& result
)
{
    std::deque<prefixed_datagram_session::datagram> taken;
    datagram_sniffer sniffer;
    std::vector<std::byte> buffer(max_datagram);
    const auto until = pace::deadline::after(timeout);
    while (taken.size() < max_peek_datagrams)
    {
        std::optional<datagram_session::received> got;
        try
        {
            co_await pace::with_deadline(until, [&]() -> pace::task<void> { got = co_await client.receive(buffer); });
        }
        catch (const std::system_error& error)
        {
            if (!got && !detail::is_cancellation(error.code()))
            {
                throw;
            }
        }
        if (!got)
        {
            co_await throw_if_own_cancellation();
            break; // the deadline, or the session ended: routing goes on and the relay finds out
        }
        const auto payload = std::span<const std::byte>(buffer).first(got->size);
        taken.push_back({.peer = got->peer, .payload = {payload.begin(), payload.end()}});
        // Never assemble one ClientHello from fragments sent to different peers.
        if (taken.back().peer != taken.front().peer
            || sniffer.add(payload, taken.back().peer.port, result) != sniff_status::need_more)
        {
            break;
        }
    }
    co_return taken;
}

void log_failure(const session_meta& session, std::string_view what, const std::exception_ptr& failure)
{
    try
    {
        std::rethrow_exception(failure);
    }
    catch (const std::system_error& error)
    {
        if (detail::is_cancellation(error.code()))
        {
            log::debug("[{}] route: {}: {}", session.id, what, error.what());
        }
        else
        {
            log::info("[{}] route: {}: {}", session.id, what, error.what());
        }
    }
    catch (const std::exception& error)
    {
        log::warn("[{}] route: {}: {}", session.id, what, error.what());
    }
    catch (...)
    {
        log::error("[{}] route: {}: unknown exception", session.id, what);
    }
}
} // namespace

router::router(router_options options, outbound_lookup outbounds, resolver* names, dns_query_handler* dns)
    : options_(std::move(options))
    , tables_(options_.rules)
    , outbounds_(std::move(outbounds))
    , names_(names)
    , dns_(dns)
    , closer_(std::make_unique<closing_handler>())
{
    if (!outbounds_)
    {
        throw std::invalid_argument("router: no outbound lookup");
    }
    if (options_.relay.udp_idle_timeout <= std::chrono::milliseconds::zero()
        || options_.hijack.idle_timeout <= std::chrono::milliseconds::zero() || options_.hijack.max_pending == 0)
    {
        throw std::invalid_argument("router: timeouts and max_pending must be positive");
    }
    matchers_.reserve(options_.rules.size());
    for (std::size_t i = 0; i < options_.rules.size(); ++i)
    {
        const auto& rule = options_.rules[i];
        if (rule.lookup && (rule.action.type != action_type::route || !rule.action.outbound.empty()))
        {
            throw std::invalid_argument("route rule " + std::to_string(i) + ": conflicting lookup and action");
        }
        if (!rule.lookup && rule.action.type == action_type::route && rule.action.outbound.empty())
        {
            throw std::invalid_argument("route rule " + std::to_string(i) + ": route action without an outbound");
        }
        try
        {
            matchers_.emplace_back(rule.condition);
        }
        catch (const std::invalid_argument& error)
        {
            throw std::invalid_argument("route rule " + std::to_string(i) + ": " + error.what());
        }
    }
}

router::~router() = default;

const sniff_options& router::sniffing_for(std::string_view inbound_tag) const
{
    if (const auto found = options_.inbound_sniff.find(inbound_tag); found != options_.inbound_sniff.end())
    {
        return found->second;
    }
    return options_.sniff;
}

std::vector<std::string> router::outbound_tags() const
{
    std::vector<std::string> tags;
    const auto add = [&tags](const std::string& tag)
    {
        if (std::ranges::find(tags, tag) == tags.end())
        {
            tags.push_back(tag);
        }
    };
    for (const auto& rule : options_.rules)
    {
        if (!rule.lookup && rule.action.type == action_type::route)
        {
            add(rule.action.outbound);
        }
    }
    add(options_.final_outbound);
    return tags;
}

std::optional<route_decision> router::evaluate(const match_context& context, bool defer_address) const
{
    std::size_t table = 0;
    std::optional<std::size_t> lookup;
    for (;;)
    {
        const auto& rows = tables_.rows[table];
        auto row = rows.begin();
        for (; row != rows.end(); ++row)
        {
            const auto& matcher = matchers_[row->rule];
            if (defer_address && matcher.uses_destination_address())
            {
                return std::nullopt;
            }
            if (matcher.matches(context))
            {
                break;
            }
        }
        if (row == rows.end())
        {
            // A private table never falls back into the public routing policy.
            if (lookup)
            {
                return route_decision{.action = action_type::reject, .rule = lookup};
            }
            return route_decision{.outbound = options_.final_outbound};
        }
        if (!row->next)
        {
            const auto& action = options_.rules[row->rule].action;
            return route_decision{.action = action.type, .outbound = action.outbound, .rule = row->rule};
        }
        lookup = row->rule;
        table = row->next;
    }
}

route_decision router::match(const match_context& context) const
{
    return *evaluate(context, false);
}

pace::task<route_decision> router::decide(session_meta& session, const sniff_result& sniffed, bool override_destination)
{
    std::string domain;
    std::vector<pace::net::ip_address> addresses;
    if (const auto address = pace::net::ip_address::parse(session.destination.host))
    {
        addresses.push_back(*address);
    }
    else if (!session.destination.host.empty())
    {
        domain = normalize_domain(session.destination.host);
    }
    if (!sniffed.domain.empty())
    {
        domain = sniffed.domain;
        if (override_destination && !session.fixed_destination && session.transport == network::tcp)
        {
            session.destination.host = sniffed.domain;
            addresses.clear();
        }
    }
    match_context context{
        .inbound_tag = session.inbound_tag,
        .transport = session.transport,
        .domain = domain,
        .destination_addresses = addresses,
        .destination_port = session.destination.port,
        .source_address = pace::net::ip_address::parse(session.source.host),
        .source_port = session.source.port,
        .user = session.user,
        .account_id = session.account_id,
        .device_id = session.device_id,
        .protocol = sniffed.protocol,
    };
    if (options_.resolve_destination && names_ && addresses.empty() && !domain.empty())
    {
        if (const auto early = evaluate(context, true))
        {
            co_return *early;
        }
        std::error_code failure;
        try
        {
            // A published Host/SNI selects domain rules, never the IP used for a fixed backend's CIDR rules.
            const auto& lookup = session.fixed_destination ? session.destination.host : domain;
            const auto found = co_await names_->resolve(lookup, options_.resolve_strategy);
            for (const auto& text : found.addresses)
            {
                if (const auto address = pace::net::ip_address::parse(text))
                {
                    addresses.push_back(*address);
                }
            }
        }
        catch (const std::system_error& error)
        {
            failure = error.code();
        }
        if (failure)
        {
            co_await throw_if_own_cancellation();
            log::debug("[{}] route: {} did not resolve: {}", session.id, domain, failure.message());
        }
        context.destination_addresses = addresses;
    }
    co_return match(context);
}

pace::task<outbound*> router::http_outbound_for(session_meta& session, std::string host)
{
    session.fixed_destination = true;
    const sniff_result request{.protocol = "http", .domain = std::move(host)};
    const auto decision = co_await decide(session, request, false);
    auto* selected = decision.action == action_type::route ? outbounds_(decision.outbound) : nullptr;
    if (!selected || (!session.registered_origin.empty() && !dynamic_cast<direct_outbound*>(selected)))
    {
        throw std::system_error(std::make_error_code(std::errc::permission_denied));
    }
    co_return selected;
}

pace::task<std::unique_ptr<stream>> router::connect_stream(session_meta session, std::string host)
{
    auto* selected = co_await http_outbound_for(session, std::move(host));
    co_return co_await selected->connect(session);
}

pace::task<std::unique_ptr<datagram_session>> router::connect_datagram(session_meta session, std::string host)
{
    auto* selected = co_await http_outbound_for(session, std::move(host));
    co_return co_await selected->open_datagram(session);
}

pace::task<void> router::handle_stream(session_meta session, std::unique_ptr<stream> client)
{
    std::exception_ptr failure;
    std::optional<route_decision> decision;
    try
    {
        const auto& sniff = sniffing_for(session.inbound_tag);
        sniff_result sniffed;
        if (session.tls_server_name)
        {
            sniffed = {.protocol = "tls", .domain = *session.tls_server_name};
        }
        else if (sniff.enabled)
        {
            auto peeked = co_await peek_stream(*client, sniff.timeout, session.destination.port, sniffed);
            if (!peeked.empty())
            {
                client = std::make_unique<prefixed_stream>(std::move(peeked), std::move(client));
            }
        }
        auto alternatives = std::move(session.alternatives);
        auto next = alternatives.begin();
        for (;;)
        {
            decision = co_await decide(session, sniffed, sniff.override_destination);
            log::debug(
                "[{}] tcp {} {}{}{} -> {}",
                session.id,
                detail::format_target(session.destination),
                sniffed.protocol,
                sniffed.domain.empty() ? "" : " ",
                sniffed.domain,
                action_name(*decision)
            );
            if (next == alternatives.end() || decision->action != action_type::route)
            {
                break;
            }
            auto* selected = outbounds_(decision->outbound);
            if (!selected)
            {
                break;
            }
            // Sniff once and retain the replay buffer. Every new destination gets its own policy decision.
            relay_handler relay(*selected, options_.relay);
            if (co_await relay.try_stream(session, *client))
            {
                co_return;
            }
            const auto token = co_await pace::this_task::cancellation();
            if (token.cancelled())
            {
                client->close();
                co_return;
            }
            session.destination = std::move(*next++);
        }
    }
    catch (...)
    {
        failure = std::current_exception();
    }
    if (failure)
    {
        log_failure(session, "routing failed", failure);
        client->close();
        co_return;
    }
    co_await dispatch_stream(*decision, std::move(session), std::move(client));
}

pace::task<void> router::handle_datagram(session_meta session, std::unique_ptr<datagram_session> client)
{
    std::exception_ptr failure;
    std::optional<route_decision> decision;
    try
    {
        const auto& sniff = sniffing_for(session.inbound_tag);
        sniff_result sniffed;
        if (sniff.enabled)
        {
            auto taken = co_await peek_datagrams(*client, sniff.timeout, sniffed);
            if (!taken.empty())
            {
                client = std::make_unique<prefixed_datagram_session>(std::move(taken), std::move(client));
            }
        }
        decision = co_await decide(session, sniffed, sniff.override_destination);
        log::debug(
            "[{}] udp {} {}{}{} -> {}",
            session.id,
            detail::format_target(session.destination),
            sniffed.protocol,
            sniffed.domain.empty() ? "" : " ",
            sniffed.domain,
            action_name(*decision)
        );
    }
    catch (...)
    {
        failure = std::current_exception();
    }
    if (failure)
    {
        log_failure(session, "routing failed", failure);
        client->close();
        co_return;
    }
    co_await dispatch_datagram(*decision, std::move(session), std::move(client));
}

pace::task<void> router::dispatch_stream(route_decision decision, session_meta session, std::unique_ptr<stream> client)
{
    switch (decision.action)
    {
        case action_type::route:
        {
            auto* target = outbounds_(decision.outbound);
            if (!target)
            {
                log::warn("[{}] route: no outbound '{}'", session.id, decision.outbound);
                client->close();
                co_return;
            }
            relay_handler relay(*target, options_.relay);
            co_await relay.handle_stream(std::move(session), std::move(client));
            co_return;
        }
        case action_type::reject:
            client->close();
            co_return;
        case action_type::hijack_dns:
        {
            if (!dns_)
            {
                log::warn("[{}] route: hijack-dns without a DNS handler; closing", session.id);
                client->close();
                co_return;
            }
            auto hijack_options = options_.hijack;
            hijack_options.port = session.destination.port;
            dns_hijack hijack(*closer_, *dns_, hijack_options);
            co_await hijack.handle_stream(std::move(session), std::move(client));
            co_return;
        }
    }
    client->close();
}

// SOCKS, TUN and some protocol associations can address several peers. The first peer selects a single
// outbound. A later peer cannot inherit that decision if its own rules reject it or require another route.
class router::routed_datagrams final : public datagram_session
{
public:
    routed_datagrams(
        router& owner,
        std::unique_ptr<datagram_session> client,
        const session_meta& initial,
        std::string_view outbound
    )
        : owner_(owner)
        , client_(std::move(client))
        , initial_(initial)
        , outbound_(outbound)
        , sniff_(owner.sniffing_for(initial.inbound_tag).enabled)
    {
    }

    pace::task<received> receive(std::span<std::byte> buffer) override
    {
        for (;;)
        {
            auto packet = co_await client_->receive(buffer);
            if (packet.peer == initial_.destination)
            {
                co_return packet;
            }
            if (initial_.fixed_destination)
            {
                continue;
            }
            auto next = initial_;
            next.destination = packet.peer;
            sniff_result sniffed;
            if (sniff_
                && datagram_sniffer{}.add(buffer.first(packet.size), packet.peer.port, sniffed)
                       == sniff_status::need_more)
            {
                continue;
            }
            const auto route = co_await owner_.decide(next, sniffed, false);
            if (route.action == action_type::route && route.outbound == outbound_)
            {
                co_return packet;
            }
        }
    }

    pace::task<void> send(const target& peer, std::span<const std::byte> payload) override
    {
        return client_->send(peer, payload);
    }

    void close() noexcept override
    {
        client_->close();
    }

    pace::io_context& context() const noexcept override
    {
        return client_->context();
    }

private:
    router& owner_;
    std::unique_ptr<datagram_session> client_;
    session_meta initial_;
    std::string_view outbound_;
    bool sniff_;
};

pace::task<void> router::dispatch_datagram(
    route_decision decision,
    session_meta session,
    std::unique_ptr<datagram_session> client
)
{
    switch (decision.action)
    {
        case action_type::route:
        {
            auto* target = outbounds_(decision.outbound);
            if (!target)
            {
                log::warn("[{}] route: no outbound '{}'", session.id, decision.outbound);
                client->close();
                co_return;
            }
            if (!matchers_.empty())
            {
                client = std::make_unique<routed_datagrams>(*this, std::move(client), session, decision.outbound);
            }
            relay_handler relay(*target, options_.relay);
            co_await relay.handle_datagram(std::move(session), std::move(client));
            co_return;
        }
        case action_type::reject:
            client->close();
            co_return;
        case action_type::hijack_dns:
        {
            if (!dns_)
            {
                log::warn("[{}] route: hijack-dns without a DNS handler; closing", session.id);
                client->close();
                co_return;
            }
            auto hijack_options = options_.hijack;
            hijack_options.port = session.destination.port;
            dns_hijack hijack(*closer_, *dns_, hijack_options);
            co_await hijack.handle_datagram(std::move(session), std::move(client));
            co_return;
        }
    }
    client->close();
}
} // namespace tau::edge::route
