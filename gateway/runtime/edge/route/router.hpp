#pragma once

#include <pace/runtime/task.hpp>

#include <chrono>
#include <cstddef>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <edge/core/detail/route_tables.hpp>
#include <edge/core/dns_hijack.hpp>
#include <edge/core/outbound.hpp>
#include <edge/core/relay.hpp>
#include <edge/core/resolver.hpp>
#include <edge/route/rule.hpp>
#include <edge/route/sniff.hpp>

namespace tau::edge::route
{
/// Protocol sniffing for the sessions of one inbound (sing-box `sniff`, `sniff_override_destination`,
/// `sniff_timeout`).
struct sniff_options
{
    bool enabled = false;
    /// How long to wait for the client's first bytes (or datagrams) before routing without a sniffed protocol.
    /// Protocols where the server speaks first (SSH, SMTP) always wait this long.
    std::chrono::milliseconds timeout{300};
    /// TCP: connect to the sniffed domain instead of the destination address (the outbound then resolves it).
    /// UDP sessions keep their addressing; the sniffed domain only feeds the rules.
    bool override_destination = false;
};

struct router_options
{
    /// Matched in order; the first match decides.
    std::vector<route_rule> rules{};
    /// The outbound for sessions no rule matched (sing-box `route.final`). Empty: whatever the lookup returns for
    /// the empty tag (the registry's default outbound).
    std::string final_outbound{};
    /// Sniffing for inbounds not listed in inbound_sniff.
    sniff_options sniff{};
    /// Sniffing per inbound tag.
    std::map<std::string, sniff_options, std::less<>> inbound_sniff{};
    /// When a session's destination is a domain and the next rule to try has ip_cidr or ip_is_private, resolve the
    /// domain through the router's resolver and match the address rules against the result (sing-box's `resolve`
    /// action, simplified to one router-wide switch). Without it, address rules never match domain destinations.
    bool resolve_destination = false;
    /// The strategy for that resolution; nothing uses the resolver's own.
    std::optional<query_strategy> resolve_strategy{};
    /// Timeouts of routed sessions.
    relay_handler_options relay{};
    /// Timeouts of sessions answered by the hijack-dns action (its port is the session's destination port).
    dns_hijack_options hijack{};
};

/// The outbound with a tag, or null when there is none. Must be thread-safe when the router serves several
/// contexts. The registry of outbounds provides it; the router never stores the result beyond a session.
using outbound_lookup = std::function<outbound*(std::string_view tag)>;

/// The outcome of matching the rules.
struct route_decision
{
    action_type action = action_type::route;
    /// The outbound tag for route.
    std::string_view outbound{};
    /// The index of the rule that matched; nothing when the final outbound applies.
    std::optional<std::size_t> rule{};
};

/// The session handler between inbounds and outbounds: sniffs (when enabled), matches the rules, then relays the
/// session through the chosen outbound (relay_handler), closes it (reject) or answers it as DNS (hijack-dns).
/// Immutable after construction: one router serves every context at once. Failures are logged, never thrown.
class router final : public session_handler
{
public:
    /// `names` (optional) resolves destinations for resolve_destination; `dns` (optional) answers hijack-dns
    /// sessions; without it they are closed. Both are borrowed and must outlive the router's sessions.
    /// Throws std::invalid_argument for a rule that does not compile or a route action without an outbound tag.
    router(
        router_options options,
        outbound_lookup outbounds,
        resolver* names = nullptr,
        dns_query_handler* dns = nullptr
    );
    ~router() override;

    pace::task<std::unique_ptr<datagram_session>> connect_datagram(session_meta session, std::string host) override;
    pace::task<std::unique_ptr<stream>> connect_stream(session_meta session, std::string host) override;
    pace::task<void> handle_stream(session_meta session, std::unique_ptr<stream> client) override;
    pace::task<void> handle_datagram(session_meta session, std::unique_ptr<datagram_session> client) override;

    /// Evaluate a fixed HTTP backend without opening a connection. Throws on rejected routes.
    pace::task<outbound*> http_outbound_for(session_meta& session, std::string host);

    /// The first rule that matches `context`, or the final outbound. Does not resolve.
    [[nodiscard]] route_decision match(const match_context& context) const;
    /// Every outbound tag the rules and the final outbound name, for configuration checks.
    [[nodiscard]] std::vector<std::string> outbound_tags() const;
    /// The sniffing options that apply to an inbound.
    [[nodiscard]] const sniff_options& sniffing_for(std::string_view inbound_tag) const;

private:
    class routed_datagrams;
    pace::task<route_decision> decide(session_meta& session, const sniff_result& sniffed, bool override_destination);
    std::optional<route_decision> evaluate(const match_context& context, bool defer_address) const;
    pace::task<void> dispatch_stream(route_decision decision, session_meta session, std::unique_ptr<stream> client);
    pace::task<void> dispatch_datagram(
        route_decision decision,
        session_meta session,
        std::unique_ptr<datagram_session> client
    );

    router_options options_;
    tau::edge::detail::route_tables tables_;
    std::vector<rule_matcher> matchers_;
    outbound_lookup outbounds_;
    resolver* names_;
    dns_query_handler* dns_;
    std::unique_ptr<session_handler> closer_;
};
} // namespace tau::edge::route
