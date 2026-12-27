#pragma once

#include <pace/runtime/task.hpp>

#include <chrono>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace tau::edge
{
/// Which address families a lookup asks for and in which order it returns them (sing-box `strategy`).
enum class query_strategy
{
    prefer_ipv4, ///< A and AAAA; IPv4 addresses first.
    prefer_ipv6, ///< A and AAAA; IPv6 addresses first.
    ipv4_only,   ///< A only.
    ipv6_only,   ///< AAAA only.
};

/// "prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only"; nothing for anything else.
[[nodiscard]] std::optional<query_strategy> parse_query_strategy(std::string_view text) noexcept;
[[nodiscard]] std::string_view to_string(query_strategy strategy) noexcept;

/// The outcome of a successful lookup.
struct resolved_addresses
{
    /// Numeric IPv4/IPv6 addresses (unbracketed, as PACE endpoints take them), never empty, ordered as the strategy
    /// asks.
    std::vector<std::string> addresses;
    /// How much longer the answer may be cached: the smallest remaining record TTL.
    std::chrono::seconds ttl{0};
};

/// Turns host names into addresses. What edge/core sees of the DNS client in edge/route (cache, per-domain
/// servers, detours): the direct outbound resolves destinations through it, and resolver_query_handler
/// (dns_hijack.hpp) answers intercepted queries from it. Implementations are thread-safe: any context may call.
class resolver
{
public:
    virtual ~resolver() = default;

    /// Resolves `host` on the calling context. A numeric host comes back as is (when the strategy allows its
    /// family). `strategy` overrides the resolver's own; nothing keeps it.
    /// Throws std::system_error: pace::dns::errc (not_found for NXDOMAIN, no_data when the name has no address of
    /// the requested families, server_failure, …), timed_out, or operation_canceled.
    virtual pace::task<resolved_addresses> resolve(std::string host, std::optional<query_strategy> strategy) = 0;
};
} // namespace tau::edge
