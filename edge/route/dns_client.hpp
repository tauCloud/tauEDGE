#pragma once

#include <pace/runtime/task.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <edge/core/dns_hijack.hpp>
#include <edge/core/outbound.hpp>
#include <edge/core/resolver.hpp>
#include <edge/route/rule.hpp>

namespace pace::crypto
{
class trust_store;
} // namespace pace::crypto

namespace tau::edge::route
{
/// One upstream DNS server (sing-box `dns.servers[]`, legacy address form).
struct dns_server
{
    /// What DNS rules and dns_client_options::final_server name it by.
    std::string tag{};
    /// - "1.1.1.1", "1.1.1.1:53", "[2606:4700::1111]:53", "udp://1.1.1.1": plain DNS over UDP, retried over TCP
    ///   when truncated; "tcp://1.1.1.1": plain DNS over TCP. Numeric addresses only. Sent through `detour`.
    /// - "tls://1.1.1.1", "tls://dns.example:853": DNS over TLS (port 853 by default).
    /// - "https://1.1.1.1/dns-query", "https://dns.example/dns-query": DNS over HTTPS (HTTP/2 or HTTP/3).
    /// - "quic://dns.example": DNS over QUIC (port 853 by default).
    /// - "local": the system's resolver configuration.
    /// With a detour, DoH uses HTTP/2 over the outbound's TCP stream. Local servers cannot take a detour.
    std::string address{};
    /// Borrowed until retirement. When omitted, plain servers use default_detour and encrypted servers use
    /// PACE's own sockets.
    outbound* detour = nullptr;
    /// This server's strategy; nothing uses the client's.
    std::optional<query_strategy> strategy{};
    /// tls:// and quic:// with a domain host: the server's numeric addresses (required, as the client must not
    /// need DNS to reach its DNS server). https:// with a domain host: optional; without them the system resolves
    /// the host once, so detoured servers always require bootstrap addresses.
    std::vector<std::string> bootstrap{};
    /// DoT and DoQ server name to verify. DoH always authenticates the URL host.
    std::string server_name{};
    /// Optional private trust roots for encrypted resolvers. Empty uses the platform's roots.
    std::shared_ptr<const pace::crypto::trust_store> trust{};
};

/// Chooses the server for a query (sing-box `dns.rules[]` with the route action). The condition sees the queried
/// name as the domain and, for hijacked queries, the client's session (inbound, source, user, network).
struct dns_rule
{
    rule_condition condition{};
    /// DNS record types (1 = A, 28 = AAAA, 65 = HTTPS, …); empty: any.
    std::vector<std::uint16_t> query_type{};
    /// The server's tag; unused (may be empty) with `reject`.
    std::string server{};
    /// Refuse the names this rule matches (sing-box's `reject` DNS action): hijacked queries are answered REFUSED,
    /// resolve() throws pace::dns::errc::refused.
    bool reject = false;
    /// The strategy for names this rule matches; nothing keeps the server's.
    std::optional<query_strategy> strategy{};
    /// Answers for names this rule matches bypass the cache.
    bool disable_cache = false;
};

struct dns_client_options
{
    std::vector<dns_server> servers{};
    std::vector<dns_rule> rules{};
    /// The server when no rule matches; empty: the first server.
    std::string final_server{};
    /// The strategy when neither a rule nor the server sets one.
    query_strategy strategy = query_strategy::prefer_ipv4;
    /// Plain servers without a detour send through this outbound (normally the node's direct one, so its egress
    /// binding keeps queries off the tunnel). Null: a direct_outbound the client owns.
    outbound* default_detour = nullptr;
    /// Budget for one query to one server, retries included.
    std::chrono::milliseconds timeout{5000};
    bool disable_cache = false;
    /// Most cached answers; the least recently used goes first.
    std::size_t cache_capacity = 4096;
    /// Cache lifetimes are clamped to [min_ttl, max_ttl].
    std::chrono::seconds min_ttl{0};
    std::chrono::seconds max_ttl{std::chrono::hours(24)};
    /// Lifetime of NXDOMAIN and NODATA answers (capped further by the zone's SOA when the server sends one).
    std::chrono::seconds negative_ttl{30};
};

/// The node's DNS client: per-domain servers (rules), detours, a TTL cache with a size bound, query strategies, and
/// coalescing of identical concurrent queries (one upstream query serves every waiter, on any context).
///
/// As a resolver it serves the direct outbound and the router; as a dns_query_handler it answers hijacked queries
/// (A/AAAA from the cache, anything else forwarded to the rule's server). Thread-safe. Queries run on the calling
/// context. Before destruction either retire all per-context resolvers or stop every context that used the client.
class dns_client final
    : public resolver
    , public dns_query_handler
{
public:
    /// Throws std::invalid_argument for a bad server address, a duplicate or unknown tag, or a rule that does not
    /// compile.
    explicit dns_client(dns_client_options options);
    ~dns_client() override;
    dns_client(const dns_client&) = delete;
    dns_client& operator=(const dns_client&) = delete;

    /// See resolver::resolve(). The strategy's families are looked up concurrently.
    pace::task<resolved_addresses> resolve(std::string host, std::optional<query_strategy> strategy) override;

    /// A and AAAA (class IN) come from the cache or the rule's server. Other types are forwarded as wire
    /// messages. Throws std::system_error when the server failed (dns_hijack answers SERVFAIL).
    pace::task<std::optional<std::vector<std::byte>>> answer(
        const session_meta& session,
        std::vector<std::byte> query
    ) override;

    /// The tag of the server a query for `name` and `type` goes to, empty when a rule rejects it; `session` adds the
    /// client's side for rules.
    [[nodiscard]] std::string_view server_for(
        std::string_view name,
        std::uint16_t type,
        const session_meta* session = nullptr
    ) const;
    /// Drops every cached answer.
    void clear_cache();
    /// Cached answers, expired ones included until they are looked up or evicted.
    [[nodiscard]] std::size_t cache_size() const;
    /// Upstream queries sent so far (cache misses after coalescing), for tests and statistics.
    [[nodiscard]] std::uint64_t upstream_queries() const noexcept;

    /// After the last caller, whether all detached upstream queries have released their detours.
    [[nodiscard]] bool idle() const noexcept;
    /// Close encrypted connections before retiring their outbounds, including asynchronous QUIC drains.
    /// Other resolvers remain alive while the node retires the outbound clients that borrow this resolver.
    [[nodiscard]] bool drain_detours() noexcept;
    /// After the last caller, release each resolver on its context. Keep detours alive until true.
    [[nodiscard]] bool try_retire() noexcept;

    struct implementation;

private:
    std::shared_ptr<implementation> impl_;
};
} // namespace tau::edge::route
