#pragma once

#include <pace/runtime/task.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

#include <edge/core/outbound.hpp>
#include <edge/core/resolver.hpp>

namespace tau::edge
{
/// Answers one intercepted DNS query. The seam where a resolver policy plugs in (cache, fakeip, per-domain
/// upstreams: edge/route in M1); dns_forwarder is the plain one.
class dns_query_handler
{
public:
    virtual ~dns_query_handler() = default;

    /// `session` is the client's: its transport says whether the query came over UDP or TCP, its destination which
    /// server the client asked. Returns the response message, or nothing to drop the query. An exception makes the
    /// hijack answer SERVFAIL.
    virtual pace::task<std::optional<std::vector<std::byte>>> answer(
        const session_meta& session,
        std::vector<std::byte> query
    ) = 0;
};

struct dns_forwarder_options
{
    /// Numeric upstream servers, tried in order; see parse_dns_upstream().
    std::vector<target> upstreams;
    /// Budget for one query across every attempt.
    std::chrono::milliseconds timeout{5000};
    /// Budget for one attempt at one upstream (UDP plus its TCP retry after truncation).
    std::chrono::milliseconds attempt_timeout{2000};
    /// Rounds over the upstream list.
    unsigned tries = 2;
};

/// Forwards each query unchanged to the upstreams through an outbound (normally the direct one, so the queries
/// leave the tunnel). A query that came over UDP goes over UDP and is retried over TCP when the reply is truncated;
/// one that came over TCP goes over TCP. Every attempt uses a fresh socket, so the source port is random per query.
class dns_forwarder final : public dns_query_handler
{
public:
    /// Throws std::invalid_argument for no upstreams or a non-positive budget.
    dns_forwarder(outbound& via, dns_forwarder_options options);

    /// Throws std::system_error when every attempt failed: the last attempt's error, timed_out when the budget ran out.
    pace::task<std::optional<std::vector<std::byte>>> answer(
        const session_meta& session,
        std::vector<std::byte> query
    ) override;

private:
    pace::task<std::vector<std::byte>> exchange_udp(
        const session_meta& session,
        const target& upstream,
        std::span<const std::byte> query
    );
    pace::task<std::vector<std::byte>> exchange_tcp(
        const session_meta& session,
        const target& upstream,
        std::span<const std::byte> query
    );

    outbound& via_;
    dns_forwarder_options options_;
};

/// Answers A and AAAA queries (class IN) from a resolver: the DNS client of edge/route, with its cache and
/// per-domain servers, or any other. The answer carries the addresses under the question's name with the resolver's
/// TTL; NXDOMAIN and NODATA pass through. Other queries go to `others`, or get an empty NOERROR answer without it.
class resolver_query_handler final : public dns_query_handler
{
public:
    explicit resolver_query_handler(resolver& names, dns_query_handler* others = nullptr) noexcept;

    /// Nothing for a message that is not a standard query. Throws std::system_error for a lookup failure other than
    /// NXDOMAIN and NODATA (dns_hijack then answers SERVFAIL).
    pace::task<std::optional<std::vector<std::byte>>> answer(
        const session_meta& session,
        std::vector<std::byte> query
    ) override;

private:
    resolver& names_;
    dns_query_handler* others_;
};

/// "1.1.1.1", "1.1.1.1:53", "2606:4700::1111", "[2606:4700::1111]:53". The port defaults to 53. Throws
/// std::invalid_argument for anything else (host names included: an upstream must not need DNS itself).
[[nodiscard]] target parse_dns_upstream(std::string_view text);

struct dns_hijack_options
{
    /// Sessions to this destination port are answered locally.
    std::uint16_t port = 53;
    /// A hijacked UDP session or TCP connection with no query for this long ends.
    std::chrono::milliseconds idle_timeout{20000};
    /// Queries one UDP session may have in flight; more are dropped, as an overloaded server would.
    std::size_t max_pending = 64;
};

/// A session_handler decorator: sessions to port 53 (UDP datagrams, or TCP with RFC 1035 two-byte length framing)
/// are answered through a dns_query_handler, everything else goes to the inner handler. In TUN global mode the
/// system's DNS servers stay as they are; routes carry their traffic into the tunnel and this answers it, as
/// sing-box's hijack-dns does.
///
/// A UDP session is hijacked as a whole when its first destination is the DNS port. Later datagrams it sends to
/// another port are dropped, and a session that starts elsewhere is never hijacked: DNS clients use one socket per
/// server and query, so the split is not worth a demultiplexer.
class dns_hijack final : public session_handler
{
public:
    dns_hijack(session_handler& inner, dns_query_handler& queries, dns_hijack_options options = {});

    pace::task<void> handle_stream(session_meta session, std::unique_ptr<stream> client) override;
    pace::task<void> handle_datagram(session_meta session, std::unique_ptr<datagram_session> client) override;

private:
    pace::task<std::optional<std::vector<std::byte>>> respond(
        const session_meta& session,
        std::vector<std::byte> query
    );
    pace::task<void> serve_stream(const session_meta& session, stream& client);
    pace::task<void> serve_datagrams(const session_meta& session, datagram_session& client);

    session_handler& inner_;
    dns_query_handler& queries_;
    dns_hijack_options options_;
};

/// A SERVFAIL response to `query` (same ID and question), or nothing when the query is too malformed to answer.
[[nodiscard]] std::optional<std::vector<std::byte>> make_dns_servfail(std::span<const std::byte> query);
} // namespace tau::edge
