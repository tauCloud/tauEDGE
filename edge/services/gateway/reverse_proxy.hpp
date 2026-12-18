#pragma once

#include <pace/crypto/certificates.hpp>
#include <pace/gateway/services.hpp>
#include <pace/net/tcp.hpp>

#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <edge/core/detail/publishing.hpp>
#include <edge/core/inbound.hpp>
#include <edge/core/outbound.hpp>

namespace tau::edge::services::gateway
{
// grpc-go samples bandwidth with PING during active DATA transfer on either leg.
// A single multi-MiB echo can exceed PACE's default of 32 in a one-second window.
inline constexpr std::size_t http2_ping_budget = 1024;

struct http_destination
{
    target address;
    detail::backend_protocol protocol = detail::backend_protocol::http;
    std::optional<pace::gateway::static_files> files;
};

struct http_route
{
    /// Exact host without the port. An empty host matches any host.
    std::string host;
    /// A path prefix matched on segment boundaries. The complete path and query go to the backend.
    std::string path = "/";
    http_destination destination;
};

struct reverse_proxy_options
{
    /// No matching route and no fallback gives a 404.
    std::optional<http_destination> fallback;
    /// Exact hosts take precedence over generic routes, then the longest path wins.
    std::vector<http_route> routes;
    /// TLS frontend and optional private roots for upstream authentication.
    std::shared_ptr<const pace::crypto::credentials> credentials;
    std::shared_ptr<const pace::crypto::trust_store> trust;
    std::vector<std::string> alpn{"h2", "http/1.1"};
    bool quic = false;
    bool h2c = false;
    std::string alt_svc;
    std::optional<std::size_t> max_request_bytes;
    std::optional<std::size_t> max_response_bytes;
};

/// Validate backend addresses and normalize and order routes before publishing a replacement.
/// make_reverse_proxy() does this internally for a fresh listener.
void prepare(reverse_proxy_options& options);

/// Bind an HTTP/1, HTTP/2 or HTTP/3 listener. The node's session_handler controls dialing and
/// whether its route is eligible for reuse.
[[nodiscard]] std::unique_ptr<inbound> make_reverse_proxy(
    pace::io_context& io,
    std::string tag,
    pace::tcp::endpoint listen,
    reverse_proxy_options options,
    session_handler& handler,
    bool dual_stack = false
);
} // namespace tau::edge::services::gateway
