#pragma once

#include <pace/crypto/certificates.hpp>
#include <pace/net/tcp.hpp>

#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <edge/core/inbound.hpp>
#include <edge/core/outbound.hpp>

namespace tau::edge::services::gateway
{
struct http_route
{
    /// Exact host without the port. An empty host matches any host.
    std::string host;
    /// A path prefix matched on segment boundaries. The complete path and query go to the backend.
    std::string path = "/";
    target destination;
};

struct reverse_proxy_options
{
    /// No matching route and no fallback gives a 404.
    std::optional<target> fallback;
    /// Exact hosts take precedence over generic routes, then the longest path wins.
    std::vector<http_route> routes;
    /// With credentials the listener terminates TLS. Backends speak HTTP/1.1 in either case.
    std::shared_ptr<const pace::crypto::credentials> credentials;
};

/// Validate backend addresses and normalize and order routes before publishing a replacement.
/// make_reverse_proxy() does this internally for a fresh listener.
void prepare(reverse_proxy_options& options);

/// Bind an HTTP/1 reverse proxy. Each request connects to its configured backend through the node's
/// session_handler::connect_stream so routing and outbound policies apply on every keep-alive request.
[[nodiscard]] std::unique_ptr<inbound> make_reverse_proxy(
    pace::io_context& io,
    std::string tag,
    pace::tcp::endpoint listen,
    reverse_proxy_options options,
    session_handler& handler,
    bool dual_stack = false
);
} // namespace tau::edge::services::gateway
