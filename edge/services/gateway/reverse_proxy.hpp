#pragma once

#include <pace/crypto/certificates.hpp>
#include <pace/gateway/services.hpp>
#include <pace/net/tcp.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <edge/core/detail/publishing.hpp>
#include <edge/core/inbound.hpp>
#include <edge/core/outbound.hpp>
#include <edge/core/site.hpp>
#include <edge/services/gateway/directory.hpp>

namespace tau::edge::services::gateway
{
class web_proxy;
class asset_cache;

/// The listening context lazily creates one PACE proxy per registered service.
struct tunnel_origin
{
    std::string tag;
    mutable target address{};
    mutable std::shared_ptr<const web_proxy> proxy{};
};

using peer_key = std::array<std::byte, 32>;

struct site_reader
{
    std::string node;
    std::optional<std::int64_t> expires_at;
};

struct http_destination
{
    target address;
    detail::backend_protocol protocol = detail::backend_protocol::http;
    std::optional<pace::gateway::static_files> files;
    std::shared_ptr<const web_proxy> proxy;
    std::shared_ptr<asset_cache> cache{};
    std::vector<tunnel_origin> tunnels{};
    /// Built during prepare(), so dispatch can offer an immutable candidate list without allocation.
    std::vector<std::string> tags{};
    mutable std::string last_tunnel{};
    std::vector<directory_entry::pointer> directory{};
    std::map<peer_key, site_reader> readers{};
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
    /// Require client authentication on this TLS listener. Never use the upstream trust store here.
    std::shared_ptr<const pace::crypto::trust_store> client_trust;
    /// Client credentials for one authenticated HTTPS or HTTP/2 origin.
    std::shared_ptr<const pace::crypto::credentials> upstream_identity;
    std::vector<std::string> alpn{"h2", "http/1.1"};
    bool quic = false;
    bool h2c = false;
    std::string alt_svc;
    std::optional<std::size_t> max_request_bytes;
    std::optional<std::size_t> max_response_bytes;
    std::map<std::string, directory_entry::pointer> subscriptions{};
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
