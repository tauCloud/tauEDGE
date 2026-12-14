#pragma once

#include <pace/net/tcp.hpp>

#include <map>
#include <memory>
#include <optional>
#include <string>

#include <edge/core/inbound.hpp>
#include <edge/core/outbound.hpp>

namespace tau::edge::services::gateway
{
struct tls_routes
{
    std::optional<target> fallback;
    std::map<std::string, target, std::less<>> names;
};

class tls_publisher
{
public:
    virtual ~tls_publisher() = default;
    virtual void publish(tls_routes routes) noexcept = 0;
};

/// Inspect a bounded ClientHello, then relay its original wire bytes without terminating TLS.
[[nodiscard]] std::unique_ptr<inbound> make_tls_passthrough(
    pace::io_context& io,
    std::string tag,
    pace::tcp::endpoint listen,
    tls_routes routes,
    session_handler& handler,
    bool dual_stack = false
);
} // namespace tau::edge::services::gateway
