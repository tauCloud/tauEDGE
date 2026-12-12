#pragma once

#include <edge/services/gateway/reverse_proxy.hpp>

namespace tau::edge::services::gateway
{
/// An HTTP listener that accepts a prepared route table and TLS identity on its own IO context.
class http_publisher
{
public:
    virtual ~http_publisher() = default;

    /// The caller must have validated and ordered the replacement with prepare().
    virtual void publish(reverse_proxy_options options) noexcept = 0;
};
} // namespace tau::edge::services::gateway
