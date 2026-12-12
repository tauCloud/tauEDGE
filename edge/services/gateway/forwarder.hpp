#pragma once

#include <edge/services/gateway/upstream.hpp>

namespace tau::edge::services::gateway
{
/// Switch the source of new destinations on the listening context. Existing sessions keep their selection.
class forwarder
{
public:
    virtual ~forwarder() = default;
    virtual void set_upstream(pool_ptr pool) = 0;
};
} // namespace tau::edge::services::gateway
