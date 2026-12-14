#pragma once

#include <pace/net/tcp.hpp>
#include <pace/runtime/io_context.hpp>

#include <memory>
#include <string>

#include <edge/core/inbound.hpp>
#include <edge/core/outbound.hpp>
#include <edge/services/gateway/upstream.hpp>

namespace tau::edge::services::gateway
{
/// Binds immediately. Each accepted connection uses the current destination without a client handshake.
/// Both io and handler must outlive run().
[[nodiscard]] std::unique_ptr<inbound> make_tcp(
    pace::io_context& io,
    std::string tag,
    pace::tcp::endpoint listen,
    pool_ptr pool,
    session_handler& handler,
    bool dual_stack = false
);
} // namespace tau::edge::services::gateway
