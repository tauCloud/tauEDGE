#pragma once

// Internal to the proxy inbounds: the protocol handshakes the socks, http and mixed inbounds share.

#include <pace/net/tcp.hpp>
#include <pace/runtime/cancellation.hpp>
#include <pace/runtime/task.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <edge/core/detail/address.hpp>
#include <edge/core/inbound/proxy_inbound.hpp>

namespace tau::edge::detail
{
/// What a protocol handshake needs from its inbound.
struct inbound_context
{
    const proxy_inbound_options& options;
    session_handler& handler;
    /// The inbound's protocol (session_meta::inbound_type).
    std::string_view type;
};

/// Serves a SOCKS connection whose version byte (4 or 5) was already read: `version` is replayed to the handshake.
pace::task<void> serve_socks(
    const inbound_context& inbound,
    pace::tcp::stream client,
    std::byte version,
    pace::deadline handshake
);

/// Serves an HTTP proxy connection; `pre_read` (bytes already read from it) is replayed first.
pace::task<void> serve_http(
    const inbound_context& inbound,
    pace::tcp::stream client,
    std::span<const std::byte> pre_read,
    pace::deadline handshake
);

/// The milliseconds left before `until`, at least 1 (PACE's timeouts must be positive).
[[nodiscard]] std::chrono::milliseconds remaining(pace::deadline until) noexcept;

/// The account matching `username` and `password`, compared in constant time per account.
[[nodiscard]] bool check_user(
    const std::vector<proxy_user>& users,
    std::string_view username,
    std::string_view password
) noexcept;
} // namespace tau::edge::detail
