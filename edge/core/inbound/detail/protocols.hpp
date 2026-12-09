#pragma once

// Internal to the proxy inbounds: the protocol handshakes the socks, http and mixed inbounds share.

#include <pace/net/tcp.hpp>
#include <pace/runtime/cancellation.hpp>
#include <pace/runtime/task.hpp>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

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

/// A dual-stack socket reports IPv4 peers as ::ffff:a.b.c.d; sessions speak plain IPv4.
[[nodiscard]] std::string unmap_ipv4(std::string address);

/// The account matching `username` and `password`, compared in constant time per account.
[[nodiscard]] bool check_user(
    const std::vector<proxy_user>& users,
    std::string_view username,
    std::string_view password
) noexcept;

/// "host:port", "[v6]:port", "host" or "[v6]" (the last two take `default_port`; 0 makes the port mandatory).
/// The host comes back unbracketed. Nothing for anything else, port 0 included.
[[nodiscard]] std::optional<target> parse_authority(std::string_view text, std::uint16_t default_port);

/// Decodes standard base64 (RFC 4648 §4, with padding). Nothing for malformed input.
[[nodiscard]] std::optional<std::string> decode_base64(std::string_view text);
} // namespace tau::edge::detail
