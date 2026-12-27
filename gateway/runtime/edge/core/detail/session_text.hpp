#pragma once

#include <format>
#include <string>
#include <string_view>
#include <system_error>

#include <edge/core/session.hpp>

namespace tau::edge::detail
{
/// "host:port", with IPv6 literals bracketed, for log lines.
[[nodiscard]] inline std::string format_target(const target& value)
{
    if (value.host.find(':') != std::string::npos)
    {
        return std::format("[{}]:{}", value.host, value.port);
    }
    return std::format("{}:{}", value.host, value.port);
}

[[nodiscard]] inline std::string_view network_name(network value) noexcept
{
    return value == network::tcp ? "tcp" : "udp";
}

/// Cancellation and deadline expiry: the expected way for a session to end when the node shuts down or a timer
/// fires, not worth more than a debug line.
[[nodiscard]] inline bool is_cancellation(const std::error_code& code) noexcept
{
    return code == std::errc::operation_canceled || code == std::errc::timed_out;
}
} // namespace tau::edge::detail
