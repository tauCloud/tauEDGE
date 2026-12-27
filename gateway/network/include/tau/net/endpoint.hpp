#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace tau::net
{
struct target
{
    std::string host;
    std::uint16_t port = 0;

    friend bool operator==(const target&, const target&) = default;
};

/// A 4-byte IPv4 address in network byte order.
struct ipv4_address
{
    std::array<std::uint8_t, 4> bytes{};
    friend bool operator==(const ipv4_address&, const ipv4_address&) = default;
};

/// A 16-byte IPv6 address in network byte order.
struct ipv6_address
{
    std::array<std::uint8_t, 16> bytes{};
    friend bool operator==(const ipv6_address&, const ipv6_address&) = default;
};

/// The host part of a proxy destination: a literal address or an unresolved domain name.
using host = std::variant<ipv4_address, ipv6_address, std::string>;

/// Where a proxied connection or datagram is going. Domains stay unresolved so the
/// outbound side (or the remote server) decides where to resolve them.
struct destination
{
    tau::net::host host;
    std::uint16_t port = 0;

    [[nodiscard]] bool is_domain() const noexcept
    {
        return std::holds_alternative<std::string>(host);
    }

    /// "1.2.3.4:443", "[2001:db8::1]:443" or "example.com:443".
    [[nodiscard]] std::string to_string() const;

    friend bool operator==(const destination&, const destination&) = default;
};

/// Parse "host:port", "[v6]:port" or a bare literal host without a port (port 0).
[[nodiscard]] std::expected<destination, std::string> parse_destination(std::string_view text);

[[nodiscard]] std::string format_address(std::span<const std::byte> bytes);

/// Format a host without a port; IPv6 is printed in RFC 5952 canonical form without brackets.
[[nodiscard]] std::string format_host(const host& value);
} // namespace tau::net
