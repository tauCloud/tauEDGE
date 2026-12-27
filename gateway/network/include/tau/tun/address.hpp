#pragma once

#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace tau::tun
{
enum class ip_version : std::uint8_t
{
    v4 = 4,
    v6 = 6,
};

/// An IPv4 or IPv6 address in network byte order. IPv4 uses the first four bytes; the rest stay zero.
struct ip_address
{
    ip_version version = ip_version::v4;
    std::array<std::uint8_t, 16> bytes{};

    [[nodiscard]] static constexpr ip_address v4(
        std::uint8_t a,
        std::uint8_t b,
        std::uint8_t c,
        std::uint8_t d
    ) noexcept
    {
        ip_address result;
        result.bytes[0] = a;
        result.bytes[1] = b;
        result.bytes[2] = c;
        result.bytes[3] = d;
        return result;
    }

    [[nodiscard]] static ip_address v4(std::span<const std::byte, 4> raw) noexcept;
    [[nodiscard]] static ip_address v6(std::span<const std::byte, 16> raw) noexcept;
    /// Dotted IPv4 or RFC 4291 IPv6 text (no brackets, no zone).
    [[nodiscard]] static std::optional<ip_address> parse(std::string_view text);

    /// 4 or 16 bytes.
    [[nodiscard]] std::size_t size() const noexcept
    {
        return version == ip_version::v4 ? 4 : 16;
    }

    [[nodiscard]] std::span<const std::uint8_t> view() const noexcept
    {
        return {bytes.data(), size()};
    }

    /// RFC 5952 form for IPv6.
    [[nodiscard]] std::string to_string() const;

    friend auto operator<=>(const ip_address&, const ip_address&) = default;
};

/// An address with a prefix length, e.g. 10.0.0.1/24 or fd00::1/64.
struct ip_prefix
{
    ip_address address;
    std::uint8_t length = 0;

    /// "a.b.c.d/n" or "v6/n"; a bare address means a host prefix (/32 or /128).
    [[nodiscard]] static std::optional<ip_prefix> parse(std::string_view text);
    [[nodiscard]] std::string to_string() const;
    /// The prefix with host bits cleared.
    [[nodiscard]] ip_prefix network() const noexcept;
    [[nodiscard]] bool contains(const ip_address& address) const noexcept;

    friend auto operator<=>(const ip_prefix&, const ip_prefix&) = default;
};

/// An address and transport port.
struct endpoint
{
    ip_address address;
    std::uint16_t port = 0;

    /// "1.2.3.4:80" or "[::1]:80".
    [[nodiscard]] std::string to_string() const;

    friend auto operator<=>(const endpoint&, const endpoint&) = default;
};

/// FNV-1a over the meaningful bytes; good enough for flow tables.
struct endpoint_hash
{
    std::size_t operator()(const endpoint& value) const noexcept;
};
} // namespace tau::tun
