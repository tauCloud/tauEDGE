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

namespace tau::proxy
{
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
    tau::proxy::host host;
    std::uint16_t port = 0;

    [[nodiscard]] bool is_domain() const noexcept { return std::holds_alternative<std::string>(host); }
    /// "1.2.3.4:443", "[2001:db8::1]:443" or "example.com:443".
    [[nodiscard]] std::string to_string() const;

    friend bool operator==(const destination&, const destination&) = default;
};

/// Parse "host:port", "[v6]:port" or a bare literal host without a port (port 0).
[[nodiscard]] std::expected<destination, std::string> parse_destination(std::string_view text);

/// Format a host without a port; IPv6 is printed in RFC 5952 canonical form without brackets.
[[nodiscard]] std::string format_host(const host& value);

/// Wire value of each address kind. Protocols disagree: SOCKS5, Trojan, Shadowsocks and Hysteria2's
/// UDP use 1/3/4, VLESS and VMess use 1/2/3.
struct address_codes
{
    std::uint8_t ipv4;
    std::uint8_t domain;
    std::uint8_t ipv6;
};
inline constexpr address_codes socks_address_codes{1, 3, 4};
inline constexpr address_codes vless_address_codes{1, 2, 3};

/// Order of the port relative to the address on the wire.
enum class port_position
{
    after_address,  ///< SOCKS5, Trojan, Shadowsocks: type, address, port
    before_address, ///< VLESS, VMess: port, type, address
};

enum class decode_error
{
    need_more,        ///< The buffer ends inside the address; read more and retry.
    unknown_type,     ///< Address type byte matches none of the codes.
    invalid_domain,   ///< Empty domain, or a domain containing a NUL byte.
};

struct decoded_destination
{
    tau::proxy::destination destination;
    std::size_t consumed = 0; ///< Bytes of the input that belong to the address.
};

/// Append the wire form of `value`. Throws std::length_error for a domain longer than 255 bytes.
void encode_destination(std::vector<std::byte>& out, const destination& value, address_codes codes,
                        port_position order = port_position::after_address);

/// Decode a destination from the start of `in`. `need_more` means the address is incomplete.
[[nodiscard]] std::expected<decoded_destination, decode_error> decode_destination(
    std::span<const std::byte> in, address_codes codes, port_position order = port_position::after_address);
} // namespace tau::proxy
