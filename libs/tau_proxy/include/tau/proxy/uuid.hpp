#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace tau::proxy
{
/// A 16-byte user identifier as used by VLESS, VMess and TUIC.
struct uuid
{
    std::array<std::uint8_t, 16> bytes{};

    /// Parse the canonical 8-4-4-4-12 hexadecimal form (case-insensitive), or the 32-digit form without dashes.
    [[nodiscard]] static std::optional<uuid> parse(std::string_view text) noexcept;
    /// Parse a user id as Xray and sing-box do for VLESS, VMess and TUIC: a UUID as parse() accepts it, or any other
    /// string of 1 to 30 bytes mapped to its UUIDv5 under the nil namespace (SHA-1 of 16 zero bytes and the string).
    /// std::nullopt for an empty string or a longer non-UUID string.
    [[nodiscard]] static std::optional<uuid> parse_id(std::string_view text);
    /// Lowercase canonical form.
    [[nodiscard]] std::string to_string() const;

    friend bool operator==(const uuid&, const uuid&) = default;
    friend auto operator<=>(const uuid&, const uuid&) = default;
};
} // namespace tau::proxy
