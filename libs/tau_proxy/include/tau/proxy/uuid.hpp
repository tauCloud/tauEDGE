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
    // Mapping a non-UUID VLESS id to UUIDv5 (as Xray/sing-box do) needs SHA-1; it waits for
    // pace::crypto SHA-1 (TabNahida/PACE#40).
    /// Lowercase canonical form.
    [[nodiscard]] std::string to_string() const;

    friend bool operator==(const uuid&, const uuid&) = default;
    friend auto operator<=>(const uuid&, const uuid&) = default;
};
} // namespace tau::proxy
