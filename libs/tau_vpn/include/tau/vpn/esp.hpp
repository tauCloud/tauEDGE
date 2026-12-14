#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <vector>

#include <tau/vpn/ike_keys.hpp>

/// RFC 4106 AES-GCM, RFC 7634 ChaCha20-Poly1305 or AES-CBC with HMAC-SHA-256-128.
/// 32-bit (non-extended) sequence numbers. Omitted suite implies AES-GCM.
/// Both SA constructors take the IKE KEYMAT of one direction: encryption key plus salt or integrity key.
/// Invalid lengths and reserved SPIs (0 through 255) throw std::invalid_argument. Serialize calls on each SA.
namespace tau::vpn::esp
{
/// The wire size limit is independent of any stricter path MTU imposed by the caller.
inline constexpr std::size_t max_packet_size = 65535;
inline constexpr std::size_t replay_window = 64;

struct plaintext
{
    std::uint8_t next_header; ///< IP protocol number, e.g. 4 or 41 for an inner IPv4 or IPv6 packet.
    std::vector<std::byte> payload;
};

enum class seal_error
{
    packet_too_large,
    rekey_required,
};

/// Use fresh, independent KEYMAT for each direction and each new SA, including after a restart.
/// The explicit IV is the zero-extended sequence number. Never rewind last_sequence under the same key.
class outbound_sa
{
public:
    outbound_sa(
        std::uint32_t spi,
        std::span<const std::byte> keymat,
        std::uint32_t last_sequence = 0,
        std::optional<ikev2::cipher_suite> suite = {}
    );

    [[nodiscard]] std::expected<std::vector<std::byte>, seal_error> seal(
        std::span<const std::byte> payload,
        std::uint8_t next_header
    );

private:
    std::uint32_t spi_;
    std::uint32_t sequence_;
    ikev2::wire::traffic_cipher cipher_;
};

class inbound_sa
{
public:
    inbound_sa(std::uint32_t spi, std::span<const std::byte> keymat, std::optional<ikev2::cipher_suite> suite = {});

    /// Discard malformed, unauthenticated, replayed and dummy packets. The caller must check the authenticated
    /// inner packet and its traffic selectors before forwarding.
    [[nodiscard]] std::optional<plaintext> open(std::span<const std::byte> packet);

private:
    std::uint32_t spi_;
    std::uint32_t highest_ = 0;
    std::uint64_t seen_ = 0;
    ikev2::wire::traffic_cipher cipher_;
};
} // namespace tau::vpn::esp
