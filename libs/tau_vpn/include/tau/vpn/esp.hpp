#pragma once

#include <pace/crypto/primitives.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <vector>

/// RFC 4106 AES-GCM with a 16-byte tag and 32-bit (non-extended) sequence numbers.
/// Both SA constructors take the IKE KEYMAT of one direction: 16 or 32 AES key bytes plus four salt bytes.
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
    outbound_sa(std::uint32_t spi, std::span<const std::byte> keymat, std::uint32_t last_sequence = 0);

    [[nodiscard]] std::expected<std::vector<std::byte>, seal_error> seal(
        std::span<const std::byte> payload,
        std::uint8_t next_header
    );

private:
    std::uint32_t spi_;
    std::uint32_t sequence_;
    pace::crypto::aead cipher_;
    std::array<std::byte, pace::crypto::aead::nonce_size> nonce_{};
};

class inbound_sa
{
public:
    inbound_sa(std::uint32_t spi, std::span<const std::byte> keymat);

    /// Discard malformed, unauthenticated, replayed and dummy packets. The caller must check the authenticated
    /// inner packet and its traffic selectors before forwarding.
    [[nodiscard]] std::optional<plaintext> open(std::span<const std::byte> packet);

private:
    std::uint32_t spi_;
    std::uint32_t highest_ = 0;
    std::uint64_t seen_ = 0;
    pace::crypto::aead cipher_;
    std::array<std::byte, pace::crypto::aead::nonce_size> nonce_{};
};
} // namespace tau::vpn::esp
