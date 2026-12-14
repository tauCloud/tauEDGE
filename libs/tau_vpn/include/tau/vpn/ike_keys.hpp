#pragma once

#include <pace/crypto/primitives.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace tau::vpn::ikev2
{
/// All suites use PRF_HMAC_SHA2_256 and a 16-byte authentication tag.
enum class cipher_suite : std::uint16_t
{
    aes_128 = 128,
    aes_256 = 256,
    chacha20_poly1305 = 28,
    aes_cbc_128_sha256 = 0x1080,
    aes_cbc_256_sha256 = 0x1100
};

using aes_gcm_16 = cipher_suite; // Source compatibility for the original AES-only API.

constexpr bool is_cbc(cipher_suite suite)
{
    return suite == cipher_suite::aes_cbc_128_sha256 || suite == cipher_suite::aes_cbc_256_sha256;
}

namespace wire
{
// A directional key. Each frame contains a header, explicit IV, encrypted
// padded plaintext and a 16-byte tag. CBC authenticates before decryption.
class traffic_cipher
{
public:
    traffic_cipher(
        std::span<const std::byte> material,
        pace::crypto::direction mode,
        std::optional<cipher_suite> suite
    );

    std::size_t iv_size() const noexcept
    {
        return cbc_ ? 16 : 8;
    }

    std::size_t alignment() const noexcept
    {
        return cbc_ ? 16 : 1;
    }

    void seal(std::span<std::byte> packet, std::size_t header, std::uint64_t counter);
    bool open(std::span<const std::byte> packet, std::size_t header, std::span<std::byte> body);

private:
    std::optional<pace::crypto::aead> aead_;
    std::optional<pace::crypto::aes_cbc> cbc_;
    pace::crypto::secret_buffer integrity_;
    std::array<std::byte, pace::crypto::aead::nonce_size> nonce_{};
};
} // namespace wire

struct initial_exchange
{
    std::span<const std::byte> ni; ///< Nonce bodies, excluding payload headers, in original initiator order.
    std::span<const std::byte> nr;
    std::uint64_t spi_i = 0;
    std::uint64_t spi_r = 0;
    /// Already validated and encoded for the negotiated DH group, including any required leading zeros.
    /// Buffer bounds are 16 to 1024 bytes, independent of the group's exact length.
    std::span<const std::byte> shared_secret;
};

struct ike_keys
{
    pace::crypto::secret_buffer sk_d;
    pace::crypto::secret_buffer sk_ei; ///< Directional key bundle. AEAD appends the salt, CBC appends SK_ai or SK_ar.
    pace::crypto::secret_buffer sk_er;
    pace::crypto::secret_buffer sk_pi;
    pace::crypto::secret_buffer sk_pr;
};

struct child_keys
{
    pace::crypto::secret_buffer
        initiator_to_responder; ///< ESP KEYMAT, encryption key followed by salt or integrity key.
    pace::crypto::secret_buffer responder_to_initiator;
};

/// RFC 7296 section 2.14. The caller validates the DH group, public values and shared secret length.
/// Derivation does not authenticate the peer. Invalid input sizes, zero SPIs and unsupported profiles
/// throw std::invalid_argument. All input spans are borrowed for the duration of the call.
[[nodiscard]] ike_keys derive_ike_keys(cipher_suite cipher, const initial_exchange& exchange);

/// RFC 7296 section 2.18. Old SK_d and fresh DH, nonces and IKE SPIs are required.
[[nodiscard]] ike_keys derive_rekeyed_ike_keys(
    cipher_suite cipher,
    const initial_exchange& exchange,
    std::span<const std::byte> old_sk_d
);

/// RFC 7296 section 2.17, ESP Child SA without an additional DH exchange. Use the IKE_SA_INIT
/// nonces for the first pair and the fresh CREATE_CHILD_SA nonces for each replacement.
/// Never reinstall keys on retransmission. Fresh DH material needs a different schedule.
[[nodiscard]] child_keys derive_first_child_keys(
    cipher_suite cipher,
    std::span<const std::byte> sk_d,
    std::span<const std::byte> ni,
    std::span<const std::byte> nr
);
} // namespace tau::vpn::ikev2
