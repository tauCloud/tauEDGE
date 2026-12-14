#pragma once

#include <pace/crypto/primitives.hpp>

#include <cstddef>
#include <cstdint>
#include <span>

namespace tau::vpn::ikev2
{
/// Only PRF_HMAC_SHA2_256 and ENCR_AES_GCM_16, without a separate integrity transform.
/// The caller checks the negotiated transforms and key length before selecting either profile.
enum class aes_gcm_16 : std::uint16_t
{
    aes_128 = 128,
    aes_256 = 256,
};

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
    pace::crypto::secret_buffer sk_ei; ///< AES key followed by four salt bytes. SK_ai and SK_ar have zero length.
    pace::crypto::secret_buffer sk_er;
    pace::crypto::secret_buffer sk_pi;
    pace::crypto::secret_buffer sk_pr;
};

struct child_keys
{
    pace::crypto::secret_buffer initiator_to_responder; ///< ESP KEYMAT, including four salt bytes per direction.
    pace::crypto::secret_buffer responder_to_initiator;
};

/// RFC 7296 section 2.14. The caller validates the DH group, public values and shared secret length.
/// Derivation does not authenticate the peer. Invalid input sizes, zero SPIs and unsupported profiles
/// throw std::invalid_argument. All input spans are borrowed for the duration of the call.
[[nodiscard]] ike_keys derive_ike_keys(aes_gcm_16 cipher, const initial_exchange& exchange);

/// RFC 7296 section 2.18. Old SK_d and fresh DH, nonces and IKE SPIs are required.
[[nodiscard]] ike_keys derive_rekeyed_ike_keys(
    aes_gcm_16 cipher,
    const initial_exchange& exchange,
    std::span<const std::byte> old_sk_d
);

/// RFC 7296 section 2.17, ESP Child SA without an additional DH exchange. Use the IKE_SA_INIT
/// nonces for the first pair and the fresh CREATE_CHILD_SA nonces for each replacement.
/// Never reinstall keys on retransmission. Fresh DH material needs a different schedule.
[[nodiscard]] child_keys derive_first_child_keys(
    aes_gcm_16 cipher,
    std::span<const std::byte> sk_d,
    std::span<const std::byte> ni,
    std::span<const std::byte> nr
);
} // namespace tau::vpn::ikev2
