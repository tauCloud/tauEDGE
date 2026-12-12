#pragma once

#include <pace/crypto/primitives.hpp>

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

#include <tau/vpn/ikev2.hpp>

namespace tau::vpn::ikev2
{
/// RFC 5282, one outer SK payload. Supply 16 or 32 AES key bytes plus four salt bytes (SK_ei or SK_er).
/// Each direction needs a single serialized sender for the entire lifetime of a fresh traffic key.
/// Retransmit the original wire image. Never restart a counter under an existing key.
class sk_sender
{
public:
    explicit sk_sender(std::span<const std::byte> sk_e);

    /// No IKE_SA_INIT or nested SK. Invalid messages return nullopt. Exhaustion throws std::overflow_error.
    [[nodiscard]] std::optional<std::vector<std::byte>> seal(const header& fields, std::span<const payload_view> inner);

private:
    pace::crypto::aead cipher_;
    std::array<std::byte, pace::crypto::aead::nonce_size> nonce_{};
    std::uint64_t iv_ = 0;
};

/// Owns and wipes decrypted bytes. The views are valid for the lifetime of the message.
class sk_message
{
public:
    sk_message(sk_message&&) noexcept = default;
    sk_message& operator=(sk_message&&) noexcept = default;

    [[nodiscard]] const message_view& view() const noexcept
    {
        return view_;
    }

private:
    friend std::optional<sk_message> open_sk(std::span<const std::byte>, std::span<const std::byte>);
    sk_message() = default;
    pace::crypto::secret_buffer plaintext_;
    message_view view_;
};

/// Authenticates the exact IKE and SK headers and ciphertext before parsing inner payloads. The caller
/// checks direction, SPIs, exchange, message IDs, duplicates and peer AUTH. Invalid key sizes throw.
[[nodiscard]] std::optional<sk_message> open_sk(std::span<const std::byte> sk_e, std::span<const std::byte> packet);
} // namespace tau::vpn::ikev2
