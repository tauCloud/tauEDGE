#pragma once

// The REALITY server implements its own TLS 1.3 key schedule and record protection on pace::crypto.
// It mirrors a borrowed ServerHello and handshake record sizes. Adopting the server hooks from
// PACE 1.1 (#55) requires reproducing these wire-level details.

#include <pace/crypto/primitives.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace tau::proxy::reality::tls13
{
namespace crypto = pace::crypto;

inline constexpr std::uint8_t record_change_cipher_spec = 20;
inline constexpr std::uint8_t record_alert = 21;
inline constexpr std::uint8_t record_handshake = 22;
inline constexpr std::uint8_t record_application_data = 23;
inline constexpr std::size_t record_header_size = 5;
inline constexpr std::size_t max_plaintext = 16384;
inline constexpr std::size_t max_ciphertext = max_plaintext + 256;

/// A TLS 1.3 cipher suite: its AEAD and transcript hash.
struct suite
{
    std::uint16_t id = 0;
    crypto::cipher cipher = crypto::cipher::aes_128_gcm;
    crypto::hash hash = crypto::hash::sha256;

    [[nodiscard]] std::size_t hash_size() const
    {
        return crypto::hash_size(hash);
    }
};

/// TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384 or TLS_CHACHA20_POLY1305_SHA256; std::nullopt otherwise.
[[nodiscard]] std::optional<suite> find_suite(std::uint16_t id) noexcept;

/// HKDF-Expand-Label(secret, label, context, length).
[[nodiscard]] crypto::secret_buffer expand_label(
    crypto::hash hash,
    std::span<const std::byte> secret,
    std::string_view label,
    std::span<const std::byte> context,
    std::size_t length
);

/// Derive-Secret(secret, label, transcript_hash).
[[nodiscard]] crypto::secret_buffer derive_secret(
    crypto::hash hash,
    std::span<const std::byte> secret,
    std::string_view label,
    std::span<const std::byte> transcript_hash
);

/// One direction of record protection.
class traffic_keys
{
public:
    traffic_keys(const suite& negotiated, std::span<const std::byte> secret, crypto::direction mode);

    /// Appends a protected record: `content` + content type + `padding` zero bytes, sealed.
    void seal(
        std::vector<std::byte>& out,
        std::uint8_t content_type,
        std::span<const std::byte> content,
        std::size_t padding = 0
    );

    /// Opens a protected record in place: `record` holds the header and the ciphertext. Returns the inner content
    /// type and the plaintext (a view into `record`), or std::nullopt when authentication fails or the inner
    /// plaintext is all padding.
    [[nodiscard]] std::optional<std::pair<std::uint8_t, std::span<std::byte>>> open(std::span<std::byte> record);

    /// RFC 8446 section 7.2 KeyUpdate: replaces the secret with its "traffic upd" successor.
    void update();

private:
    void install();

    suite suite_;
    crypto::direction mode_;
    crypto::secret_buffer secret_;
    std::optional<crypto::aead> aead_;
    std::array<std::byte, 12> iv_{};
    std::uint64_t sequence_ = 0;
    std::vector<std::byte> scratch_;
};

/// The TLS 1.3 key schedule from the (EC)DHE secret, without PSK.
struct key_schedule
{
    key_schedule(const suite& negotiated, std::span<const std::byte> shared_secret);

    /// Handshake traffic secrets for the transcript hash of ClientHello..ServerHello.
    void derive_handshake(std::span<const std::byte> transcript_hash);
    /// Application traffic secrets for the transcript hash of ClientHello..server Finished.
    void derive_application(std::span<const std::byte> transcript_hash);
    /// Finished verify_data from a handshake traffic secret and a transcript hash.
    [[nodiscard]] crypto::secret_buffer finished(
        std::span<const std::byte> base_secret,
        std::span<const std::byte> transcript_hash
    ) const;

    suite negotiated;
    crypto::secret_buffer handshake_secret;
    crypto::secret_buffer master_secret;
    crypto::secret_buffer client_handshake;
    crypto::secret_buffer server_handshake;
    crypto::secret_buffer client_application;
    crypto::secret_buffer server_application;
};
} // namespace tau::proxy::reality::tls13
