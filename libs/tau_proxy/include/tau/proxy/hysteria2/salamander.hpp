#pragma once

#include <array>
#include <cstddef>
#include <memory>
#include <span>
#include <string_view>
#include <vector>

namespace tau::proxy::hysteria2
{
/// Salamander obfuscation of whole UDP payloads: an 8-byte random salt followed by the payload XORed with the
/// repeated 32-byte key BLAKE2b-256(password || salt). Payloads of 8 bytes or fewer do not decode.
class salamander
{
public:
    /// Length of the salt in front of every obfuscated payload.
    static constexpr std::size_t salt_size = 8;
    /// Length of the BLAKE2b-256 key.
    static constexpr std::size_t key_size = 32;
    /// Shortest password the reference accepts.
    static constexpr std::size_t min_password_size = 4;

    /// Throws std::invalid_argument for a password shorter than min_password_size bytes.
    explicit salamander(std::string_view password);

    /// Obfuscates `payload` with `salt` into `out` (resized to salt_size + payload size). For tests and tools.
    void obfuscate(
        std::span<const std::byte> payload,
        std::span<const std::byte, salt_size> salt,
        std::vector<std::byte>& out
    ) const;
    /// Obfuscates `datagram` in place with a fresh random salt.
    void obfuscate(std::vector<std::byte>& datagram) const;
    /// Deobfuscates `datagram` in place; false (and `datagram` unspecified) when it is 8 bytes or shorter.
    [[nodiscard]] bool deobfuscate(std::vector<std::byte>& datagram) const;

    /// The XOR key for `salt`.
    [[nodiscard]] std::array<std::byte, key_size> key(std::span<const std::byte, salt_size> salt) const;

private:
    std::vector<std::byte> password_;
};

/// The QUIC packet transform policy of Hysteria 2 endpoints (a pace::quic datagram_transform): unchanged datagrams
/// when default-constructed, Salamander when built from a password. Copies share the password.
class obfuscator
{
public:
    /// No obfuscation.
    obfuscator() = default;
    /// Salamander with `password`; throws std::invalid_argument for one shorter than 4 bytes.
    explicit obfuscator(std::string_view password);

    /// Whether Salamander is on.
    [[nodiscard]] bool enabled() const noexcept
    {
        return static_cast<bool>(salamander_);
    }

    /// Outgoing UDP payload.
    [[nodiscard]] bool encode(std::vector<std::byte>& datagram) const;
    /// Incoming UDP payload; false drops it.
    [[nodiscard]] bool decode(std::vector<std::byte>& datagram) const;

private:
    std::shared_ptr<const salamander> salamander_;
};
} // namespace tau::proxy::hysteria2
