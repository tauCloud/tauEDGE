#pragma once

#include <array>
#include <chrono>
#include <memory>
#include <string_view>

#include <tau/transfer/packet.hpp>
#include <tau/vpn/wireguard_message.hpp>

namespace tau::vpn::wireguard
{
using key = std::array<std::byte, 32>;
using transfer::packet;

/// Read a nonzero WireGuard key in padded standard Base64. Invalid input throws std::invalid_argument.
void decode_key(std::string_view text, key& output);

[[nodiscard]] key public_key(const key& private_key);

/// Recover the claimed initiator key for a public-key lookup. This only verifies MAC1 and the encrypted static
/// field. The selected peer must still authenticate the initiation with respond() before any endpoint update.
[[nodiscard]] std::optional<key> initiator_public_key(const key& private_key, std::span<const std::byte> initiation);

/// Noise_IKpsk2 for one configured pair, used serially. The caller owns UDP, AllowedIPs, retry/keepalive timers,
/// and rate limiting. Unauthenticated messages cannot establish a session or advance replay state.
class peer
{
public:
    using clock = std::chrono::steady_clock;
    using time_source = clock::time_point (*)() noexcept;

    /// An omitted pre-shared key uses the protocol's all-zero PSK. Throws std::invalid_argument for invalid keys.
    peer(const key& private_key, const key& remote_public, const key& preshared = {}, time_source now = clock::now);
    ~peer();
    peer(peer&&) noexcept;
    peer& operator=(peer&&) noexcept;
    peer(const peer&) = delete;
    peer& operator=(const peer&) = delete;

    /// Compare only the configured keys, independent of any handshake, transport keys or timers.
    [[nodiscard]] bool same_keys(const peer& other) const noexcept;

    /// Generate fresh ephemeral keys for each attempt. Existing transport keys remain usable while negotiating.
    [[nodiscard]] packet initiate();
    [[nodiscard]] std::optional<packet> respond(std::span<const std::byte> initiation);
    /// On success send data or an empty keepalive promptly to confirm the response to the other peer.
    [[nodiscard]] bool finish(std::span<const std::byte> response);
    /// Include the authenticated cookie in subsequent handshakes for this peer.
    [[nodiscard]] bool consume_cookie(std::span<const std::byte> reply);

    /// One IPv4/IPv6 packet or an empty keepalive. A nonzero inner MTU limits the packet and its padding.
    /// Returns nullopt if unusable, too large or malformed.
    [[nodiscard]] std::optional<packet> encrypt(std::span<const std::byte> ip = {}, std::size_t mtu = 0);
    /// Returns the inner IP packet without padding, an empty keepalive or nullopt on rejection.
    [[nodiscard]] std::optional<packet> decrypt(std::span<const std::byte> message);

    /// An index match is a routing hint. Only authenticated decryption establishes the sender's identity.
    [[nodiscard]] bool owns(std::uint32_t local_index) const noexcept;
    /// True when a confirmed unexpired sending key is available.
    [[nodiscard]] bool ready() const noexcept;
    /// True when a handshake is due, including when no sending key remains.
    [[nodiscard]] bool needs_rekey() const noexcept;

private:
    struct implementation;
    std::unique_ptr<implementation> state_;
};
} // namespace tau::vpn::wireguard
