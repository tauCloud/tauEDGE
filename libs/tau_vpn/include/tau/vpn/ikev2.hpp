#pragma once

#include <cstddef>
#include <cstdint>
#include <expected>
#include <optional>
#include <span>
#include <vector>

namespace tau::vpn::ikev2
{
inline constexpr std::size_t header_size = 28;
inline constexpr std::size_t max_message_size = 65535;
inline constexpr std::size_t max_payloads = 64;

enum class exchange_type : std::uint8_t
{
    ike_sa_init = 34,
    ike_auth = 35,
    create_child_sa = 36,
    informational = 37,
};

enum class payload_type : std::uint8_t
{
    none = 0,
    sa = 33,
    ke = 34,
    idi = 35,
    idr = 36,
    cert = 37,
    certreq = 38,
    auth = 39,
    nonce = 40,
    notify = 41,
    delete_sa = 42,
    vendor_id = 43,
    tsi = 44,
    tsr = 45,
    encrypted = 46,
    configuration = 47,
    eap = 48,
};

struct header
{
    std::uint64_t initiator_spi = 0;
    std::uint64_t responder_spi = 0;
    exchange_type exchange = exchange_type::ike_sa_init;
    bool initiator = true; ///< Original initiator of the IKE SA, independent of the request/response bit.
    bool response = false;
    std::uint32_t message_id = 0;
};

struct payload_view
{
    payload_type type;
    std::span<const std::byte> body; ///< Excludes the four-byte generic payload header.
    bool critical = false;
    payload_type inner = payload_type::none; ///< Only SK has a Next Payload field pointing into ciphertext.
};

struct message_view
{
    ikev2::header header;
    std::vector<payload_view> payloads;
};

enum class error_code
{
    invalid_header,
    unsupported_version,
    invalid_chain,
    too_many_payloads,
    unsupported_critical_payload,
};

struct error
{
    error_code code;
    payload_type type = payload_type::none; ///< Offending type for UNSUPPORTED_CRITICAL_PAYLOAD.
};

/// RFC 7296 framing only. Views borrow the complete message without its NAT-T marker. Unknown non-critical
/// payloads are retained for the caller to skip. Exchange semantics, SK authentication and decryption belong to
/// the session. Authenticate the original bytes, since encoding clears reserved bits and the minor version.
[[nodiscard]] std::expected<message_view, error> decode(std::span<const std::byte> message);

/// Derives lengths and next-payload links from the supplied chain. SK must be last.
[[nodiscard]] std::expected<std::vector<std::byte>, error> encode(
    const header& fields,
    std::span<const payload_view> payloads
);

enum class nat_t_kind
{
    keepalive,
    ike,
    esp,
};

struct nat_t_datagram
{
    nat_t_kind kind;
    std::span<const std::byte> packet; ///< IKE without its marker, entire ESP packet, or empty for keepalive.
    std::uint32_t spi = 0;             ///< Unauthenticated lookup hint for ESP only.
};

/// RFC 3948 UDP port 4500 dispatch by outer framing alone. Call decode or the inbound ESP SA before use.
[[nodiscard]] std::optional<nat_t_datagram> classify_nat_t(std::span<const std::byte> datagram) noexcept;
} // namespace tau::vpn::ikev2
