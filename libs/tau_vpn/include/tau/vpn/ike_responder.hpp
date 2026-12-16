#pragma once

#include <pace/crypto/certificates.hpp>
#include <pace/crypto/key_exchange.hpp>

#include <array>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <vector>

#include <tau/transfer/packet.hpp>
#include <tau/vpn/esp.hpp>
#include <tau/vpn/ike_keys.hpp>
#include <tau/vpn/ike_sk.hpp>
#include <tau/vpn/ikev2.hpp>

namespace tau::vpn::ikev2
{
struct signed_octets
{
    std::span<const std::byte> initial_message; ///< Exact IKE_SA_INIT request or response without NAT-T marker.
    std::span<const std::byte> peer_nonce;      ///< Nr for the initiator, Ni for the responder.
    std::span<const std::byte> sk_p;            ///< SK_pi for the initiator, SK_pr for the responder.
    std::span<const std::byte> id_body;         ///< Includes type and reserved bytes, excludes generic header.
};

/// RFC 7296 section 2.15 using PRF_HMAC_SHA2_256. Returns the complete method-2 AUTH body.
/// Require a random 32..256 byte PSK and an ID_KEY_ID or ID_FQDN with 1..256 bytes. Invalid inputs throw
/// std::invalid_argument. Verification checks the MAC, not the identity's local authorization.
[[nodiscard]] pace::crypto::secret_buffer make_psk_auth(std::span<const std::byte> psk, const signed_octets& input);
[[nodiscard]] bool verify_psk_auth(
    std::span<const std::byte> psk,
    const signed_octets& input,
    std::span<const std::byte> auth_body
);

struct eap_step
{
    std::vector<std::byte> packet;
    pace::crypto::secret_buffer msk;
};

using eap_method = std::function<std::optional<eap_step>(std::span<const std::byte>)>;

struct certificate_auth
{
    std::shared_ptr<const pace::crypto::credentials> identity;
    std::vector<std::byte> pinned;
    std::function<bool()> valid;
    std::function<eap_method()> start_eap;
};

struct psk_peer
{
    std::span<const std::byte> initiator_id; ///< Expected identity value, without type and reserved bytes.
    std::span<const std::byte> responder_id;
    std::span<const std::byte> psk;
    std::shared_ptr<const certificate_auth> certificate{};
    bool fqdn = false;
};

/// Exact tunnel-mode ESP policy for a single authenticated peer. Each SPI belongs to its receiving end.
/// Specify two distinct unicast hosts of the same family as 4 or 16 bytes in network order.
struct first_child_policy
{
    cipher_suite cipher{};
    std::uint32_t initiator_spi = 0; ///< Zero learns the inbound SPI from the authenticated peer proposal.
    std::uint32_t responder_spi = 0;
    std::vector<std::byte> initiator_ip;
    std::vector<std::byte> responder_ip;
    bool mobike = false;
    bool partner_dns = false;
    /// Advertise both adjacent hosts in TSr. ESP still admits only the exact source and destination.
    bool pair_route = false;
};

enum class child_send_error
{
    not_established,
    invalid_packet,
    packet_too_large,
    rekey_required,
};

/// Actual UDP endpoints. Addresses are network-order octets and ports are host-order integers.
struct nat_endpoints
{
    std::span<const std::byte> local_ip;
    std::uint16_t local_port;
    std::span<const std::byte> peer_ip;
    std::uint16_t peer_port;
    bool require_udp_encapsulation = false;
};

enum class handshake_event
{
    none,
    child_deleted,
    ike_deleted,
    child_rekeyed,
    ike_rekeyed,
    eap_continue,
    previous_child_deleted,
    address_update,
};

struct handshake_reply
{
    std::span<const std::byte> packet; ///< Borrowed until the next new exchange or responder destruction.
    bool retransmission;               ///< Retransmit verbatim without repeating any side effects.
    handshake_event event = handshake_event::none;
};

/// Serialized responder for one peer and one initial exchange. Caller allocates
/// a fresh, unique, nonzero responder SPI and owns endpoint binding, rate limits, expiry and retransmission.
/// Without an explicit policy the first Child SA is always declined. Invalid settings throw std::invalid_argument.
class psk_responder
{
public:
    /// Deferred binding for a shared listener. Never grant access based on pending_identity alone.
    psk_responder(cipher_suite cipher, std::uint64_t responder_spi);
    psk_responder(
        cipher_suite cipher,
        std::uint64_t responder_spi,
        const psk_peer& peer,
        std::optional<first_child_policy> child = std::nullopt
    );
    psk_responder(const psk_responder&) = delete;
    psk_responder& operator=(const psk_responder&) = delete;

    /// Select a single offered suite containing the configured cipher suite, PRF_HMAC_SHA2_256 and KE group.
    /// Success alone does not authenticate the initiator. Only byte-identical retries receive a cached reply.
    [[nodiscard]] std::optional<handshake_reply> respond_init(
        std::span<const std::byte> request,
        std::optional<nat_endpoints> endpoints = std::nullopt,
        bool signatures = false
    );

    /// Absent unless the peer supplied a valid NAT detection pair and actual endpoints were available.
    [[nodiscard]] std::optional<bool> nat_detected() const noexcept
    {
        return nat_detected_;
    }

    /// Only a lookup hint. Possession of SK_ei proves neither identity nor knowledge of the PSK.
    [[nodiscard]] std::optional<std::vector<std::byte>> pending_identity(std::span<const std::byte> auth_request) const;
    /// Bind once after INIT and before AUTH. respond_auth independently verifies this choice.
    [[nodiscard]] bool bind_peer(const psk_peer& peer, const first_child_policy& policy);

    /// Starts at message ID 1. PSK and certificate peers send AUTH in the first request.
    /// For EAP, keep calling while eap_continue is returned. Supply an unused esp_spi at
    /// completion if the SPI provided at bind time was not reserved across EAP exchanges.
    /// Only the final AUTH can install a Child SA. Failed authentication consumes the attempt.
    [[nodiscard]] std::optional<handshake_reply> respond_auth(
        std::span<const std::byte> request,
        std::uint32_t esp_spi = 0
    );

    /// Empty authenticated requests (DPD) and single IKE/ESP deletes. Message IDs continue after AUTH or start at zero
    /// on a rekeyed SA. Keep a short-lived cache after ike_deleted for an exact retry. Retries have event == none.
    [[nodiscard]] std::optional<handshake_reply> respond_informational(
        std::span<const std::byte> request,
        std::optional<nat_endpoints> path = {},
        bool changed_path = false
    );

    [[nodiscard]] bool mobility_enabled() const noexcept
    {
        return mobility_;
    }

    /// Locally initiated informational exchanges use an independent message ID
    /// space. Retransmit the exact same ciphertext until a verified response.
    [[nodiscard]] std::span<const std::byte> request_dpd();
    [[nodiscard]] bool accept_dpd(std::span<const std::byte> packet);

    /// The requester becomes the initiator of the next IKE SA (RFC 7296 §2.18).
    [[nodiscard]] std::span<const std::byte> request_ike_rekey(std::uint64_t local_spi);
    [[nodiscard]] std::optional<handshake_event> accept_ike_rekey(
        std::span<const std::byte> packet,
        psk_responder& replacement
    );
    [[nodiscard]] bool accept_ike_delete(std::span<const std::byte> packet);

    [[nodiscard]] bool local_initiator() const noexcept
    {
        return initiator_;
    }

    [[nodiscard]] std::uint64_t peer_spi() const noexcept
    {
        return initiator_ ? spi_r_ : spi_i_;
    }

    /// Start or retransmit a local Child rekey. On success, the next local
    /// exchange deletes the old pair. Only one local exchange may be outstanding.
    [[nodiscard]] std::span<const std::byte> request_child_rekey(std::uint32_t inbound_spi);
    [[nodiscard]] std::optional<handshake_event> accept_child_rekey(std::span<const std::byte> packet);

    [[nodiscard]] std::span<const std::byte> pending_local_request() const noexcept
    {
        return local_request_;
    }

    /// Peer-initiated ESP replacement or IKE rekey with fresh DH keys.
    /// Supply an unbound responder with a fresh SPI for an IKE rekey. On ike_rekeyed it
    /// inherits both Child SAs, including sequence numbers and replay windows.
    /// Reserve the supplied local SPI only on child_rekeyed. Keep the previous inbound
    /// SPI until previous_child_deleted, session teardown or an explicit expiry.
    [[nodiscard]] std::optional<handshake_reply> respond_rekey(
        std::span<const std::byte> request,
        std::uint32_t new_inbound_spi,
        psk_responder* replacement = nullptr
    );

    [[nodiscard]] std::uint64_t initiator_spi() const noexcept
    {
        return spi_i_;
    }

    void retire_previous() noexcept;

    /// An unverified or out-of-order datagram must not tear down an active EAP method.
    [[nodiscard]] bool awaiting_eap_auth() const noexcept
    {
        return first_auth_.has_value() && !attempted_;
    }

    [[nodiscard]] bool has_child() const noexcept
    {
        return child_.has_value();
    }

    /// Responder to initiator. Check the inner IP packet before consuming an ESP sequence number.
    [[nodiscard]] std::expected<transfer::packet, child_send_error> seal_ip(transfer::packet_view packet);

    /// Initiator to responder. Authenticate and reject replays before checking the exact inner IP pair.
    [[nodiscard]] std::optional<transfer::packet> open_ip(transfer::packet_view packet);

private:
    struct child_pair
    {
        esp::inbound_sa inbound;
        esp::outbound_sa outbound;
    };

    struct previous_pair
    {
        std::uint32_t initiator_spi;
        std::uint32_t responder_spi;
        child_pair child;
        bool send = true;
    };

    [[nodiscard]] handshake_reply finish_control(
        exchange_type exchange,
        std::span<const std::byte> request,
        std::span<const payload_view> reply,
        handshake_event event
    );

    void configure(const psk_peer& peer, std::optional<first_child_policy> child);
    [[nodiscard]] std::optional<sk_message> open_auth(std::span<const std::byte> request) const;

    cipher_suite cipher_;
    std::uint64_t spi_r_;
    std::uint64_t spi_i_ = 0;
    pace::crypto::secret_buffer idi_;
    pace::crypto::secret_buffer idr_;
    pace::crypto::secret_buffer psk_;
    ike_keys keys_;
    std::vector<std::byte> ni_;
    std::vector<std::byte> nr_;
    std::vector<std::byte> init_request_;
    std::vector<std::byte> init_response_;
    std::vector<std::byte> auth_request_;
    std::vector<std::byte> auth_response_;
    bool attempted_ = false;
    bool signature_negotiated_ = false;
    bool fixed_signatures_ = false;
    std::shared_ptr<const certificate_auth> certificate_;
    eap_method eap_;
    std::optional<sk_message> first_auth_;
    pace::crypto::secret_buffer msk_;
    std::uint32_t auth_id_ = 1;
    std::optional<first_child_policy> policy_;
    std::optional<child_pair> child_;
    std::optional<previous_pair> previous_;
    std::optional<bool> nat_detected_;
    std::optional<sk_sender> sender_;
    std::uint64_t next_message_id_ = UINT64_MAX; // No control exchanges before the final AUTH.
    bool superseded_ = false;
    std::uint64_t local_message_id_ = 0;
    std::vector<std::byte> probe_;
    bool mobility_ = false;
    std::vector<std::byte> cookie_;
    std::vector<std::byte> local_request_;
    std::array<std::byte, 32> rekey_nonce_{};
    std::uint32_t offered_spi_ = 0;
    std::uint32_t deleting_spi_ = 0;
    std::uint64_t offered_ike_spi_ = 0;
    bool initiator_ = false;
    std::optional<pace::crypto::ike_key_exchange> local_dh_;
    exchange_type last_exchange_ = exchange_type::informational;
    std::vector<std::byte> info_request_;
    std::vector<std::byte> info_response_;
};
} // namespace tau::vpn::ikev2
