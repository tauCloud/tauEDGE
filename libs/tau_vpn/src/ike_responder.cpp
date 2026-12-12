#include <pace/crypto/key_exchange.hpp>
#include "ike_child.hpp"
#include "ike_nat.hpp"

#include <algorithm>
#include <array>
#include <stdexcept>
#include <string_view>
#include <system_error>
#include <utility>

#include <tau/vpn/ike_responder.hpp>
#include <tau/vpn/ike_sk.hpp>
#include <tau/vpn/ike_wire.hpp>

namespace tau::vpn::ikev2
{
namespace
{
using bytes = std::span<const std::byte>;
using namespace pace::crypto;
constexpr auto group = ike_group::ecp256;
constexpr std::byte key_id_type{11};
constexpr std::byte psk_method{2};
constexpr auto prf = hash::sha256;

bool valid_psk(bytes psk)
{
    return psk.size() >= 32 && psk.size() <= 256;
}

secret_buffer key_id(bytes value)
{
    if (value.empty() || value.size() > 256)
    {
        throw std::invalid_argument("invalid IKEv2 KEY_ID length");
    }
    secret_buffer body(4 + value.size());
    body.data()[0] = key_id_type;
    std::ranges::copy(value, body.begin() + 4);
    return body;
}

secret_buffer auth_mac(bytes psk, const signed_octets& input)
{
    constexpr std::string_view label = "Key Pad for IKEv2";
    if (!valid_psk(psk) || input.sk_p.size() != 32 || input.peer_nonce.size() < 16 || input.peer_nonce.size() > 256
        || input.id_body.size() < 5 || input.id_body.size() > 260 || input.id_body[0] != key_id_type)
    {
        throw std::invalid_argument("invalid IKEv2 PSK AUTH inputs");
    }
    const auto init = decode(input.initial_message);
    if (!init || init->header.exchange != exchange_type::ike_sa_init)
    {
        throw std::invalid_argument("IKEv2 PSK AUTH requires the original IKE_SA_INIT bytes");
    }
    const auto key = hmac(prf, psk, std::as_bytes(std::span(label)));
    const auto id_hash = hmac(prf, input.sk_p, input.id_body);
    hmac_context mac(prf, key);
    mac.update(input.initial_message);
    mac.update(input.peer_nonce);
    mac.update(id_hash);
    return mac.finish();
}

// One proposal with three transforms in ENCR, PRF, DH order. A separate INTEG transform is forbidden.
std::array<std::byte, 36> proposal(aes_gcm_16 width)
{
    constexpr std::array<std::uint8_t, 36> layout{
        0, 0, 0, 36, 1, 1, 0, 3,                  // Proposal #1, Protocol IKE, no SPI
        3, 0, 0, 12, 1, 0, 0, 20, 0x80, 14, 0, 0, // AES-GCM-16, TV Key Length
        3, 0, 0, 8,  2, 0, 0, 5,                  // PRF_HMAC_SHA2_256
        0, 0, 0, 8,  4, 0, 0, 19,                 // ECP-256
    };
    std::array<std::byte, 36> result{};
    std::ranges::copy(std::as_bytes(std::span(layout)), result.begin());
    detail::store_be(result, 18, static_cast<std::uint16_t>(width));
    return result;
}

bool matches_proposal(bytes input, const std::array<std::byte, 36>& selected)
{
    if (input.size() != selected.size())
    {
        return false;
    }
    std::array<std::byte, 36> normalized{};
    std::ranges::copy(input, normalized.begin());
    // Proposal and Transform reserved octets are ignored on receipt and cleared in the reply.
    for (const auto offset : {1U, 9U, 13U, 21U, 25U, 29U, 33U})
    {
        normalized[offset] = std::byte{};
    }
    return normalized == selected;
}

template <std::size_t N>
bool matches_chain(const message_view& message, const std::array<payload_type, N>& chain)
{
    return std::ranges::equal(message.payloads, chain, {}, &payload_view::type);
}

std::optional<handshake_reply> cached(bytes request, bytes original, bytes response)
{
    if (response.empty() || !std::ranges::equal(request, original))
    {
        return std::nullopt;
    }
    return handshake_reply{response, true};
}
} // namespace

secret_buffer make_psk_auth(bytes psk, const signed_octets& input)
{
    const auto mac = auth_mac(psk, input);
    secret_buffer result(4 + mac.size());
    result.data()[0] = psk_method;
    std::ranges::copy(mac, result.data() + 4);
    return result;
}

bool verify_psk_auth(bytes psk, const signed_octets& input, bytes auth_body)
{
    return auth_body.size() == 36 && auth_body.front() == psk_method
           && constant_time_equal(auth_body.subspan(4), auth_mac(psk, input));
}

psk_responder::psk_responder(aes_gcm_16 cipher, std::uint64_t responder_spi)
    : cipher_(cipher)
    , spi_r_(responder_spi)
{
    if (!spi_r_ || (cipher != aes_gcm_16::aes_128 && cipher != aes_gcm_16::aes_256))
    {
        throw std::invalid_argument("invalid IKEv2 responder parameters");
    }
}

psk_responder::psk_responder(
    aes_gcm_16 cipher,
    std::uint64_t responder_spi,
    const psk_peer& peer,
    std::optional<first_child_policy> child
)
    : psk_responder(cipher, responder_spi)
{
    configure(peer, std::move(child));
}

void psk_responder::configure(const psk_peer& peer, std::optional<first_child_policy> child)
{
    if (!valid_psk(peer.psk))
    {
        throw std::invalid_argument("invalid IKEv2 responder PSK");
    }
    if (child)
    {
        wire::validate(*child);
    }
    auto initiator = key_id(peer.initiator_id);
    auto responder = key_id(peer.responder_id);
    psk_.assign(peer.psk);
    idi_ = std::move(initiator);
    idr_ = std::move(responder);
    policy_ = std::move(child);
}

bool psk_responder::bind_peer(const psk_peer& peer, const first_child_policy& policy)
{
    if (!spi_i_ || attempted_ || psk_.size())
    {
        return false;
    }
    try
    {
        configure(peer, policy);
    }
    catch (const std::invalid_argument&)
    {
        return false;
    }
    return true;
}

std::optional<handshake_reply> psk_responder::respond_init(bytes request, std::optional<nat_endpoints> endpoints)
{
    if (spi_i_)
    {
        return info_response_.empty() ? cached(request, init_request_, init_response_) : std::nullopt;
    }
    const auto message = decode(request);
    if (!message || message->header.exchange != exchange_type::ike_sa_init || message->header.response
        || message->payloads.size() < 3 || message->payloads[0].type != payload_type::sa
        || message->payloads[1].type != payload_type::ke || message->payloads[2].type != payload_type::nonce)
    {
        return std::nullopt;
    }
    const auto nat =
        wire::detect_nat(std::span(message->payloads).subspan(3), endpoints, message->header.initiator_spi, spi_r_);
    if (!nat)
    {
        return std::nullopt;
    }
    const auto selected = proposal(cipher_);
    const auto ke = message->payloads[1].body;
    const auto ni = message->payloads[2].body;
    if (!matches_proposal(message->payloads[0].body, selected) || ke.size() != 4 + 64
        || detail::load_be<std::uint16_t>(ke, 0) != static_cast<std::uint16_t>(group) || ni.size() < 16
        || ni.size() > 256)
    {
        return std::nullopt;
    }

    ike_key_exchange exchange(group);
    secret_buffer shared;
    try
    {
        shared = exchange.finish(ke.subspan(4));
    }
    catch (const std::system_error& ex)
    {
        if (ex.code() == std::errc::protocol_error)
        {
            return std::nullopt;
        }
        throw;
    }
    constexpr std::array<std::byte, 32> zero{};
    if (shared.size() != 32 || constant_time_equal(shared, zero))
    {
        return std::nullopt;
    }
    auto response_ke = exchange.offer();
    response_ke.insert(response_ke.begin(), 4, std::byte{});
    detail::store_be(response_ke, 0, static_cast<std::uint16_t>(group));
    std::array<std::byte, 32> nr{};
    random_bytes(nr);
    const auto spi_i = message->header.initiator_spi;
    auto keys = derive_ike_keys(cipher_, {ni, nr, spi_i, spi_r_, shared});
    std::vector<payload_view> payloads{
        payload_view{payload_type::sa, selected},
        payload_view{payload_type::ke, response_ke},
        payload_view{payload_type::nonce, nr},
    };
    if (nat->translated.has_value())
    {
        payloads.push_back({payload_type::notify, nat->source});
        payloads.push_back({payload_type::notify, nat->destination});
    }
    auto reply = encode({spi_i, spi_r_, exchange_type::ike_sa_init, false, true, 0}, payloads).value();
    ni_.assign(ni.begin(), ni.end());
    nr_.assign(nr.begin(), nr.end());
    init_request_.assign(request.begin(), request.end());
    init_response_ = std::move(reply);
    keys_ = std::move(keys);
    nat_detected_ = nat->translated;
    spi_i_ = spi_i;
    return handshake_reply{init_response_, false};
}

std::optional<sk_message> psk_responder::open_auth(bytes request) const
{
    if (!spi_i_ || attempted_)
    {
        return std::nullopt;
    }
    auto decoded = open_sk(keys_.sk_ei, request);
    if (!decoded)
    {
        return std::nullopt;
    }
    const auto& fields = decoded->view().header;
    if (fields.initiator_spi != spi_i_ || fields.responder_spi != spi_r_ || !fields.initiator || fields.response
        || fields.exchange != exchange_type::ike_auth || fields.message_id != 1)
    {
        return std::nullopt;
    }
    return decoded;
}

std::optional<std::vector<std::byte>> psk_responder::pending_identity(bytes auth_request) const
{
    const auto decoded = open_auth(auth_request);
    if (!decoded || decoded->view().payloads.empty() || decoded->view().payloads.front().type != payload_type::idi)
    {
        return std::nullopt;
    }
    const auto id = decoded->view().payloads.front().body;
    if (id.size() < 5 || id.size() > 260 || id[0] != key_id_type)
    {
        return std::nullopt;
    }
    return std::vector<std::byte>(id.begin() + 4, id.end());
}

std::optional<handshake_reply> psk_responder::respond_auth(bytes request)
{
    if (attempted_)
    {
        return info_response_.empty() ? cached(request, auth_request_, auth_response_) : std::nullopt;
    }
    if (!psk_.size())
    {
        return std::nullopt;
    }
    auto decoded = open_auth(request);
    if (!decoded)
    {
        return std::nullopt;
    }
    const auto& message = decoded->view();

    // A valid SK tag proves knowledge of the ephemeral secret, not of the peer's PSK.
    attempted_ = true;
    auto keys = std::move(keys_);
    auto psk = std::move(psk_);
    auto expected_id = std::move(idi_);
    auto local_id = std::move(idr_);
    constexpr std::array
        expected{payload_type::idi, payload_type::auth, payload_type::sa, payload_type::tsi, payload_type::tsr};
    constexpr std::array directed{
        payload_type::idi,
        payload_type::idr,
        payload_type::auth,
        payload_type::sa,
        payload_type::tsi,
        payload_type::tsr
    };
    const auto matches_id = [](bytes body, bytes pinned)
    {
        return body.size() == pinned.size() && body.front() == key_id_type
               && constant_time_equal(body.subspan(4), pinned.subspan(4));
    };
    if (!matches_chain(message, expected)
        && (!matches_chain(message, directed) || !matches_id(message.payloads[1].body, local_id)))
    {
        return std::nullopt;
    }
    const auto idi = message.payloads.front().body;
    const auto tail = std::span(message.payloads).last(4);
    if (!matches_id(idi, expected_id) || !verify_psk_auth(psk, {init_request_, nr_, keys.sk_pi, idi}, tail[0].body))
    {
        return std::nullopt;
    }

    // RFC 7296 section 1.2: a verified identity alone cannot authorize the first Child SA.
    const auto selected = wire::select_child(policy_, tail[1].body, tail[2].body, tail[3].body);
    const auto auth = make_psk_auth(psk, {init_response_, ni_, keys.sk_pr, local_id});
    std::vector<payload_view> reply{{payload_type::idr, local_id}, {payload_type::auth, auth}};
    std::array<std::byte, 4> notify{};
    std::optional<child_pair> next;
    if (selected)
    {
        reply.push_back({payload_type::sa, selected->proposal});
        reply.push_back({payload_type::tsi, selected->tsi});
        reply.push_back({payload_type::tsr, selected->tsr});
        const auto material = derive_first_child_keys(policy_->cipher, keys.sk_d, ni_, nr_);
        next.emplace(
            esp::inbound_sa(policy_->responder_spi, material.initiator_to_responder),
            esp::outbound_sa(selected->initiator_spi, material.responder_to_initiator)
        );
    }
    else
    {
        detail::store_be(notify, 2, static_cast<std::uint16_t>(selected.error()));
        reply.push_back({payload_type::notify, notify});
    }

    // Install only after the exact response is cached. Retransmissions never reset either ESP direction.
    auth_request_.assign(request.begin(), request.end());
    sk_sender sender(keys.sk_er);
    auth_response_ = sender.seal({spi_i_, spi_r_, exchange_type::ike_auth, false, true, 1}, reply).value();
    // Preserve the sender with its IV counter. Reconstructing it for DPD would reuse AUTH's GCM nonce.
    sender_.emplace(std::move(sender));
    keys_.sk_ei = std::move(keys.sk_ei);
    if (selected)
    {
        policy_->initiator_spi = selected->initiator_spi;
    }
    child_ = std::move(next);
    return handshake_reply{auth_response_, false};
}
} // namespace tau::vpn::ikev2
