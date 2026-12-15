#include <pace/crypto/key_exchange.hpp>
#include "ike_child.hpp"
#include "ike_nat.hpp"
#include "ike_proposal.hpp"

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
constexpr std::byte key_id_type{11};
constexpr std::byte fqdn_type{2};
constexpr std::byte psk_method{2};
constexpr auto prf = hash::sha256;

bool valid_psk(bytes psk)
{
    return psk.size() >= 32 && psk.size() <= 256;
}

secret_buffer identity_body(bytes value, bool fqdn)
{
    if (value.empty() || value.size() > 256)
    {
        throw std::invalid_argument("invalid IKEv2 identity length");
    }
    secret_buffer body(4 + value.size());
    body.data()[0] = fqdn ? fqdn_type : key_id_type;
    std::ranges::copy(value, body.begin() + 4);
    return body;
}

secret_buffer auth_mac(bytes psk, const signed_octets& input)
{
    constexpr std::string_view label = "Key Pad for IKEv2";
    if (!valid_psk(psk) || input.sk_p.size() != 32 || input.peer_nonce.size() < 16 || input.peer_nonce.size() > 256
        || input.id_body.size() < 5 || input.id_body.size() > 260
        || (input.id_body[0] != key_id_type && input.id_body[0] != fqdn_type))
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

// RFC 7427 appendix A.3.2. AlgorithmIdentifier for ecdsa-with-SHA256, no parameters.
constexpr std::array<unsigned char, 13>
    ecdsa_id{12, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02};

std::vector<std::byte> signature_input(const signed_octets& input)
{
    const auto hash_id = hmac(prf, input.sk_p, input.id_body);
    std::vector<std::byte> result(input.initial_message.begin(), input.initial_message.end());
    result.insert(result.end(), input.peer_nonce.begin(), input.peer_nonce.end());
    result.insert(result.end(), hash_id.begin(), hash_id.end());
    return result;
}

// RFC 4754 method 9 carries two fixed-width unsigned P-256 integers.
// The PACE verifier and signing callback use DER for the same signature.
bool verify_certificate_auth(const certificate_auth& peer, const signed_octets& input, bytes body, bool fixed)
{
    if (fixed)
    {
        if (body.size() != 68 || body[0] != std::byte{9})
        {
            return false;
        }
        std::vector<std::byte> der{std::byte{0x30}, std::byte{}};
        for (auto offset : {4U, 36U})
        {
            auto n = body.subspan(offset, 32);
            while (!n.empty() && n.front() == std::byte{})
            {
                n = n.subspan(1);
            }
            if (n.empty())
            {
                return false;
            }
            const bool pad = n.front() >= std::byte{128};
            der.push_back(std::byte{2});
            der.push_back(static_cast<std::byte>(n.size() + pad));
            if (pad)
            {
                der.push_back(std::byte{});
            }
            der.insert(der.end(), n.begin(), n.end());
        }
        der[1] = static_cast<std::byte>(der.size() - 2);
        return verify_signature(peer.pinned, signature_scheme::ecdsa_p256_sha256, signature_input(input), der);
    }
    if (body.size() <= 4 + ecdsa_id.size() || body[0] != std::byte{14}
        || !std::ranges::equal(body.subspan(4, ecdsa_id.size()), std::as_bytes(std::span(ecdsa_id))))
    {
        return false;
    }
    return verify_signature(
        peer.pinned,
        signature_scheme::ecdsa_p256_sha256,
        signature_input(input),
        body.subspan(4 + ecdsa_id.size())
    );
}

std::vector<std::byte> sign_certificate_auth(const certificate_auth& peer, const signed_octets& input, bool fixed)
{
    if (fixed)
    {
        const auto signature = peer.identity->sign(signature_scheme::ecdsa_p256_sha256, signature_input(input));
        bytes der = signature;
        const auto check = [](bool valid)
        {
            if (!valid)
            {
                throw std::runtime_error("invalid P-256 signature from identity provider");
            }
        };
        check(
            der.size() >= 8 && der.size() <= 72 && der.front() == std::byte{0x30}
            && std::to_integer<unsigned>(der[1]) == der.size() - 2
        );
        der = der.subspan(2);
        std::vector<std::byte> result(68);
        result[0] = std::byte{9};
        for (auto end : {36U, 68U})
        {
            check(der.size() >= 3 && der.front() == std::byte{2});
            const auto width = std::to_integer<unsigned>(der[1]);
            check(width > 0 && width <= 33 && width + 2 <= der.size() && der[2] < std::byte{128});
            auto n = der.subspan(2, width);
            if (n.front() == std::byte{})
            {
                check(width > 1 && n[1] >= std::byte{128});
                n = n.subspan(1);
            }
            check(n.size() <= 32);
            std::ranges::copy(n, result.data() + end - n.size());
            der = der.subspan(2 + width);
        }
        check(der.empty());
        return result;
    }
    std::vector<std::byte> body(4);
    body[0] = std::byte{14};
    const auto id = std::as_bytes(std::span(ecdsa_id));
    body.insert(body.end(), id.begin(), id.end());
    auto sig = peer.identity->sign(signature_scheme::ecdsa_p256_sha256, signature_input(input));
    body.insert(body.end(), sig.begin(), sig.end());
    return body;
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

psk_responder::psk_responder(cipher_suite cipher, std::uint64_t responder_spi)
    : cipher_(cipher)
    , spi_r_(responder_spi)
{
    if (!spi_r_
        || (cipher != cipher_suite::aes_128 && cipher != cipher_suite::aes_256
            && cipher != cipher_suite::chacha20_poly1305 && !is_cbc(cipher)))
    {
        throw std::invalid_argument("invalid IKEv2 responder parameters");
    }
}

psk_responder::psk_responder(
    cipher_suite cipher,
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
    if (peer.certificate)
    {
        const auto& auth = *peer.certificate;
        if (!peer.psk.empty() || !auth.identity || (auth.pinned.empty() && !auth.start_eap) || !auth.valid
            || !auth.valid() || !auth.identity->supports(signature_scheme::ecdsa_p256_sha256))
        {
            throw std::invalid_argument("invalid IKEv2 certificate credentials");
        }
        certificate_ = peer.certificate;
    }
    else if (!valid_psk(peer.psk))
    {
        throw std::invalid_argument("invalid IKEv2 responder PSK");
    }
    if (child)
    {
        wire::validate(*child);
    }
    auto initiator = identity_body(peer.initiator_id, peer.fqdn);
    auto responder = identity_body(peer.responder_id, peer.fqdn);
    psk_.assign(peer.psk);
    idi_ = std::move(initiator);
    idr_ = std::move(responder);
    policy_ = std::move(child);
}

bool psk_responder::bind_peer(const psk_peer& peer, const first_child_policy& policy)
{
    if (!spi_i_ || attempted_ || psk_.size() || certificate_ || (peer.certificate && !signature_negotiated_))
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

std::optional<handshake_reply> psk_responder::respond_init(
    bytes request,
    std::optional<nat_endpoints> endpoints,
    bool signatures
)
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
    if (!nat || (endpoints && endpoints->require_udp_encapsulation && !nat->translated.has_value()))
    {
        return std::nullopt;
    }
    const auto ke = message->payloads[1].body;
    const auto ni = message->payloads[2].body;
    const auto group = wire::exchange_group(ke);
    if (!group || ni.size() < 16 || ni.size() > 256)
    {
        return {};
    }
    const auto selected = wire::select_proposal(message->payloads[0].body, cipher_, std::nullopt, 0, *group);
    if (!selected)
    {
        return {};
    }
    auto exchange = wire::exchange_keys(ke);
    if (!exchange)
    {
        return {};
    }
    std::array<std::byte, 32> nr{};
    random_bytes(nr);
    const auto spi_i = message->header.initiator_spi;
    auto keys = derive_ike_keys(cipher_, {ni, nr, spi_i, spi_r_, exchange->shared});
    std::vector<payload_view> payloads{
        payload_view{payload_type::sa, selected->response},
        payload_view{payload_type::ke, exchange->response},
        payload_view{payload_type::nonce, nr},
    };
    if (nat->translated.has_value())
    {
        payloads.push_back({payload_type::notify, nat->source});
        payloads.push_back({payload_type::notify, nat->destination});
    }
    // RFC 7427 SIGNATURE_HASH_ALGORITHMS, SHA2-256.
    std::array<std::byte, 6> hashes{};
    if (signatures || certificate_)
    {
        detail::store_be(hashes, 2, std::uint16_t{16431});
        detail::store_be(hashes, 4, std::uint16_t{2});
        bool offered = false, advertised = false;
        for (const auto& p : message->payloads)
        {
            if (p.type != payload_type::notify || p.body.size() < 4
                || detail::load_be<std::uint16_t>(p.body, 2) != 16431)
            {
                continue;
            }
            if (advertised || p.body.size() % 2 || p.body.size() < 6)
            {
                return {};
            }
            advertised = true;
            for (std::size_t i = 4; i < p.body.size(); i += 2)
            {
                offered |= detail::load_be<std::uint16_t>(p.body, i) == 2;
            }
        }
        if (advertised && !offered)
        {
            return {};
        }
        signature_negotiated_ = true;
        fixed_signatures_ = !advertised;
        if (advertised)
        {
            payloads.push_back({payload_type::notify, hashes});
        }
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
    auto decoded = open_sk(keys_.sk_ei, request, cipher_);
    if (!decoded)
    {
        return std::nullopt;
    }
    const auto& fields = decoded->view().header;
    if (fields.initiator_spi != spi_i_ || fields.responder_spi != spi_r_ || !fields.initiator || fields.response
        || fields.exchange != exchange_type::ike_auth || fields.message_id != auth_id_)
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
    if (id.size() < 5 || id.size() > 260 || (id[0] != key_id_type && id[0] != fqdn_type))
    {
        return std::nullopt;
    }
    return std::vector<std::byte>(id.begin() + 4, id.end());
}

std::optional<handshake_reply> psk_responder::respond_auth(bytes request, std::uint32_t esp_spi)
{
    if (attempted_ || (!auth_response_.empty() && std::ranges::equal(request, auth_request_)))
    {
        auto response = info_response_.empty() ? cached(request, auth_request_, auth_response_) : std::nullopt;
        if (response && first_auth_)
        {
            response->event = handshake_event::eap_continue;
        }
        return response;
    }
    if ((!psk_.size() && !certificate_) || (certificate_ && !certificate_->valid()))
    {
        return {};
    }
    auto decoded = open_auth(request);
    if (!decoded || auth_id_ > 128)
    {
        return {};
    }
    // A malformed authenticated request ends this exchange. Never restart a
    // partially completed method or reset the GCM sender for a retransmission.
    attempted_ = true;
    if (!sender_)
    {
        sender_.emplace(keys_.sk_er, cipher_);
    }
    const auto respond = [&](std::span<const payload_view> reply, handshake_event event)
    {
        auth_request_.assign(request.begin(), request.end());
        auth_response_ = sender_->seal({spi_i_, spi_r_, exchange_type::ike_auth, false, true, auth_id_}, reply).value();
        ++auth_id_;
        return handshake_reply{auth_response_, false, event};
    };

    const bool continuing = first_auth_.has_value();
    auto message = continuing ? first_auth_->view() : decoded->view();
    const bool mobile = policy_ && policy_->mobike
                        && std::ranges::any_of(
                            message.payloads,
                            [](const auto& p)
                            {
                                return !p.critical && p.type == payload_type::notify && p.body.size() == 4
                                       && detail::load_be<std::uint32_t>(p.body, 0) == 16396;
                            }
                        );
    // Ignore optional status capabilities without
    // negotiating them. Errors, critical extensions and transport-mode requests
    // still fail the strict tunnel policy below.
    std::erase_if(
        message.payloads,
        [](const payload_view& p)
        {
            if (p.critical || p.type != payload_type::notify || p.body.size() < 4
                || detail::load_be<std::uint16_t>(p.body, 0) != 0)
            {
                return false;
            }
            const auto code = detail::load_be<std::uint16_t>(p.body, 2);
            return code >= 16384 && code != 16391 && code != 16393 && code != 16404;
        }
    );

    const auto matches_id = [](bytes body, bytes expected)
    {
        return body.size() == expected.size() && body.front() == expected.front()
               && constant_time_equal(body.subspan(4), expected.subspan(4));
    };
    auto fields = std::span(message.payloads);
    if (fields.empty() || fields.front().type != payload_type::idi || !matches_id(fields.front().body, idi_))
    {
        return {};
    }
    const auto idi = fields.front().body;
    fields = fields.subspan(1);
    const bool eap = certificate_ && certificate_->start_eap;
    if (certificate_ && !eap)
    {
        if (fields.empty() || fields.front().type != payload_type::cert)
        {
            return {};
        }
        auto der = fields.front().body;
        if (der.empty() || der.front() != std::byte{4} || !constant_time_equal(der.subspan(1), certificate_->pinned))
        {
            return {};
        }
        fields = fields.subspan(1);
    }
    // One pinned responder leaf. X.509 CA hints never select a different credential.
    while (certificate_ && !fields.empty() && fields.front().type == payload_type::certreq)
    {
        const auto hint = fields.front().body;
        if (hint.empty() || hint[0] != std::byte{4} || (hint.size() - 1) % 20)
        {
            return {};
        }
        fields = fields.subspan(1);
    }
    if (!fields.empty() && fields.front().type == payload_type::idr)
    {
        if (!matches_id(fields.front().body, idr_))
        {
            return {};
        }
        fields = fields.subspan(1);
    }
    const signed_octets initiator{init_request_, nr_, keys_.sk_pi, idi};
    const signed_octets responder{init_response_, ni_, keys_.sk_pr, idr_};
    if (!eap)
    {
        if (fields.empty() || fields.front().type != payload_type::auth)
        {
            return {};
        }
        const auto auth = fields.front().body;
        if (certificate_ ? !verify_certificate_auth(*certificate_, initiator, auth, fixed_signatures_)
                         : !verify_psk_auth(psk_, initiator, auth))
        {
            return {};
        }
        fields = fields.subspan(1);
    }
    std::optional<bytes> configuration;
    if (!fields.empty() && fields.front().type == payload_type::configuration)
    {
        configuration = fields.front().body;
        fields = fields.subspan(1);
    }
    else if (!fields.empty() && fields.back().type == payload_type::configuration)
    {
        // Android sends CFG_REQUEST after TSr. Consume at most one CP.
        configuration = fields.back().body;
        fields = fields.first(fields.size() - 1);
    }
    if (fields.size() != 3 || fields[0].type != payload_type::sa || fields[1].type != payload_type::tsi
        || fields[2].type != payload_type::tsr)
    {
        return {};
    }
    std::vector<payload_view> reply;
    std::vector<std::byte> cert, signature;
    secret_buffer auth;
    if (!continuing)
    {
        reply.push_back({payload_type::idr, idr_});
        if (certificate_)
        {
            cert = certificate_->identity->chain().front();
            cert.insert(cert.begin(), std::byte{4});
            signature = sign_certificate_auth(*certificate_, responder, fixed_signatures_);
            reply.push_back({payload_type::cert, cert});
            reply.push_back({payload_type::auth, signature});
        }
        else
        {
            auth = make_psk_auth(psk_, responder);
            reply.push_back({payload_type::auth, auth});
        }
    }
    if (eap)
    {
        const auto& payloads = decoded->view().payloads;
        if (continuing && payloads.size() != 1)
        {
            return {};
        }
        if (!msk_.size())
        {
            if (!continuing)
            {
                eap_ = certificate_->start_eap();
            }
            else if (payloads.front().type != payload_type::eap)
            {
                return {};
            }
            if (!eap_)
            {
                return {};
            }
            auto step = eap_(continuing ? payloads.front().body : bytes{});
            if (!step || step->packet.empty() || (step->msk.size() && step->msk.size() != 64))
            {
                return {};
            }
            if (!continuing)
            {
                first_auth_.emplace(std::move(*decoded));
            }
            msk_ = std::move(step->msk);
            reply.push_back({payload_type::eap, step->packet});
            attempted_ = false;
            return respond(reply, handshake_event::eap_continue);
        }
        if (payloads.front().type != payload_type::auth || !verify_psk_auth(msk_, initiator, payloads.front().body))
        {
            return {};
        }
        auth = make_psk_auth(msk_, responder);
        reply.push_back({payload_type::auth, auth});
        if (esp_spi && policy_)
        {
            policy_->responder_spi = esp_spi;
        }
    }
    // Never install a Child SA until the final AUTH has been verified.
    const auto selected = wire::select_child(policy_, fields[0].body, fields[1].body, fields[2].body, configuration);
    auto keys = std::move(keys_);
    std::array<std::byte, 4> notify{};
    std::optional<child_pair> next;
    if (selected)
    {
        if (configuration)
        {
            reply.push_back({payload_type::configuration, selected->configuration});
        }
        reply.push_back({payload_type::sa, selected->proposal});
        reply.push_back({payload_type::tsi, selected->tsi});
        reply.push_back({payload_type::tsr, selected->tsr});
        if (mobile)
        {
            detail::store_be(notify, 2, std::uint16_t{16396});
            reply.push_back({payload_type::notify, notify});
        }
        const auto material = derive_first_child_keys(policy_->cipher, keys.sk_d, ni_, nr_);
        next.emplace(
            esp::inbound_sa(policy_->responder_spi, material.initiator_to_responder, policy_->cipher),
            esp::outbound_sa(selected->initiator_spi, material.responder_to_initiator, 0, policy_->cipher)
        );
    }
    else
    {
        detail::store_be(notify, 2, static_cast<std::uint16_t>(selected.error()));
        reply.push_back({payload_type::notify, notify});
    }

    // Install only after the exact response is cached. Retransmissions never reset either ESP direction.
    const auto result = respond(reply, handshake_event::none);
    next_message_id_ = auth_id_;
    first_auth_.reset();
    msk_.clear();
    eap_ = {};
    certificate_.reset();
    psk_.clear();
    keys_.sk_ei = std::move(keys.sk_ei);
    if (selected)
    {
        keys_.sk_d = std::move(keys.sk_d);
        policy_->initiator_spi = selected->initiator_spi;
    }
    mobility_ = mobile && selected.has_value();
    child_ = std::move(next);
    return result;
}
} // namespace tau::vpn::ikev2
