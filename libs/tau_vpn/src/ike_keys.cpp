#include <algorithm>
#include <array>
#include <stdexcept>

#include <tau/vpn/ike_keys.hpp>
#include <tau/vpn/ike_wire.hpp>

namespace tau::vpn::ikev2
{
namespace
{
using bytes = std::span<const std::byte>;
using pace::crypto::secret_buffer;
constexpr auto prf = pace::crypto::hash::sha256;
constexpr std::size_t prf_size = 32;

std::size_t keymat_size(cipher_suite cipher)
{
    switch (cipher)
    {
        case cipher_suite::aes_cbc_128_sha256:
            return 16 + 32;
        case cipher_suite::aes_cbc_256_sha256:
            return 32 + 32;
        case cipher_suite::aes_128:
            return 16 + 4;
        case cipher_suite::chacha20_poly1305:
        case cipher_suite::aes_256:
            return 32 + 4;
        default:
            throw std::invalid_argument("unsupported IKE cipher suite");
    }
}

secret_buffer concatenate_nonces(bytes ni, bytes nr)
{
    if (ni.size() < 16 || ni.size() > 256 || nr.size() < 16 || nr.size() > 256)
    {
        throw std::invalid_argument("IKEv2 nonces must contain 16 to 256 bytes each");
    }
    secret_buffer combined(ni.size() + nr.size());
    std::ranges::copy(ni, combined.begin());
    std::ranges::copy(nr, combined.data() + ni.size());
    return combined;
}

// For HMAC-SHA-256 the RFC 7296 prf+ recurrence is exactly HKDF-Expand (RFC 5869 section 2.3).
// The input key is already SKEYSEED or SK_d. Do not apply an extra Extract step.
secret_buffer prf_plus(bytes key, bytes seed, std::size_t length)
{
    return pace::crypto::hkdf_expand(prf, key, seed, length);
}

secret_buffer take(bytes& remaining, std::size_t size)
{
    secret_buffer result;
    result.assign(remaining.first(size));
    remaining = remaining.subspan(size);
    return result;
}
} // namespace

wire::traffic_cipher::traffic_cipher(bytes material, pace::crypto::direction mode, std::optional<cipher_suite> suite)
{
    using pace::crypto::cipher;
    const auto selected = suite.value_or(material.size() == 20 ? cipher_suite::aes_128 : cipher_suite::aes_256);
    if (material.size() != keymat_size(selected))
    {
        throw std::invalid_argument("invalid IKE/ESP key and salt length");
    }
    if (is_cbc(selected))
    {
        cbc_.emplace(mode, material.first(material.size() - 32));
        integrity_.assign(material.last(32));
        return;
    }
    const auto algorithm = selected == cipher_suite::chacha20_poly1305 ? cipher::chacha20_poly1305
                           : selected == cipher_suite::aes_128         ? cipher::aes_128_gcm
                                                                       : cipher::aes_256_gcm;
    aead_.emplace(algorithm, mode, material.first(material.size() - 4));
    std::ranges::copy(material.last(4), nonce_.begin());
}

void wire::traffic_cipher::seal(std::span<std::byte> packet, std::size_t header, std::uint64_t counter)
{
    if (header > packet.size() || packet.size() - header <= iv_size() + 16)
    {
        throw std::invalid_argument("short IKE/ESP frame");
    }
    auto body = packet.subspan(header + iv_size());
    if (cbc_)
    {
        auto iv = packet.subspan(header).first<16>();
        pace::crypto::random_bytes(iv);
        cbc_->crypt(iv, body.first(body.size() - 16));
        auto mac = pace::crypto::hmac(prf, integrity_, packet.first(packet.size() - 16));
        std::ranges::copy(bytes(mac).first(16), packet.last(16).begin());
        return;
    }
    detail::store_be(nonce_, 4, counter);
    std::ranges::copy(bytes(nonce_).last(8), packet.data() + header);
    aead_->seal(nonce_, packet.first(header), body);
}

bool wire::traffic_cipher::open(bytes packet, std::size_t header, std::span<std::byte> body)
{
    if (header > packet.size() || packet.size() - header <= iv_size() + 16
        || body.size() != packet.size() - header - iv_size())
    {
        return false;
    }
    if (cbc_)
    {
        const auto mac = pace::crypto::hmac(prf, integrity_, packet.first(packet.size() - 16));
        if (body.size() % 16 != 0 || !pace::crypto::constant_time_equal(bytes(mac).first(16), packet.last(16)))
        {
            return false;
        }
        std::ranges::copy(packet.last(body.size()), body.begin());
        cbc_->crypt(packet.subspan(header).first<16>(), body.first(body.size() - 16));
        return true;
    }
    std::ranges::copy(packet.subspan(header, 8), nonce_.begin() + 4);
    std::ranges::copy(packet.last(body.size()), body.begin());
    return aead_->open(nonce_, packet.first(header), body);
}

static ike_keys derive(cipher_suite cipher, const initial_exchange& exchange, bytes old)
{
    const auto width = keymat_size(cipher);
    if (!exchange.spi_i || !exchange.spi_r)
    {
        throw std::invalid_argument("IKEv2 key derivation needs both negotiated SPIs");
    }
    // Bound opaque group-specific octets. The caller still enforces the exact negotiated group width.
    static constexpr std::array<std::byte, 1024> zeros{};
    const auto shared = exchange.shared_secret;
    if (shared.size() < 16 || shared.size() > zeros.size()
        || pace::crypto::constant_time_equal(shared, bytes(zeros).first(shared.size())))
    {
        throw std::invalid_argument("invalid IKEv2 shared secret");
    }
    auto input = concatenate_nonces(exchange.ni, exchange.nr);
    const auto skeyseed = [&]
    {
        if (old.empty())
        {
            return pace::crypto::hmac(prf, input, shared);
        }
        pace::crypto::hmac_context mac(prf, old);
        mac.update(shared);
        mac.update(input);
        return mac.finish();
    }();
    const auto offset = input.size();
    input.resize(offset + 16);
    detail::store_be(input, offset, exchange.spi_i);
    detail::store_be(input, offset + 8, exchange.spi_r);
    const auto expanded = prf_plus(skeyseed, input, 3 * prf_size + 2 * width);
    bytes remaining = expanded;
    auto sk_d = take(remaining, prf_size);
    // RFC 7296 §2.14 orders both integrity keys before both encryption
    // keys. Repack by direction only after splitting the PRF+ output.
    const std::size_t auth = is_cbc(cipher) ? 32 : 0;
    const auto ai = remaining.first(auth);
    const auto ar = remaining.subspan(auth, auth);
    remaining = remaining.subspan(2 * auth);
    const auto bundle = [&](bytes mac)
    {
        auto key = take(remaining, width - auth);
        if (auth)
        {
            key.resize(width);
            std::ranges::copy(mac, key.data() + width - auth);
        }
        return key;
    };
    return {
        .sk_d = std::move(sk_d),
        .sk_ei = bundle(ai),
        .sk_er = bundle(ar),
        .sk_pi = take(remaining, prf_size),
        .sk_pr = take(remaining, prf_size),
    };
}

ike_keys derive_ike_keys(cipher_suite cipher, const initial_exchange& exchange)
{
    return derive(cipher, exchange, {});
}

ike_keys derive_rekeyed_ike_keys(cipher_suite cipher, const initial_exchange& exchange, bytes old_sk_d)
{
    if (old_sk_d.size() != prf_size)
    {
        throw std::invalid_argument("IKE rekey requires the old SK_d");
    }
    return derive(cipher, exchange, old_sk_d);
}

child_keys derive_first_child_keys(cipher_suite cipher, bytes sk_d, bytes ni, bytes nr)
{
    const auto width = keymat_size(cipher);
    if (sk_d.size() != prf_size)
    {
        throw std::invalid_argument("PRF_HMAC_SHA2_256 requires a 32-byte SK_d");
    }
    const auto nonces = concatenate_nonces(ni, nr);
    const auto expanded = prf_plus(sk_d, nonces, 2 * width);
    bytes remaining = expanded;
    return {
        .initiator_to_responder = take(remaining, width),
        .responder_to_initiator = take(remaining, width),
    };
}
} // namespace tau::vpn::ikev2
