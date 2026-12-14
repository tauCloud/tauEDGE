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

std::size_t keymat_size(aes_gcm_16 cipher)
{
    switch (cipher)
    {
        case aes_gcm_16::aes_128:
            return 16 + 4;
        case aes_gcm_16::aes_256:
            return 32 + 4;
        default:
            throw std::invalid_argument("unsupported AES-GCM-16 key length");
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

static ike_keys derive(aes_gcm_16 cipher, const initial_exchange& exchange, bytes old)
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
    return {
        .sk_d = take(remaining, prf_size),
        .sk_ei = take(remaining, width),
        .sk_er = take(remaining, width),
        .sk_pi = take(remaining, prf_size),
        .sk_pr = take(remaining, prf_size),
    };
}

ike_keys derive_ike_keys(aes_gcm_16 cipher, const initial_exchange& exchange)
{
    return derive(cipher, exchange, {});
}

ike_keys derive_rekeyed_ike_keys(aes_gcm_16 cipher, const initial_exchange& exchange, bytes old_sk_d)
{
    if (old_sk_d.size() != prf_size)
    {
        throw std::invalid_argument("IKE rekey requires the old SK_d");
    }
    return derive(cipher, exchange, old_sk_d);
}

child_keys derive_first_child_keys(aes_gcm_16 cipher, bytes sk_d, bytes ni, bytes nr)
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
