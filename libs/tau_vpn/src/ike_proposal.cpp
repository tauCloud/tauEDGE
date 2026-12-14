#include "ike_proposal.hpp"

#include <pace/crypto/key_exchange.hpp>

#include <algorithm>
#include <system_error>

#include <tau/vpn/ike_wire.hpp>

namespace tau::vpn::ikev2::wire
{
namespace
{
using bytes = std::span<const std::byte>;

// RFC 7296 sections 3.3 and 3.3.6. Alternatives within one type are ORed.
// Different types must all be satisfied by the SAME proposal.
enum transform : unsigned
{
    encr = 1,
    prf = 2,
    integ = 3,
    dh = 4,
    esn = 5
};

std::uint16_t aes_width(cipher_suite cipher)
{
    return cipher == cipher_suite::aes_128 || cipher == cipher_suite::aes_cbc_128_sha256 ? 128 : 256;
}

struct candidate
{
    std::byte number{};
    std::uint32_t spi{};
    std::uint64_t ike_spi{};
    bool acceptable = true;
    std::uint16_t group = 0;
    bool encryption = false, sha256 = false, matching_group = false, no_esn = false, explicit_none = false,
         integrity = false;
};

bool attributes_well_formed(bytes attributes)
{
    while (!attributes.empty())
    {
        if (attributes.size() < 4)
        {
            return false;
        }
        const auto tv = (attributes.front() & std::byte{0x80}) != std::byte{};
        const std::size_t length = tv ? 4 : 4 + detail::load_be<std::uint16_t>(attributes, 2);
        if (length > attributes.size())
        {
            return false;
        }
        attributes = attributes.subspan(length);
    }
    return true;
}

bool read_transforms(bytes input, unsigned count, cipher_suite cipher, bool esp, candidate& proposal)
{
    for (unsigned i = 0; i < count; ++i)
    {
        if (input.size() < 8 || input[0] != (i + 1 == count ? std::byte{0} : std::byte{3}))
        {
            return false;
        }
        const auto size = detail::load_be<std::uint16_t>(input, 2);
        if (size < 8 || size > input.size())
        {
            return false;
        }
        const auto attrs = input.subspan(8, size - 8);
        if (!attributes_well_formed(attrs))
        {
            return false;
        }
        const auto id = detail::load_be<std::uint16_t>(input, 6);
        switch (std::to_integer<unsigned>(input[4]))
        {
            case encr:
                proposal.encryption |= cipher == cipher_suite::chacha20_poly1305
                                           ? id == 28 && attrs.empty()
                                           : id == (is_cbc(cipher) ? 12 : 20) && attrs.size() == 4
                                                 && detail::load_be<std::uint16_t>(attrs, 0) == 0x800e
                                                 && detail::load_be<std::uint16_t>(attrs, 2) == aes_width(cipher);
                break;
            case prf:
                proposal.acceptable &= !esp;
                proposal.sha256 |= id == 5 && attrs.empty();
                break;
            case integ:
                if (is_cbc(cipher))
                {
                    proposal.integrity |= id == 12 && attrs.empty();
                    break;
                }
                // AEAD permits only an omitted integrity transform or a single NONE.
                proposal.acceptable &= !proposal.explicit_none && id == 0 && attrs.empty();
                proposal.explicit_none = true;
                break;
            case dh:
                proposal.acceptable &= !esp;
                proposal.matching_group |= id == proposal.group && attrs.empty();
                break;
            case esn:
                proposal.acceptable &= esp;
                proposal.no_esn |= id == 0 && attrs.empty();
                break;
            default:
                proposal.acceptable = false;
        }
        input = input.subspan(size);
    }
    return input.empty() && count != 0;
}

std::vector<std::byte> encode_choice(
    const candidate& choice,
    cipher_suite cipher,
    std::optional<esp_spis> esp,
    std::uint64_t rekey_spi
)
{
    // Build a fresh reply. Never echo reserved octets or unselected attributes.
    std::vector<std::byte> result(esp ? 12 : rekey_spi ? 16 : 8);
    result[4] = choice.number;
    result[5] = esp ? std::byte{3} : std::byte{1};
    if (esp)
    {
        result[6] = std::byte{4};
        detail::store_be(result, 8, esp->responder);
    }
    if (rekey_spi)
    {
        result[6] = std::byte{8};
        detail::store_be(result, 8, rekey_spi);
    }
    std::size_t previous = 0;
    const auto append = [&](transform type, std::uint16_t id)
    {
        if (previous)
        {
            result[previous] = std::byte{3};
        }
        previous = result.size();
        const std::uint16_t size = type == encr && id != 28 ? 12 : 8;
        result.resize(previous + size);
        result[7] = static_cast<std::byte>(std::to_integer<unsigned>(result[7]) + 1);
        detail::store_be(result, previous + 2, size);
        result[previous + 4] = static_cast<std::byte>(type);
        detail::store_be(result, previous + 6, id);
    };
    if (cipher == cipher_suite::chacha20_poly1305)
    {
        append(encr, 28);
    }
    else
    {
        append(encr, is_cbc(cipher) ? 12 : 20);
        detail::store_be(result, previous + 8, std::uint16_t{0x800e});
        detail::store_be(result, previous + 10, aes_width(cipher));
    }
    if (!esp)
    {
        append(prf, 5);
    }
    if (is_cbc(cipher))
    {
        append(integ, 12);
    }
    else if (choice.explicit_none)
    {
        append(integ, 0);
    }
    if (esp)
    {
        append(esn, 0);
    }
    else
    {
        append(dh, choice.group);
    }
    detail::store_be(result, 2, static_cast<std::uint16_t>(result.size()));
    return result;
}
} // namespace

std::vector<std::byte> ike_offer(cipher_suite cipher, std::uint64_t spi)
{
    candidate proposal{std::byte{1}};
    proposal.group = 19;
    return encode_choice(proposal, cipher, {}, spi);
}

std::vector<std::byte> child_offer(cipher_suite cipher, std::uint32_t spi)
{
    candidate proposal{std::byte{1}};
    return encode_choice(proposal, cipher, esp_spis{0, spi}, 0);
}

std::optional<std::uint16_t> exchange_group(bytes ke)
{
    if (ke.size() < 4)
    {
        return {};
    }
    const auto group = detail::load_be<std::uint16_t>(ke, 0);
    const auto size = ke.size() - 4;
    if ((group == 14 && size == 256) || (group == 19 && size == 64) || (group == 20 && size == 96)
        || (group == 31 && size == 32))
    {
        return group;
    }
    return {};
}

std::optional<exchange_result> exchange_keys(bytes ke)
{
    using namespace pace::crypto;
    const auto group = exchange_group(ke);
    if (!group)
    {
        return {};
    }
    exchange_result result;
    try
    {
        if (*group == 31)
        {
            secret_buffer scalar(32);
            random_bytes(scalar);
            const auto key = std::span(scalar).first<32>();
            const auto pub = x25519_public(key);
            result.response.assign(pub.begin(), pub.end());
            result.shared = x25519_shared(key, ke.last<32>());
        }
        else
        {
            ike_key_exchange exchange(static_cast<ike_group>(*group));
            result.shared = exchange.finish(ke.subspan(4));
            result.response = exchange.offer();
        }
    }
    catch (const std::system_error& error)
    {
        if (error.code() == std::errc::protocol_error)
        {
            return {};
        }
        throw;
    }
    constexpr std::array<std::byte, 256> zeros{};
    if (result.shared.size() > zeros.size()
        || constant_time_equal(result.shared, bytes(zeros).first(result.shared.size())))
    {
        return {};
    }
    result.response.insert(result.response.begin(), 4, std::byte{});
    detail::store_be(result.response, 0, *group);
    return result;
}

std::optional<proposal_choice> select_proposal(
    bytes offers,
    cipher_suite cipher,
    std::optional<esp_spis> esp,
    std::uint64_t rekey_spi,
    std::uint16_t group
)
{
    std::optional<candidate> first;
    // Even after finding a match, validate the rest of the enclosing SA payload.
    for (unsigned number = 1; !offers.empty(); ++number)
    {
        if (offers.size() < 8 || number > 255 || offers[4] != static_cast<std::byte>(number))
        {
            return std::nullopt;
        }
        const auto length = detail::load_be<std::uint16_t>(offers, 2);
        const auto header = 8U + std::to_integer<unsigned>(offers[6]);
        if (length < header || length > offers.size()
            || offers[0] != (length == offers.size() ? std::byte{} : std::byte{2}))
        {
            return std::nullopt;
        }
        candidate current{offers[4]};
        current.group = group;
        current.acceptable = offers[5] == (esp ? std::byte{3} : std::byte{1})
                             && header
                                    == (esp         ? 12U
                                        : rekey_spi ? 16U
                                                    : 8U);
        if (rekey_spi && current.acceptable)
        {
            current.ike_spi = detail::load_be<std::uint64_t>(offers, 8);
            current.acceptable = current.ike_spi != 0;
        }
        if (esp && current.acceptable)
        {
            current.spi = detail::load_be<std::uint32_t>(offers, 8);
            current.acceptable = current.spi >= 256 && (!esp->initiator || current.spi == esp->initiator);
        }
        if (!read_transforms(
                offers.subspan(header, length - header),
                std::to_integer<unsigned>(offers[7]),
                cipher,
                esp.has_value(),
                current
            ))
        {
            return std::nullopt;
        }
        if (!first && current.acceptable && current.encryption && (!is_cbc(cipher) || current.integrity)
            && (esp ? current.no_esn : current.sha256 && current.matching_group))
        {
            first = current;
        }
        offers = offers.subspan(length);
    }
    if (!first)
    {
        return std::nullopt;
    }
    return proposal_choice{first->spi, first->ike_spi, encode_choice(*first, cipher, esp, rekey_spi)};
}
} // namespace tau::vpn::ikev2::wire
