#include "ike_proposal.hpp"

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

struct candidate
{
    std::byte number{};
    std::uint32_t spi{};
    std::uint64_t ike_spi{};
    bool acceptable = true;
    bool encryption = false, sha256 = false, ecp256 = false, no_esn = false, explicit_none = false;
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

bool read_transforms(bytes input, unsigned count, aes_gcm_16 cipher, bool esp, candidate& proposal)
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
                proposal.encryption |=
                    id == 20 && attrs.size() == 4 && detail::load_be<std::uint16_t>(attrs, 0) == 0x800e
                    && detail::load_be<std::uint16_t>(attrs, 2) == static_cast<std::uint16_t>(cipher);
                break;
            case prf:
                proposal.acceptable &= !esp;
                proposal.sha256 |= id == 5 && attrs.empty();
                break;
            case integ:
                // AEAD permits only an omitted integrity transform or a single NONE.
                proposal.acceptable &= !proposal.explicit_none && id == 0 && attrs.empty();
                proposal.explicit_none = true;
                break;
            case dh:
                proposal.acceptable &= !esp;
                proposal.ecp256 |= id == 19 && attrs.empty();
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
    aes_gcm_16 cipher,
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
        const std::uint16_t size = type == encr ? 12 : 8;
        result.resize(previous + size);
        result[7] = static_cast<std::byte>(std::to_integer<unsigned>(result[7]) + 1);
        detail::store_be(result, previous + 2, size);
        result[previous + 4] = static_cast<std::byte>(type);
        detail::store_be(result, previous + 6, id);
    };
    append(encr, 20);
    detail::store_be(result, previous + 8, std::uint16_t{0x800e});
    detail::store_be(result, previous + 10, static_cast<std::uint16_t>(cipher));
    if (!esp)
    {
        append(prf, 5);
    }
    if (choice.explicit_none)
    {
        append(integ, 0);
    }
    if (esp)
    {
        append(esn, 0);
    }
    else
    {
        append(dh, 19);
    }
    detail::store_be(result, 2, static_cast<std::uint16_t>(result.size()));
    return result;
}
} // namespace

std::optional<proposal_choice> select_proposal(
    bytes offers,
    aes_gcm_16 cipher,
    std::optional<esp_spis> esp,
    std::uint64_t rekey_spi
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
        if (!first && current.acceptable && current.encryption
            && (esp ? current.no_esn : current.sha256 && current.ecp256))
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
