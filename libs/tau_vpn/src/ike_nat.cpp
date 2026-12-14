#include "ike_nat.hpp"

#include <algorithm>
#include <array>

#include <tau/vpn/ike_wire.hpp>

namespace tau::vpn::ikev2::wire
{
namespace
{
using bytes = std::span<const std::byte>;
constexpr std::uint16_t source_ip = 16388;
constexpr std::uint16_t destination_ip = 16389;

std::array<std::byte, 20> digest(std::uint64_t spi_i, std::uint64_t spi_r, bytes address, std::uint16_t port)
{
    // RFC 7296 section 2.23 fixes SHA-1 for this address hint. It is not a peer authenticator.
    std::array<std::byte, 34> input{};
    detail::store_be(input, 0, spi_i);
    detail::store_be(input, 8, spi_r);
    std::ranges::copy(address, input.begin() + 16);
    detail::store_be(input, 16 + address.size(), port);
    return pace::crypto::legacy::sha1(bytes(input).first(18 + address.size()));
}
} // namespace

std::optional<nat_detection> detect_nat(
    std::span<const payload_view> extensions,
    const std::optional<nat_endpoints>& endpoints,
    std::uint64_t spi_i,
    std::uint64_t spi_r,
    bool established
)
{
    nat_detection result;
    if (extensions.empty())
    {
        return result;
    }
    if (endpoints
        && ((endpoints->local_ip.size() != 4 && endpoints->local_ip.size() != 16)
            || endpoints->peer_ip.size() != endpoints->local_ip.size() || !endpoints->local_port
            || !endpoints->peer_port))
    {
        return std::nullopt;
    }
    bool source_present = false;
    bool source_match = false;
    bool destination_present = false;
    bool destination_match = false;
    for (const auto& extension : extensions)
    {
        if (extension.critical)
        {
            return std::nullopt;
        }
        if (extension.type == payload_type::vendor_id && !extension.body.empty())
        {
            continue;
        }
        const auto body = extension.body;
        if (extension.type != payload_type::notify || body.size() < 4 || detail::load_be<std::uint16_t>(body, 0) != 0)
        {
            return std::nullopt;
        }
        const auto code = detail::load_be<std::uint16_t>(body, 2);
        if (code < 16384)
        {
            return std::nullopt;
        }
        if (code == source_ip || code == destination_ip)
        {
            if (body.size() != 24)
            {
                return std::nullopt;
            }
            if (code == source_ip)
            {
                source_present = true;
                source_match = source_match
                               || (endpoints
                                   && std::ranges::equal(
                                       body.subspan(4),
                                       digest(spi_i, established ? spi_r : 0, endpoints->peer_ip, endpoints->peer_port)
                                   ));
            }
            else
            {
                if (destination_present)
                {
                    return std::nullopt;
                }
                destination_present = true;
                destination_match =
                    endpoints
                    && std::ranges::equal(
                        body.subspan(4),
                        digest(spi_i, established ? spi_r : 0, endpoints->local_ip, endpoints->local_port)
                    );
            }
        }
    }
    if (source_present != destination_present)
    {
        return std::nullopt;
    }
    if (source_present && endpoints)
    {
        result.translated = !(source_match && destination_match);
        detail::store_be(result.source, 2, source_ip);
        detail::store_be(result.destination, 2, destination_ip);
        std::ranges::copy(// A UDP-only responder needs the peer to float even on a path without
            // address translation. Signal this via a mismatched NAT-D source hash.
            digest(spi_i, spi_r, endpoints->local_ip, endpoints->require_udp_encapsulation ? 0 : endpoints->local_port), result.source.begin() + 4);
        std::ranges::copy(
            digest(spi_i, spi_r, endpoints->peer_ip, endpoints->peer_port),
            result.destination.begin() + 4
        );
    }
    return result;
}
} // namespace tau::vpn::ikev2::wire
