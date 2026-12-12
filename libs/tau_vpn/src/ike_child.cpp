#include "ike_child.hpp"

#include <algorithm>
#include <array>
#include <stdexcept>
#include <utility>

#include <tau/vpn/ike_wire.hpp>

namespace tau::vpn::ikev2
{
namespace
{
using bytes = std::span<const std::byte>;

bool unicast(bytes ip)
{
    if (ip.size() == 4)
    {
        const auto first = std::to_integer<unsigned>(ip.front());
        return first != 0 && first != 127 && first < 224;
    }
    if (ip.size() != 16 || ip.front() == std::byte{0xff})
    {
        return false;
    }
    // Exclude unspecified, loopback, IPv4-compatible and IPv4-mapped addresses.
    return !std::ranges::all_of(ip.first(10), [](std::byte b) { return b == std::byte{}; })
           || (detail::load_be<std::uint16_t>(ip, 10) != 0 && detail::load_be<std::uint16_t>(ip, 10) != 0xffff);
}

std::array<std::byte, 32> proposal(aes_gcm_16 cipher, std::uint32_t spi)
{
    constexpr std::array<std::uint8_t, 32> shape{
        0, 0, 0, 32, 1, 3, 4, 2,  0,    0,  0, 0, // One ESP proposal with a four-byte SPI
        3, 0, 0, 12, 1, 0, 0, 20, 0x80, 14, 0, 0, // ENCR_AES_GCM_16
        0, 0, 0, 8,  5, 0, 0, 0,                  // No extended sequence numbers
    };
    std::array<std::byte, 32> result{};
    std::ranges::copy(std::as_bytes(std::span(shape)), result.begin());
    detail::store_be(result, 8, spi);
    detail::store_be(result, 22, static_cast<std::uint16_t>(cipher));
    return result;
}

bool matches_proposal(bytes offer, aes_gcm_16 width, std::uint32_t spi)
{
    std::array<std::byte, 32> normalized{};
    if (offer.size() != normalized.size())
    {
        return false;
    }
    std::ranges::copy(offer, normalized.begin());
    for (const auto offset : {1U, 13U, 17U, 25U, 29U})
    {
        normalized[offset] = std::byte{};
    }
    return normalized == proposal(width, spi);
}

std::vector<std::byte> selector(bytes ip)
{
    // RFC 7296 section 3.13: one host, protocol ANY, all ports, identical first and last addresses.
    std::vector<std::byte> result(12 + 2 * ip.size());
    result[0] = std::byte{1};
    result[4] = ip.size() == 4 ? std::byte{7} : std::byte{8};
    detail::store_be(result, 6, static_cast<std::uint16_t>(result.size() - 4));
    detail::store_be(result, 10, std::uint16_t{0xffff});
    std::ranges::copy(ip, result.data() + 12);
    std::ranges::copy(ip, result.data() + 12 + ip.size());
    return result;
}

bool matches_selector(bytes offer, bytes expected)
{
    // Reserved octets after the selector count are ignored and never echoed.
    return offer.size() == expected.size() && offer[0] == std::byte{1}
           && std::ranges::equal(offer.subspan(4), expected.subspan(4));
}

bool ipv4_checksum(bytes header)
{
    std::uint32_t sum = 0;
    for (std::size_t i = 0; i < header.size(); i += 2)
    {
        sum += detail::load_be<std::uint16_t>(header, i);
    }
    while (sum > 0xffff)
    {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    return sum == 0xffff;
}

bool transport(bytes data, std::byte protocol, bool ipv6)
{
    // Keep traffic to direct TCP, UDP and ICMP. No extensions, source routing or nested IP.
    if (protocol == std::byte{6})
    {
        if (data.size() < 20)
        {
            return false;
        }
        const auto size = std::to_integer<unsigned>(data[12] >> 4) * 4;
        return size >= 20 && size <= data.size();
    }
    if (protocol == std::byte{17})
    {
        return data.size() >= 8 && detail::load_be<std::uint16_t>(data, 4) == data.size();
    }
    return protocol == (ipv6 ? std::byte{58} : std::byte{1}) && data.size() >= 8;
}

bool permitted(bytes packet, bytes source, bytes destination)
{
    if (source.size() == 4)
    {
        return packet.size() >= 20 && packet[0] == std::byte{0x45}
               && detail::load_be<std::uint16_t>(packet, 2) == packet.size()
               && !(detail::load_be<std::uint16_t>(packet, 6) & 0xbfff) && packet[8] != std::byte{}
               && ipv4_checksum(packet.first(20)) && std::ranges::equal(packet.subspan(12, 4), source)
               && std::ranges::equal(packet.subspan(16, 4), destination)
               && transport(packet.subspan(20), packet[9], false);
    }
    return packet.size() >= 40 && (packet[0] >> 4) == std::byte{6}
           && detail::load_be<std::uint16_t>(packet, 4) == packet.size() - 40 && packet[7] != std::byte{}
           && std::ranges::equal(packet.subspan(8, 16), source)
           && std::ranges::equal(packet.subspan(24, 16), destination) && transport(packet.subspan(40), packet[6], true);
}

std::uint8_t next_header(const first_child_policy& policy)
{
    return policy.initiator_ip.size() == 4 ? 4 : 41;
}
} // namespace

void wire::validate(const first_child_policy& policy)
{
    if ((policy.cipher != aes_gcm_16::aes_128 && policy.cipher != aes_gcm_16::aes_256)
        || (policy.initiator_spi && policy.initiator_spi < 256) || policy.responder_spi < 256
        || policy.initiator_ip.size() != policy.responder_ip.size() || policy.initiator_ip == policy.responder_ip
        || !unicast(policy.initiator_ip) || !unicast(policy.responder_ip))
    {
        throw std::invalid_argument("invalid IKEv2 first Child SA policy");
    }
}

std::expected<wire::child_selection, wire::child_notify> wire::select_child(
    const std::optional<first_child_policy>& policy,
    bytes offer,
    bytes tsi,
    bytes tsr
)
{
    const auto spi = offer.size() >= 12 ? detail::load_be<std::uint32_t>(offer, 8) : 0;
    if (!policy || spi < 256 || (policy->initiator_spi && spi != policy->initiator_spi)
        || !matches_proposal(offer, policy->cipher, spi))
    {
        return std::unexpected(child_notify::no_proposal_chosen);
    }
    child_selection result{
        spi,
        proposal(policy->cipher, policy->responder_spi),
        selector(policy->initiator_ip),
        selector(policy->responder_ip)
    };
    if (!matches_selector(tsi, result.tsi) || !matches_selector(tsr, result.tsr))
    {
        return std::unexpected(child_notify::ts_unacceptable);
    }
    return result;
}

std::expected<std::vector<std::byte>, child_send_error> psk_responder::seal_ip(bytes packet)
{
    if (!child_)
    {
        return std::unexpected(child_send_error::not_established);
    }
    if (!permitted(packet, policy_->responder_ip, policy_->initiator_ip))
    {
        return std::unexpected(child_send_error::invalid_packet);
    }
    auto result = child_->outbound.seal(packet, next_header(*policy_));
    if (!result)
    {
        return std::unexpected(
            result.error() == esp::seal_error::rekey_required ? child_send_error::rekey_required
                                                              : child_send_error::packet_too_large
        );
    }
    return std::move(*result);
}

std::optional<std::vector<std::byte>> psk_responder::open_ip(bytes packet)
{
    if (!child_)
    {
        return std::nullopt;
    }
    auto decoded = child_->inbound.open(packet);
    if (!decoded || decoded->next_header != next_header(*policy_)
        || !permitted(decoded->payload, policy_->initiator_ip, policy_->responder_ip))
    {
        return std::nullopt;
    }
    return std::move(decoded->payload);
}
} // namespace tau::vpn::ikev2
