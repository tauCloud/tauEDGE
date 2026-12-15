#include "ike_child.hpp"

#include "ike_proposal.hpp"

#include <algorithm>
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

// RFC 7296 sections 2.9 and 3.13. When a client requests an address,
// narrow its ranges to the same two hosts the static policy would allow.
// Validate the entire list, including selectors after the matching one.
bool includes_host(bytes offer, bytes host)
{
    if (offer.size() < 4)
    {
        return false;
    }
    const auto count = std::to_integer<unsigned>(offer.front());
    offer = offer.subspan(4);
    bool matched = false;
    for (unsigned i = 0; i < count; ++i)
    {
        if (offer.size() < 8)
        {
            return false;
        }
        const std::size_t n = offer[0] == std::byte{7} ? 4 : offer[0] == std::byte{8} ? 16 : 0;
        if (!n || detail::load_be<std::uint16_t>(offer, 2) != 8 + 2 * n || offer.size() < 8 + 2 * n)
        {
            return false;
        }
        const auto first = offer.subspan(8, n), last = offer.subspan(8 + n, n);
        if (std::ranges::lexicographical_compare(last, first))
        {
            return false;
        }
        if (n == host.size() && offer[1] == std::byte{} && detail::load_be<std::uint32_t>(offer, 4) == 65535
            && !std::ranges::lexicographical_compare(host, first) && !std::ranges::lexicographical_compare(last, host))
        {
            matched = true;
        }
        offer = offer.subspan(8 + 2 * n);
    }
    return matched && offer.empty();
}

// RFC 7296 section 3.15. Requested addresses are hints only. Allocate exactly
// the local policy's initiator address, never an address supplied by the peer.
std::vector<std::byte> configuration_reply(bytes request, const first_child_policy& policy)
{
    const bytes host = policy.initiator_ip;
    if (request.size() < 4 || request[0] != std::byte{1})
    {
        return {};
    }
    request = request.subspan(4);
    const std::uint16_t type = host.size() == 4 ? 1 : 8;
    const std::uint16_t width = host.size() == 4 ? 4 : 17;
    bool requested = false, dns = false, mask = false;
    while (!request.empty())
    {
        if (request.size() < 4)
        {
            return {};
        }
        const auto kind = detail::load_be<std::uint16_t>(request, 0) & 0x7fff;
        const auto n = detail::load_be<std::uint16_t>(request, 2);
        request = request.subspan(4);
        if (n > request.size() || ((kind == 1 || kind == 2 || kind == 3) && n && n != 4) || (kind == 10 && n && n != 16)
            || (kind == 8 && n && (n != 17 || request[16] > std::byte{128})))
        {
            return {};
        }
        requested |= kind == type;
        mask |= type == 1 && kind == 2;
        dns |= kind == (type == 1 ? 3 : 10);
        request = request.subspan(n);
    }
    if (!requested)
    {
        return {};
    }
    std::vector<std::byte> reply(8 + width);
    reply[0] = std::byte{2};
    detail::store_be(reply, 4, type);
    detail::store_be(reply, 6, width);
    std::ranges::copy(host, reply.begin() + 8);
    if (type == 8)
    {
        reply.back() = std::byte{128};
    }
    if (mask)
    {
        const auto offset = reply.size();
        reply.resize(offset + 8, std::byte{0xff});
        detail::store_be(reply, offset, std::uint16_t{2});
        detail::store_be(reply, offset + 2, std::uint16_t{4});
    }
    if (dns && policy.partner_dns)
    {
        // No external address is reachable through the two-host selectors.
        const auto offset = reply.size();
        reply.resize(offset + 4);
        detail::store_be(reply, offset, static_cast<std::uint16_t>(type == 1 ? 3 : 10));
        detail::store_be(reply, offset + 2, static_cast<std::uint16_t>(host.size()));
        reply.insert(reply.end(), policy.responder_ip.begin(), policy.responder_ip.end());
    }
    return reply;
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

std::vector<std::byte> wire::host_selector(bytes ip)
{
    return selector(ip);
}

std::vector<std::byte> wire::responder_selector(const first_child_policy& policy)
{
    if (!policy.pair_route)
    {
        return selector(policy.responder_ip);
    }
    // Android 15 rejects a route with identical start and end addresses.
    const auto [first, last] = std::minmax(policy.initiator_ip, policy.responder_ip);
    auto result = selector(first);
    std::ranges::copy(last, result.begin() + 12 + first.size());
    return result;
}

void wire::validate(const first_child_policy& policy)
{
    if ((policy.cipher != cipher_suite::aes_128 && policy.cipher != cipher_suite::aes_256
         && policy.cipher != cipher_suite::chacha20_poly1305 && !is_cbc(policy.cipher))
        || (policy.initiator_spi && policy.initiator_spi < 256) || policy.responder_spi < 256
        || policy.initiator_ip.size() != policy.responder_ip.size() || policy.initiator_ip == policy.responder_ip
        || !unicast(policy.initiator_ip) || !unicast(policy.responder_ip))
    {
        throw std::invalid_argument("invalid IKEv2 first Child SA policy");
    }
    if (policy.pair_route)
    {
        const auto [first, last] = std::minmax(policy.initiator_ip, policy.responder_ip);
        auto next = first;
        for (auto it = next.rbegin(); it != next.rend(); ++it)
        {
            *it = static_cast<std::byte>(std::to_integer<unsigned>(*it) + 1U);
            if (*it != std::byte{})
            {
                break;
            }
        }
        if (next != last)
        {
            throw std::invalid_argument("IKEv2 pair_route requires consecutive peer addresses");
        }
    }
}

std::expected<wire::child_selection, wire::child_notify> wire::select_child(
    const std::optional<first_child_policy>& policy,
    bytes offer,
    bytes tsi,
    bytes tsr,
    std::optional<bytes> configuration
)
{
    if (!policy)
    {
        return std::unexpected(child_notify::no_proposal_chosen);
    }
    auto choice = select_proposal(offer, policy->cipher, esp_spis{policy->initiator_spi, policy->responder_spi});
    if (!choice)
    {
        return std::unexpected(child_notify::no_proposal_chosen);
    }
    child_selection result{
        choice->peer_spi,
        std::move(choice->response),
        selector(policy->initiator_ip),
        responder_selector(*policy)
    };
    if (configuration)
    {
        result.configuration = configuration_reply(*configuration, *policy);
        if (result.configuration.empty())
        {
            return std::unexpected(child_notify::internal_address_failure);
        }
        if (!includes_host(tsi, policy->initiator_ip) || !includes_host(tsr, policy->responder_ip)
            || (policy->pair_route && !includes_host(tsr, policy->initiator_ip)))
        {
            return std::unexpected(child_notify::ts_unacceptable);
        }
    }
    else if (!matches_selector(tsi, result.tsi) || !matches_selector(tsr, result.tsr))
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
    auto& active = previous_ && previous_->send ? previous_->child : *child_;
    auto result = active.outbound.seal(packet, next_header(*policy_));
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
    const bool old =
        previous_ && packet.size() >= 4 && detail::load_be<std::uint32_t>(packet, 0) == previous_->responder_spi;
    auto decoded = (old ? previous_->child : *child_).inbound.open(packet);
    if (!decoded || decoded->next_header != next_header(*policy_)
        || !permitted(decoded->payload, policy_->initiator_ip, policy_->responder_ip))
    {
        return std::nullopt;
    }
    if (previous_ && !old)
    {
        previous_->send = false;
    }
    return std::move(decoded->payload);
}
} // namespace tau::vpn::ikev2
