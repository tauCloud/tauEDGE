#include "ike_payloads.hpp"

#include <algorithm>
#include <limits>
#include <stdexcept>
#include <utility>

#include <tau/vpn/ike_sk.hpp>
#include <tau/vpn/ike_wire.hpp>

namespace tau::vpn::ikev2
{
namespace
{
using namespace pace::crypto;
using bytes = std::span<const std::byte>;
constexpr std::size_t aad_size = header_size + 4; // IKE and generic SK headers, including the inner type.

} // namespace

sk_sender::sk_sender(bytes sk_e, std::optional<cipher_suite> suite)
    : cipher_(wire::traffic_cipher(sk_e, direction::encrypt, suite))
{
}

std::optional<std::vector<std::byte>> sk_sender::seal(const header& fields, std::span<const payload_view> inner)
{
    if (!wire::valid_header(fields) || fields.exchange == exchange_type::ike_sa_init)
    {
        return std::nullopt;
    }
    const auto length = wire::measure(inner, fields.response, true);
    const auto prefix_size = aad_size + cipher_.iv_size();
    const auto overhead = prefix_size + 1 + aead::tag_size;
    const auto block = cipher_.alignment();
    const auto padding = (block - (length.value_or(0) + 1) % block) % block;
    if (!length || *length > max_message_size - overhead - padding)
    {
        return std::nullopt;
    }
    if (iv_ == std::numeric_limits<std::uint64_t>::max())
    {
        throw std::overflow_error("IKEv2 SK IV exhausted");
    }

    std::vector<std::byte> packet(overhead + *length + padding);
    wire::write_header(packet, fields);
    packet[16] = static_cast<std::byte>(payload_type::encrypted);
    detail::store_be(packet, header_size + 2, static_cast<std::uint16_t>(packet.size() - header_size));

    // Reserve the explicit IV before encryption. A provider failure must not make it reusable.
    auto body = std::span(packet).subspan(prefix_size);
    wire::write(packet[header_size], body.first(*length), inner);
    body[*length + padding] = static_cast<std::byte>(padding);
    try
    {
        cipher_.seal(packet, aad_size, ++iv_);
    }
    catch (...)
    {
        erase(body);
        throw;
    }
    return packet;
}

std::optional<sk_message> open_sk(bytes sk_e, bytes packet, std::optional<cipher_suite> suite)
{
    const auto envelope = decode(packet);
    if (!envelope || envelope->header.exchange == exchange_type::ike_sa_init || envelope->payloads.size() != 1
        || envelope->payloads.front().type != payload_type::encrypted)
    {
        return std::nullopt;
    }

    auto cipher = wire::traffic_cipher(sk_e, direction::decrypt, suite);
    const auto prefix_size = aad_size + cipher.iv_size();
    if (packet.size() < prefix_size + 1 + aead::tag_size)
    {
        return {};
    }
    sk_message message;
    auto& body = message.plaintext_;
    body.resize(packet.size() - prefix_size);
    if (!cipher.open(packet, aad_size, body))
    {
        return {};
    }
    const auto trailer = body.size() - aead::tag_size - 1;
    const auto padding = std::to_integer<std::size_t>(body.data()[trailer]);
    if (padding > trailer)
    {
        return std::nullopt;
    }
    body.resize(trailer - padding);
    auto payloads = wire::parse(envelope->payloads.front().inner, body, true);
    if (!payloads)
    {
        return std::nullopt;
    }
    message.view_ = {envelope->header, std::move(*payloads)};
    return message;
}
} // namespace tau::vpn::ikev2
