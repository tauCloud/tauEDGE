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
constexpr std::size_t salt_size = 4;
constexpr std::size_t iv_size = 8;
constexpr std::size_t aad_size = header_size + 4; // IKE and generic SK headers, including the inner type.
constexpr std::size_t prefix_size = aad_size + iv_size;
constexpr std::size_t overhead = prefix_size + 1 + aead::tag_size;

aead make_cipher(bytes sk_e, direction mode)
{
    if (sk_e.size() != 16 + salt_size && sk_e.size() != 32 + salt_size)
    {
        throw std::invalid_argument("invalid SK AES-GCM key and salt length");
    }
    const auto key = sk_e.first(sk_e.size() - salt_size);
    return aead(key.size() == 16 ? cipher::aes_128_gcm : cipher::aes_256_gcm, mode, key);
}
} // namespace

sk_sender::sk_sender(bytes sk_e)
    : cipher_(make_cipher(sk_e, direction::encrypt))
{
    std::ranges::copy(sk_e.last(salt_size), nonce_.begin());
}

std::optional<std::vector<std::byte>> sk_sender::seal(const header& fields, std::span<const payload_view> inner)
{
    if (!wire::valid_header(fields) || fields.exchange == exchange_type::ike_sa_init)
    {
        return std::nullopt;
    }
    const auto length = wire::measure(inner, fields.response, true);
    if (!length || *length > max_message_size - overhead)
    {
        return std::nullopt;
    }
    if (iv_ == std::numeric_limits<std::uint64_t>::max())
    {
        throw std::overflow_error("IKEv2 SK IV exhausted");
    }

    std::vector<std::byte> packet(overhead + *length);
    wire::write_header(packet, fields);
    packet[16] = static_cast<std::byte>(payload_type::encrypted);
    detail::store_be(packet, header_size + 2, static_cast<std::uint16_t>(packet.size() - header_size));

    // Reserve the explicit IV before encryption. A provider failure must not make it reusable.
    detail::store_be(nonce_, salt_size, ++iv_);
    std::ranges::copy(bytes(nonce_).last(iv_size), packet.data() + aad_size);
    auto body = std::span(packet).subspan(prefix_size);
    wire::write(packet[header_size], body.first(*length), inner);
    // GCM needs no padding. The zero-initialized Pad Length byte is still mandatory.
    try
    {
        cipher_.seal(nonce_, bytes(packet).first(aad_size), body);
    }
    catch (...)
    {
        erase(body);
        throw;
    }
    return packet;
}

std::optional<sk_message> open_sk(bytes sk_e, bytes packet)
{
    const auto envelope = decode(packet);
    if (!envelope || envelope->header.exchange == exchange_type::ike_sa_init || envelope->payloads.size() != 1
        || envelope->payloads.front().type != payload_type::encrypted || packet.size() < overhead)
    {
        return std::nullopt;
    }

    auto cipher = make_cipher(sk_e, direction::decrypt);
    std::array<std::byte, aead::nonce_size> nonce{};
    std::ranges::copy(sk_e.last(salt_size), nonce.begin());
    std::ranges::copy(packet.subspan(aad_size, iv_size), nonce.begin() + salt_size);
    sk_message message;
    auto& body = message.plaintext_;
    body.assign(packet.subspan(prefix_size));
    if (!cipher.open(nonce, packet.first(aad_size), body))
    {
        return std::nullopt;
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
