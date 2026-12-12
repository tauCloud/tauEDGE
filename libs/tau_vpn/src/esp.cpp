#include <algorithm>
#include <limits>
#include <stdexcept>
#include <utility>

#include <tau/vpn/esp.hpp>
#include <tau/vpn/ike_wire.hpp>

namespace tau::vpn::esp
{
namespace
{
using namespace pace::crypto;
constexpr std::size_t aad_size = 8; // SPI || sequence number
constexpr std::size_t salt_size = 4;
constexpr std::size_t iv_size = 8;
constexpr std::size_t prefix_size = aad_size + iv_size;
constexpr std::size_t trailer_size = 2;
constexpr std::size_t overhead = prefix_size + trailer_size + aead::tag_size;
constexpr std::uint8_t no_next_header = 59;

aead make_cipher(std::uint32_t spi, direction mode, std::span<const std::byte> keymat)
{
    if (spi < 256)
    {
        throw std::invalid_argument("reserved ESP SPI");
    }
    if (keymat.size() != 16 + salt_size && keymat.size() != 32 + salt_size)
    {
        throw std::invalid_argument("invalid ESP AES-GCM KEYMAT size");
    }
    const auto key = keymat.first(keymat.size() - salt_size);
    return aead(key.size() == 16 ? cipher::aes_128_gcm : cipher::aes_256_gcm, mode, key);
}
} // namespace

outbound_sa::outbound_sa(std::uint32_t spi, std::span<const std::byte> keymat, std::uint32_t last_sequence)
    : spi_(spi)
    , sequence_(last_sequence)
    , cipher_(make_cipher(spi, direction::encrypt, keymat))
{
    std::ranges::copy(keymat.last(salt_size), nonce_.begin());
}

std::expected<std::vector<std::byte>, seal_error> outbound_sa::seal(
    std::span<const std::byte> payload,
    std::uint8_t next_header
)
{
    if (sequence_ == std::numeric_limits<std::uint32_t>::max())
    {
        return std::unexpected(seal_error::rekey_required);
    }
    if (payload.size() > (max_packet_size & ~std::size_t{3}) - overhead)
    {
        return std::unexpected(seal_error::packet_too_large);
    }
    const auto padding = (4 - (payload.size() + trailer_size) % 4) % 4;
    std::vector<std::byte> packet(overhead + payload.size() + padding);
    // Consume the number before encryption, even if the provider subsequently fails.
    ++sequence_;
    detail::store_be(packet, 0, spi_);
    detail::store_be(packet, 4, sequence_);
    detail::store_be(nonce_, salt_size, static_cast<std::uint64_t>(sequence_));
    std::ranges::copy(std::span(nonce_).last(iv_size), packet.data() + aad_size);

    auto body = std::span(packet).subspan(prefix_size);
    std::ranges::copy(payload, body.begin());
    for (std::size_t i = 0; i < padding; ++i)
    {
        body[payload.size() + i] = static_cast<std::byte>(i + 1);
    }
    body[payload.size() + padding] = static_cast<std::byte>(padding);
    body[payload.size() + padding + 1] = static_cast<std::byte>(next_header);
    cipher_.seal(nonce_, std::span(packet).first(aad_size), body);
    return packet;
}

inbound_sa::inbound_sa(std::uint32_t spi, std::span<const std::byte> keymat)
    : spi_(spi)
    , cipher_(make_cipher(spi, direction::decrypt, keymat))
{
    std::ranges::copy(keymat.last(salt_size), nonce_.begin());
}

std::optional<plaintext> inbound_sa::open(std::span<const std::byte> packet)
{
    if (packet.size() < overhead || packet.size() > max_packet_size || packet.size() % 4 != 0
        || detail::load_be<std::uint32_t>(packet, 0) != spi_)
    {
        return std::nullopt;
    }
    const auto sequence = detail::load_be<std::uint32_t>(packet, 4);
    if (!sequence)
    {
        return std::nullopt;
    }
    if (sequence <= highest_)
    {
        const auto age = highest_ - sequence;
        if (age >= replay_window || (seen_ & (std::uint64_t{1} << age)))
        {
            return std::nullopt;
        }
    }

    // The peer may allocate IVs independently of its sequence numbers.
    std::ranges::copy(packet.subspan(aad_size, iv_size), nonce_.begin() + salt_size);
    const auto ciphertext = packet.subspan(prefix_size);
    std::vector<std::byte> body(ciphertext.begin(), ciphertext.end());
    if (!cipher_.open(nonce_, packet.first(aad_size), body))
    {
        return std::nullopt;
    }

    // Bit 0 is the most recent authenticated sequence. A gap of at least one window evicts all history.
    if (sequence > highest_)
    {
        const auto gap = sequence - highest_;
        seen_ = gap >= replay_window ? 0 : seen_ << gap;
        highest_ = sequence;
    }
    seen_ |= std::uint64_t{1} << (highest_ - sequence);

    const auto trailer = body.size() - aead::tag_size - trailer_size;
    const auto padding = std::to_integer<std::size_t>(body[trailer]);
    const auto next_header = std::to_integer<std::uint8_t>(body[trailer + 1]);
    if (padding > trailer || next_header == no_next_header)
    {
        return std::nullopt;
    }
    for (std::size_t i = 0; i < padding; ++i)
    {
        if (body[trailer - padding + i] != static_cast<std::byte>(i + 1))
        {
            return std::nullopt;
        }
    }
    body.resize(trailer - padding);
    return plaintext{next_header, std::move(body)};
}
} // namespace tau::vpn::esp
