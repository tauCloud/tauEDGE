#include <tau/vpn/wireguard_message.hpp>

namespace tau::vpn::wireguard
{
namespace
{
std::uint32_t load_le32(std::span<const std::byte> in) noexcept
{
    return std::to_integer<std::uint32_t>(in[0]) | std::to_integer<std::uint32_t>(in[1]) << 8
           | std::to_integer<std::uint32_t>(in[2]) << 16 | std::to_integer<std::uint32_t>(in[3]) << 24;
}
} // namespace

std::optional<message_type> classify(std::span<const std::byte> datagram) noexcept
{
    if (datagram.size() < 4 || datagram[1] != std::byte{0} || datagram[2] != std::byte{0}
        || datagram[3] != std::byte{0})
    {
        return std::nullopt;
    }
    switch (std::to_integer<std::uint8_t>(datagram[0]))
    {
        case 1:
            return datagram.size() == handshake_initiation_size ? std::optional(message_type::handshake_initiation)
                                                                : std::nullopt;
        case 2:
            return datagram.size() == handshake_response_size ? std::optional(message_type::handshake_response)
                                                              : std::nullopt;
        case 3:
            return datagram.size() == cookie_reply_size ? std::optional(message_type::cookie_reply) : std::nullopt;
        case 4:
            // Empty keepalive or at least an IPv4 header. A 1420-byte MTU can cap the usual 16-byte alignment.
            return datagram.size() == transport_data_min_size || datagram.size() >= transport_data_min_size + 20
                       ? std::optional(message_type::transport_data)
                       : std::nullopt;
        default:
            return std::nullopt;
    }
}

std::optional<std::uint32_t> receiver_index(std::span<const std::byte> datagram) noexcept
{
    const auto type = classify(datagram);
    if (!type || *type == message_type::handshake_initiation)
    {
        return std::nullopt;
    }
    // Responses carry the sender index at 4 and the receiver index at 8; cookies and data carry it at 4.
    const std::size_t offset = *type == message_type::handshake_response ? 8 : 4;
    return load_le32(datagram.subspan(offset, 4));
}
} // namespace tau::vpn::wireguard
