#include <tau/proxy/anytls/uot.hpp>

namespace tau::proxy::anytls::uot
{
void encode_request(std::vector<std::byte>& out, const request& value)
{
    out.push_back(value.is_connect ? std::byte{1} : std::byte{0});
    encode_destination(out, value.destination, socks_address_codes);
}

std::expected<decoded_request, decode_error> decode_request(std::span<const std::byte> in)
{
    if (in.empty())
    {
        return std::unexpected(decode_error::need_more);
    }
    const auto flag = std::to_integer<unsigned>(in[0]);
    if (flag > 1)
    {
        return std::unexpected(decode_error::unknown_type);
    }
    auto address = decode_destination(in.subspan(1), socks_address_codes);
    if (!address)
    {
        return std::unexpected(address.error());
    }
    return decoded_request{{flag == 1, std::move(address->destination)}, 1 + address->consumed};
}

void encode_packet_header(std::vector<std::byte>& out, bool connected, const destination& peer, std::uint16_t length)
{
    if (!connected)
    {
        encode_destination(out, peer, packet_address_codes);
    }
    out.push_back(static_cast<std::byte>(length >> 8));
    out.push_back(static_cast<std::byte>(length));
}

std::expected<packet_header, decode_error> decode_packet_header(std::span<const std::byte> in, bool connected)
{
    packet_header header;
    if (!connected)
    {
        auto address = decode_destination(in, packet_address_codes);
        if (!address)
        {
            return std::unexpected(address.error());
        }
        header.peer = std::move(address->destination);
        header.consumed = address->consumed;
    }
    if (in.size() < header.consumed + 2)
    {
        return std::unexpected(decode_error::need_more);
    }
    header.length = static_cast<std::uint16_t>(
        std::to_integer<unsigned>(in[header.consumed]) << 8 | std::to_integer<unsigned>(in[header.consumed + 1])
    );
    header.consumed += 2;
    return header;
}
} // namespace tau::proxy::anytls::uot
