// libFuzzer entry for the AnyTLS parsers that face the network: the authentication request, frame headers, the
// settings lines, the padding scheme a server pushes, and the UDP-over-TCP request and packet headers. The first byte
// selects the parser; the rest is its input. A walk over the input as a frame sequence covers the session layer's
// framing.
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

#include <tau/proxy/anytls/padding.hpp>
#include <tau/proxy/anytls/protocol.hpp>
#include <tau/proxy/anytls/uot.hpp>

namespace
{
void walk_frames(std::span<const std::byte> input)
{
    if (const auto auth = tau::proxy::anytls::decode_auth_request(input))
    {
        input = input.subspan(auth->consumed);
    }
    while (const auto header = tau::proxy::anytls::decode_frame_header(input))
    {
        input = input.subspan(tau::proxy::anytls::frame_header_size);
        const auto length = std::min<std::size_t>(header->length, input.size());
        const auto data = input.first(length);
        if (header->command == static_cast<std::uint8_t>(tau::proxy::anytls::command::settings)
            || header->command == static_cast<std::uint8_t>(tau::proxy::anytls::command::server_settings))
        {
            (void)tau::proxy::anytls::parse_settings(data);
        }
        else if (header->command == static_cast<std::uint8_t>(tau::proxy::anytls::command::psh))
        {
            (void)tau::proxy::decode_destination(data, tau::proxy::socks_address_codes);
        }
        input = input.subspan(length);
    }
}
} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    if (size == 0)
    {
        return 0;
    }
    const auto input = std::as_bytes(std::span(data + 1, size - 1));
    switch (data[0] % 6)
    {
        case 0:
            walk_frames(input);
            break;
        case 1:
            (void)tau::proxy::anytls::decode_auth_request(input);
            break;
        case 2:
            (void)tau::proxy::anytls::parse_settings(input);
            break;
        case 3:
        {
            const std::string_view text(reinterpret_cast<const char*>(input.data()), input.size());
            if (const auto scheme = tau::proxy::anytls::padding_scheme::parse(text))
            {
                for (std::uint32_t packet = 0; packet < 4; ++packet)
                {
                    (void)scheme->record_sizes(packet);
                }
                (void)scheme->handshake_padding();
            }
            break;
        }
        case 4:
            (void)tau::proxy::anytls::uot::decode_request(input);
            break;
        default:
            (void)tau::proxy::anytls::uot::decode_packet_header(input, false);
            (void)tau::proxy::anytls::uot::decode_packet_header(input, true);
            break;
    }
    return 0;
}
