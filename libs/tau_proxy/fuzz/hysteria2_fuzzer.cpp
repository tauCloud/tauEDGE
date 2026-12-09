// libFuzzer entry for the Hysteria 2 parsers that face the network: TCP requests and responses, UDP messages and
// their reassembly (a defragmenter keeps its state across inputs, like a session), Salamander deobfuscation,
// addresses and the authentication header values. The first byte picks the parser.
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

#include <tau/proxy/hysteria2/protocol.hpp>
#include <tau/proxy/hysteria2/salamander.hpp>

namespace hy2 = tau::proxy::hysteria2;

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    if (size == 0)
    {
        return 0;
    }
    const auto input = std::as_bytes(std::span(data + 1, size - 1));
    const std::string_view text(reinterpret_cast<const char*>(data + 1), size - 1);
    static hy2::defragmenter defrag;
    static const hy2::obfuscator salamander("fuzzing-password");
    switch (data[0] % 6)
    {
        case 0:
            (void)hy2::parse_tcp_request(input);
            break;
        case 1:
            (void)hy2::parse_tcp_response(input);
            break;
        case 2:
            if (const auto message = hy2::parse_udp_message(input))
            {
                (void)hy2::parse_address(message->address);
                (void)defrag.feed(*message);
            }
            break;
        case 3:
        {
            std::vector<std::byte> datagram(input.begin(), input.end());
            if (salamander.decode(datagram))
            {
                (void)hy2::parse_udp_message(datagram);
            }
            break;
        }
        case 4:
            (void)hy2::parse_address(text);
            (void)hy2::parse_cc_rx(text);
            (void)hy2::parse_bool(text);
            break;
        default:
            (void)hy2::detail::get_varint(input);
            break;
    }
    return 0;
}
