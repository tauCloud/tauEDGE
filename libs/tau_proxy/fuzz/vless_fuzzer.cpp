// libFuzzer entry for the VLESS family's parsers that face the Internet: VLESS request/response headers, addons and
// UDP packets, Mux.Cool/XUDP frames, XTLS Vision unpadding and TLS filtering, and REALITY's ClientHello
// reassembly, session id opening and the borrowed site's first flight. Link with tau_proxy (and PACE); the first
// input byte picks the parser.

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include <tau/proxy/reality/detail/flight.hpp>
#include <tau/proxy/reality/reality.hpp>
#include <tau/proxy/vless/mux.hpp>
#include <tau/proxy/vless/protocol.hpp>
#include <tau/proxy/vless/vision.hpp>

namespace
{
namespace vless = tau::proxy::vless;
namespace reality = tau::proxy::reality;

void vless_headers(std::span<const std::byte> in)
{
    (void)vless::decode_request(in);
    (void)vless::decode_response(in);
    (void)vless::decode_addons(in);
    while (!in.empty())
    {
        const auto packet = vless::decode_packet(in);
        if (!packet)
        {
            break;
        }
        in = in.subspan(packet->consumed);
    }
}

void mux_frames(std::span<const std::byte> in)
{
    std::vector<std::byte> out;
    while (!in.empty())
    {
        const auto frame = vless::mux::decode_frame(in);
        if (!frame)
        {
            break;
        }
        // Round trip: what decodes must encode again.
        out.clear();
        vless::mux::encode_frame(out, frame->metadata, frame->payload);
        in = in.subspan(frame->consumed);
    }
}

void vision(std::span<const std::byte> in)
{
    std::array<std::byte, 16> id{};
    if (in.size() >= 16)
    {
        std::copy_n(in.begin(), 16, id.begin());
    }
    vless::vision::unpadder unpadder(id);
    vless::vision::traffic_state state;
    std::vector<std::byte> out;
    // Feed in uneven pieces, as records and reads split the stream.
    std::size_t step = 1;
    while (!in.empty())
    {
        const auto piece = in.first((std::min)(step, in.size()));
        unpadder.feed(piece, out);
        state.filter(piece);
        (void)vless::vision::is_complete_record(piece);
        in = in.subspan(piece.size());
        step = step * 3 + 1;
    }
}

void reality_parsers(std::span<const std::byte> in)
{
    std::vector<std::byte> message;
    std::size_t end = 0;
    if (reality::detail::reassemble_hello(in, message, end) == reality::detail::hello_status::complete)
    {
        std::array<std::byte, 32> key{};
        (void)reality::open_session_id(key, message);
    }
    reality::detail::mirror mirror;
    (void)reality::detail::parse_site_flight(in, mirror);
    reality::detail::mirror hello;
    (void)reality::detail::parse_server_hello(in, hello);
    (void)reality::verify_certificate(in, std::array<std::byte, 32>{});
}
} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
    if (size == 0)
    {
        return 0;
    }
    const auto in = std::as_bytes(std::span(data + 1, size - 1));
    switch (data[0] % 4)
    {
        case 0:
            vless_headers(in);
            break;
        case 1:
            mux_frames(in);
            break;
        case 2:
            vision(in);
            break;
        default:
            reality_parsers(in);
            break;
    }
    return 0;
}
