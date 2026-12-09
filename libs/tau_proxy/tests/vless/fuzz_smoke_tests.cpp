// A deterministic sweep over the parsers that fuzz/vless_fuzzer.cpp covers (the same calls), on random and mutated
// inputs, so they are exercised under the sanitizers even without a fuzzing toolchain. Keep the two in step.

#include "support.hpp"

#include <algorithm>
#include <random>

#include <doctest/doctest.h>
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

int fuzz_one_input(const std::uint8_t* data, std::size_t size)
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

TEST_CASE("vless fuzz entry: random and mutated inputs")
{
    std::mt19937 random(12345);
    const std::vector<std::vector<std::byte>> seeds = {
        tau::proxy::testing::from_hex(
            "00 66ad4540b58c4ad29926ea63445a9b57 12 0a10 78746c732d727072782d766973696f6e 01 "
            "01bb 02 0b 6578616d706c652e636f6d"
        ),
        tau::proxy::testing::from_hex("0014 0000 01 01 02 0035 01 08080808 0102030405060708 0003 616263"),
        tau::proxy::testing::from_hex("66ad4540b58c4ad29926ea63445a9b57 00 0003 0002 616263 0000 01 0001 0000 78"),
        tau::proxy::testing::from_hex("16030100c8 010000c4 0303"),
        tau::proxy::testing::from_hex(
            "160303007a 0200007603030000000000000000000000000000000000000000000000000000000000000"
            "00020 0000000000000000000000000000000000000000000000000000000000000000 1301 00 "
            "002e 002b00020304 00330024001d0020 "
            "0000000000000000000000000000000000000000000000000000000000000000 140303000101"
        ),
    };
    std::vector<std::uint8_t> input;
    int failures = 0;
    for (int i = 0; i < 20000; ++i)
    {
        input.clear();
        const auto& seed = seeds[static_cast<std::size_t>(i) % seeds.size()];
        input.push_back(static_cast<std::uint8_t>(random()));
        if (i % 2 == 0)
        {
            for (const auto b : seed)
            {
                input.push_back(std::to_integer<std::uint8_t>(b));
            }
            for (int flips = static_cast<int>(random() % 4); flips >= 0 && input.size() > 1; --flips)
            {
                input[1 + random() % (input.size() - 1)] = static_cast<std::uint8_t>(random());
            }
            input.resize(1 + random() % input.size());
        }
        else
        {
            input.resize(1 + random() % 300);
            for (auto& b : input)
            {
                b = static_cast<std::uint8_t>(random());
            }
        }
        failures += fuzz_one_input(input.data(), input.size());
    }
    CHECK(failures == 0);
}
