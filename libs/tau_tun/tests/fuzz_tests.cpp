#include <doctest/doctest.h>

#include "fuzz_targets.hpp"

#include <cstdlib>
#include <random>

using namespace tau::tun;

namespace
{
// Valid packets of every kind the stack reads, to mutate from.
std::vector<std::vector<std::byte>> seeds()
{
    const endpoint a4{*ip_address::parse("10.0.0.2"), 40000};
    const endpoint b4{*ip_address::parse("93.184.216.34"), 443};
    const endpoint a6{*ip_address::parse("fd00::2"), 40000};
    const endpoint b6{*ip_address::parse("2001:db8::1"), 443};
    std::vector<std::vector<std::byte>> out;
    std::vector<std::byte> payload(1200, std::byte{0x5a});
    for (const auto& [a, b] : {std::pair{a4, b4}, std::pair{a6, b6}})
    {
        tcp_header syn;
        syn.seq = 1000;
        syn.flags = tcp_flag::syn;
        syn.window = 65535;
        syn.mss = 1460;
        syn.window_scale = 7;
        syn.sack_permitted = true;
        syn.timestamps = std::pair{1u, 0u};
        build_tcp(out.emplace_back(), a, b, syn, {});
        tcp_header data;
        data.seq = 1001;
        data.ack = 1;
        data.flags = tcp_flag::ack | tcp_flag::psh;
        data.window = 512;
        data.timestamps = std::pair{2u, 1u};
        data.sack_count = 2;
        data.sack[0] = {5000, 6000};
        data.sack[1] = {7000, 8000};
        build_tcp(out.emplace_back(), a, b, data, payload);
        build_udp(out.emplace_back(), a, b, payload);
        build_icmp(out.emplace_back(), a.address, b.address, a.address.version == ip_version::v4 ? 8 : 128, 0,
                   payload);
        std::vector<std::vector<std::byte>> fragments;
        build_fragments(fragments, a.address, b.address, ip_protocol::udp,
                        std::vector<std::byte>(3000, std::byte{1}), 77, 1280);
        out.insert(out.end(), fragments.begin(), fragments.end());
        // An ICMP error quoting a TCP segment.
        std::vector<std::byte> body(4);
        body.insert(body.end(), out[1].begin(), out[1].begin() + 48);
        build_icmp(out.emplace_back(), b.address, a.address, a.address.version == ip_version::v4 ? 3 : 1, 0, body);
    }
    return out;
}
} // namespace

// The libFuzzer target (fuzz/) explores far more; this keeps a quick, deterministic sweep in every test run.
// TAU_TUN_FUZZ_ITERATIONS raises the count.
TEST_CASE("mutated packets never crash the parsers, the GSO code or the stack")
{
    const auto base = seeds();
    std::mt19937_64 random(99);
    const char* env = std::getenv("TAU_TUN_FUZZ_ITERATIONS");
    const std::size_t iterations = env ? std::strtoull(env, nullptr, 10) : 30'000;
    std::vector<std::byte> input;
    for (std::size_t i = 0; i < iterations; ++i)
    {
        const auto& seed = base[random() % base.size()];
        input.assign(1, static_cast<std::byte>(random()));
        if (std::to_integer<unsigned>(input[0]) % 4 == 3)
        {
            // A virtio_net_hdr in front: random, or a plausible TCP GSO header.
            for (int b = 0; b < 10; ++b)
            {
                input.push_back(static_cast<std::byte>(random()));
            }
            if (random() % 2)
            {
                input[2] = static_cast<std::byte>(random() % 2 ? 1 : 4); // gso_type TCPv4/TCPv6
            }
        }
        input.insert(input.end(), seed.begin(), seed.end());
        // Mutations: flipped bytes, truncation, extension, spliced bytes from another seed.
        const auto flips = random() % 8;
        for (std::size_t f = 0; f < flips && input.size() > 1; ++f)
        {
            input[1 + random() % (input.size() - 1)] = static_cast<std::byte>(random());
        }
        switch (random() % 4)
        {
        case 0:
            input.resize(1 + random() % input.size());
            break;
        case 1:
            input.resize(input.size() + random() % 64, static_cast<std::byte>(random()));
            break;
        case 2: {
            const auto& other = base[random() % base.size()];
            const auto at = random() % input.size();
            const auto from = random() % other.size();
            const auto count = std::min<std::size_t>(other.size() - from, random() % 64);
            input.insert(input.begin() + static_cast<std::ptrdiff_t>(at), other.begin() + static_cast<std::ptrdiff_t>(from),
                         other.begin() + static_cast<std::ptrdiff_t>(from + count));
            break;
        }
        default:
            break;
        }
        fuzz::one_input(input);
    }
    CHECK(true);
}
