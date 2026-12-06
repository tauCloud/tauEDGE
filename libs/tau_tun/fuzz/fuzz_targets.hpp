#pragma once

// Shared by the libFuzzer entry (packet_fuzzer.cpp) and the randomized test (tests/fuzz_tests.cpp).
#include "gso.hpp"

#include <tau/tun/packet.hpp>
#include <tau/tun/stack.hpp>

#include <chrono>
#include <cstring>
#include <span>
#include <vector>

namespace tau::tun::fuzz
{
inline stack make_stack()
{
    stack_config config;
    config.seed = 1;
    config.mtu = 1500;
    config.tcp.auto_accept = true;
    config.max_reassembly_bytes = 256 * 1024;
    config.udp.max_sessions = 64;
    config.tcp.max_connections = 256;
    return stack(config);
}

/// Rewrite the IPv4 header checksum and the TCP/UDP/ICMP checksum of a packet in place, so that random
/// contents get past checksum verification and reach the protocol logic. Packets too short to repair stay as
/// they are.
inline void repair_checksums(std::vector<std::byte>& packet)
{
    const auto put16 = [&](std::size_t at, std::uint16_t value) {
        packet[at] = static_cast<std::byte>(value >> 8);
        packet[at + 1] = static_cast<std::byte>(value);
    };
    if (packet.size() < 20)
    {
        return;
    }
    const unsigned version = std::to_integer<unsigned>(packet[0]) >> 4;
    std::size_t header = 0;
    std::size_t end = 0;
    std::uint8_t protocol = 0;
    ip_address source;
    ip_address destination;
    if (version == 4)
    {
        header = (std::to_integer<std::size_t>(packet[0]) & 0x0f) * 4;
        end = static_cast<std::size_t>(std::to_integer<unsigned>(packet[2]) << 8 | std::to_integer<unsigned>(packet[3]));
        if (header < 20 || header > packet.size() || end < header || end > packet.size())
        {
            return;
        }
        put16(10, 0);
        put16(10, checksum_fold(checksum_partial(std::span(packet).first(header))));
        if ((std::to_integer<unsigned>(packet[6]) & 0x3f) != 0 || packet[7] != std::byte{0})
        {
            return; // a fragment: its transport checksum covers the reassembled datagram
        }
        protocol = std::to_integer<std::uint8_t>(packet[9]);
        source.version = destination.version = ip_version::v4;
        std::memcpy(source.bytes.data(), packet.data() + 12, 4);
        std::memcpy(destination.bytes.data(), packet.data() + 16, 4);
    }
    else if (version == 6 && packet.size() >= 40)
    {
        header = 40;
        end = 40 + static_cast<std::size_t>(std::to_integer<unsigned>(packet[4]) << 8 | std::to_integer<unsigned>(packet[5]));
        if (end > packet.size())
        {
            return;
        }
        protocol = std::to_integer<std::uint8_t>(packet[6]);
        source.version = destination.version = ip_version::v6;
        std::memcpy(source.bytes.data(), packet.data() + 8, 16);
        std::memcpy(destination.bytes.data(), packet.data() + 24, 16);
    }
    else
    {
        return;
    }
    std::size_t field = 0;
    if (protocol == ip_protocol::tcp)
    {
        field = 16;
    }
    else if (protocol == ip_protocol::udp)
    {
        field = 6;
    }
    else if (protocol == ip_protocol::icmp || protocol == ip_protocol::icmpv6)
    {
        field = 2;
    }
    else
    {
        return;
    }
    if (end < header + field + 2)
    {
        return;
    }
    const auto segment = std::span(packet).subspan(header, end - header);
    put16(header + field, 0);
    const bool pseudo = protocol != ip_protocol::icmp;
    const std::uint32_t sum =
        pseudo ? pseudo_header_sum(source, destination, protocol, static_cast<std::uint32_t>(segment.size())) : 0;
    put16(header + field, checksum_fold(checksum_partial(segment, sum)));
}

/// Everything a hostile device could make the library read. The first byte picks how the rest is used.
inline void one_input(std::span<const std::byte> input)
{
    static stack net = make_stack();
    static time_point now{};
    if (input.empty())
    {
        return;
    }
    const auto mode = std::to_integer<unsigned>(input[0]) % 4;
    const auto body = input.subspan(1);
    now += std::chrono::milliseconds(1 + std::to_integer<unsigned>(input[0]) / 4);

    switch (mode)
    {
    case 0: // the parsers
        if (auto ip = parse_ip(body))
        {
            (void)parse_tcp(*ip);
            (void)parse_udp(*ip);
            (void)parse_icmp(*ip);
        }
        (void)flow_shard(body, 7);
        break;
    case 1: // the stack, which keeps state between inputs; mode 2 first makes the checksums right
    case 2: {
        std::vector<std::byte> packet(body.begin(), body.end());
        if (mode == 2)
        {
            repair_checksums(packet);
        }
        net.input(packet, now);
        net.advance(now);
        while (auto packet = net.pop_output())
        {
            net.recycle(std::move(*packet));
        }
        while (auto event = net.pop_event())
        {
            if (event->type == stack_event::kind::tcp_readable)
            {
                std::byte sink[4096];
                while (net.tcp_receive(event->connection, sink, now) > 0)
                {
                }
            }
            if (event->type == stack_event::kind::udp_datagram)
            {
                (void)net.udp_send(event->destination, event->source, event->payload, now);
            }
        }
        break;
    }
    case 3: // a packet read from a Linux TUN device with a virtio_net_hdr
        if (body.size() >= detail::vnet_header::size)
        {
            const auto header = detail::vnet_header::decode(body);
            std::vector<std::byte> packet(body.begin() + detail::vnet_header::size, body.end());
            if ((header.gso_type & ~detail::vnet_header::gso_ecn) == detail::vnet_header::gso_none)
            {
                (void)detail::complete_checksum(header, packet);
            }
            else
            {
                std::vector<std::vector<std::byte>> segments;
                (void)detail::gso_split(header, packet, segments);
                for (const auto& segment : segments)
                {
                    net.input(segment, now);
                }
            }
        }
        break;
    }
}
} // namespace tau::tun::fuzz
