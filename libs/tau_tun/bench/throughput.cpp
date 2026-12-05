// Stack-to-stack bulk throughput, in process: no device, no simulated delay. Measures the CPU cost of the TCP
// path (segmentation, checksums, buffering, ACK processing) per byte.
//
//   tau_tun_bench [MiB=512] [MTU=1500] [idle connections=0]
//
// Idle connections sit next to the transfer, as on a busy node, to show what timers cost per connection.
#include <tau/tun/stack.hpp>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <vector>

using namespace tau::tun;

int main(int argc, char** argv)
{
    const std::size_t megabytes = argc > 1 ? std::strtoull(argv[1], nullptr, 10) : 512;
    stack_config config;
    config.mtu = argc > 2 ? static_cast<std::uint16_t>(std::strtoul(argv[2], nullptr, 10)) : 1500;
    config.tcp.receive_buffer = 1 << 20;
    config.tcp.send_buffer = 1 << 20;
    config.seed = 1;
    stack a(config);
    config.tcp.auto_accept = true;
    config.seed = 2;
    stack b(config);
    const endpoint client{*ip_address::parse("10.0.0.2"), 40000};
    const endpoint server{*ip_address::parse("10.0.0.1"), 443};

    time_point now{};
    const std::size_t idle = argc > 3 ? std::strtoull(argv[3], nullptr, 10) : 0;
    for (std::size_t i = 0; i < idle; ++i)
    {
        const endpoint from{ip_address::v4(10, 1, static_cast<std::uint8_t>(i >> 8), static_cast<std::uint8_t>(i)),
                            static_cast<std::uint16_t>(30000 + i % 1000)};
        (void)a.tcp_connect(from, server, now);
    }
    for (bool moved = true; moved;) // complete the idle handshakes
    {
        moved = false;
        while (auto p = a.pop_output())
        {
            b.input(*p, now);
            moved = true;
        }
        while (auto p = b.pop_output())
        {
            a.input(*p, now);
            moved = true;
        }
    }
    while (a.pop_event() || b.pop_event())
    {
    }
    const auto id = *a.tcp_connect(client, server, now);
    connection_id peer = 0;
    std::vector<std::byte> chunk(64 * 1024, std::byte{0x42});
    std::vector<std::byte> sink(256 * 1024);
    const std::size_t total = megabytes * 1024 * 1024;
    std::size_t sent = 0;
    std::size_t received = 0;
    std::size_t packets = 0;
    const auto start = std::chrono::steady_clock::now();
    while (received < total)
    {
        now += std::chrono::microseconds(10);
        while (sent < total)
        {
            const auto n = a.tcp_send(id, std::span(chunk).first(std::min(chunk.size(), total - sent)), now);
            if (n == 0)
            {
                break;
            }
            sent += n;
        }
        while (auto p = a.pop_output())
        {
            b.input(*p, now);
            a.recycle(std::move(*p));
            ++packets;
        }
        while (auto e = b.pop_event())
        {
            if (e->type == stack_event::kind::tcp_incoming)
            {
                peer = e->connection;
            }
        }
        if (peer)
        {
            while (const auto n = b.tcp_receive(peer, sink, now))
            {
                received += n;
            }
        }
        while (auto p = b.pop_output())
        {
            a.input(*p, now);
            b.recycle(std::move(*p));
        }
        while (a.pop_event())
        {
        }
        // What an event loop does every turn: find the next wake-up, run what is due.
        (void)a.next_deadline();
        (void)b.next_deadline();
        a.advance(now);
        b.advance(now);
    }
    const double seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
    std::printf("%zu MiB in %.2f s: %.0f MiB/s, %.0f Mbit/s, %zu data packets (%.0f kpps), %zu idle connections\n",
                megabytes, seconds, megabytes / seconds, megabytes * 8.388608 / seconds, packets,
                packets / seconds / 1000, idle);
}
