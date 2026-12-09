// The TUN engine over an in-memory link. A second engine plays the kernel: its stack opens connections towards the
// engine under test with tcp_connect(), as a kernel socket would through a TUN device.
#include <algorithm>
#include <atomic>
#include <functional>
#include <mutex>
#include <set>
#include <thread>

#include <doctest/doctest.h>
#include <edge/core/tun/tun_inbound.hpp>
#include <edge/core/tun/tun_workers.hpp>
#include <edge/tests/tun_test_support.hpp>
#include <tau/tun/packet.hpp>

using namespace tun_test;
using tau::edge::tun::memory_link;
using tau::edge::tun::memory_packet_io;
using tau::edge::tun::tcp_stream;
using tau::edge::tun::tun_inbound;
using tau::edge::tun::tun_inbound_options;

namespace
{
const auto client_address = "10.0.0.2";
const auto server_address = "1.2.3.4";

tau::tun::stack_config engine_config()
{
    auto config = tau::edge::tun::default_stack_config();
    config.seed = 1;
    return config;
}

tau::tun::stack_config kernel_config()
{
    tau::tun::stack_config config;
    config.mtu = 9000;
    config.seed = 2;
    config.tcp.receive_buffer = 1024 * 1024;
    config.tcp.send_buffer = 1024 * 1024;
    return config;
}

struct setup
{
    tau::tun::stack_config config = engine_config();
    tun_inbound_options options{};
    std::uint16_t mtu = 9000;
    std::size_t link_capacity = 8192;
};

using body_type = std::function<pace::task<void>(tun_inbound& engine, tun_inbound& kernel)>;

/// Runs `body` with the engine under test (handler `handler`) and a kernel-side engine joined by a memory link.
void with_engines(test_handler& handler, const setup& s, body_type body)
{
    pace::run(
        [&](pace::io_context& io) -> pace::task<void>
        {
            memory_link link(io, s.mtu, s.link_capacity);
            tun_inbound engine(link.first(), "tun-in", s.config, handler, s.options);
            refusing_handler refuse;
            tun_inbound kernel(link.second(), "kernel", kernel_config(), refuse);
            co_await pace::with_task_group(
                [&](pace::task_group& group) -> pace::task<void>
                {
                    (void)group.spawn(engine.run());
                    (void)group.spawn(kernel.run());
                    while (!engine.running() || !kernel.running())
                    {
                        co_await pace::yield();
                    }
                    co_await pace::with_deadline(pace::deadline::after(60s), body(engine, kernel));
                    engine.stop();
                    kernel.stop();
                }
            );
            CHECK(refuse.calls == 0);
        }
    );
}

pace::task<std::unique_ptr<tcp_stream>> open(tun_inbound& kernel, std::uint16_t client_port, std::uint16_t port)
{
    co_return co_await kernel.connect(ep(client_address, client_port), ep(server_address, port));
}

pace::task<std::vector<std::byte>> read_to_end(tau::edge::stream& stream)
{
    std::vector<std::byte> all;
    std::vector<std::byte> buffer(64 * 1024);
    while (const auto count = co_await stream.read_some(buffer))
    {
        all.insert(all.end(), buffer.begin(), buffer.begin() + static_cast<std::ptrdiff_t>(count));
    }
    co_return all;
}

/// Polls `condition` on the context (the engines need turns to make progress).
pace::task<void> until(std::function<bool()> condition)
{
    while (!condition())
    {
        co_await pace::sleep_for(1ms);
    }
}

std::error_code read_error(std::exception_ptr error)
{
    try
    {
        std::rethrow_exception(error);
    }
    catch (const std::system_error& e)
    {
        return e.code();
    }
    catch (...)
    {
        return std::make_error_code(std::errc::io_error);
    }
}

} // namespace

TEST_CASE("tun engine: echo through a handler, with the session described")
{
    test_handler handler;
    with_engines(
        handler,
        {},
        [&](tun_inbound& engine, tun_inbound& kernel) -> pace::task<void>
        {
            auto client = co_await open(kernel, 40001, port::echo);
            co_await client->write_all(bytes("hello, tun"));
            std::array<std::byte, 10> reply{};
            co_await pace::read_exact(*client, reply);
            CHECK(text(reply) == "hello, tun");
            co_await client->shutdown_write();
            const auto rest = co_await read_to_end(*client);
            CHECK(rest.empty());
            co_await until([&] { return handler.streams_finished == 1; });

            REQUIRE(handler.sessions.size() == 1);
            const auto& meta = handler.sessions.front();
            CHECK(meta.id != 0);
            CHECK(meta.inbound_tag == "tun-in");
            CHECK(meta.transport == tau::edge::network::tcp);
            CHECK(meta.source == tau::edge::target{client_address, 40001});
            CHECK(meta.destination == tau::edge::target{server_address, port::echo});
            CHECK(meta.user.empty());
            CHECK(handler.seen_context == &engine.context());
            CHECK(engine.statistics().tcp_sessions == 1);
        }
    );
}

TEST_CASE("tun engine: IPv6 connections")
{
    test_handler handler;
    with_engines(
        handler,
        {},
        [&](tun_inbound&, tun_inbound& kernel) -> pace::task<void>
        {
            auto client = co_await kernel.connect(ep("fd00::2", 40001), ep("2001:db8::80", port::echo));
            bool ok = false;
            co_await echo_transfer(*client, 1 << 20, 32 * 1024, ok);
            CHECK(ok);
            REQUIRE(handler.sessions.size() == 1);
            CHECK(handler.sessions[0].source == tau::edge::target{"fd00::2", 40001});
            CHECK(handler.sessions[0].destination == tau::edge::target{"2001:db8::80", port::echo});
        }
    );
}

TEST_CASE("tun engine: multi-megabyte transfers in both directions keep every byte")
{
    constexpr std::uint64_t total = 24ull << 20;
    test_handler handler;
    setup s;
    SUBCASE("default buffers")
    {
    }
    SUBCASE("small stack buffers: writes wait for the window")
    {
        s.config.tcp.send_buffer = 64 * 1024;
        s.config.tcp.receive_buffer = 64 * 1024;
    }
    SUBCASE("MTU 1500 and a device queue that fills up")
    {
        s.mtu = 1500;
        s.link_capacity = 16;
    }
    with_engines(
        handler,
        s,
        [&](tun_inbound& engine, tun_inbound& kernel) -> pace::task<void>
        {
            // Upload: the client sends, the handler checks the pattern and answers with the count.
            auto up = co_await open(kernel, 40010, port::sink);
            std::vector<std::byte> buffer(256 * 1024);
            for (std::uint64_t sent = 0; sent < total;)
            {
                const auto size = static_cast<std::size_t>(std::min<std::uint64_t>(buffer.size(), total - sent));
                fill_pattern(std::span(buffer).first(size), sent);
                co_await up->write_all(std::span(buffer).first(size));
                sent += size;
            }
            co_await up->shutdown_write();
            const auto count = co_await read_to_end(*up);
            REQUIRE(count.size() == 8);
            CHECK(get_u64(std::span<const std::byte, 8>(count.data(), 8)) == total);
            CHECK(handler.sink_bytes == total);
            CHECK(handler.sink_pattern_ok);

            // Download: the handler sends, the client checks, reading slowly at first so the handler's writes
            // wait on the window.
            auto down = co_await open(kernel, 40011, port::source);
            std::array<std::byte, 8> request{};
            put_u64(request, total);
            co_await down->write_all(request);
            std::uint64_t received = 0;
            bool pattern_ok = true;
            while (const auto n = co_await down->read_some(buffer))
            {
                pattern_ok = pattern_ok && matches_pattern(std::span(buffer).first(n), received);
                received += n;
                if (received < (1u << 20))
                {
                    co_await pace::sleep_for(1ms);
                }
            }
            CHECK(received == total);
            CHECK(pattern_ok);
            co_await down->shutdown_write();

            // Both directions at once.
            auto both = co_await open(kernel, 40012, port::echo);
            bool echo_ok = false;
            co_await echo_transfer(*both, 8 << 20, 100'000, echo_ok);
            CHECK(echo_ok);

            const auto& stats = engine.statistics();
            CHECK(stats.packets_written > stats.write_batches); // output leaves in batches
            if (s.link_capacity < 100)
            {
                CHECK(stats.write_blocked > 0);
            }
        }
    );
}

TEST_CASE("tun engine: half-close in both directions")
{
    test_handler handler;
    with_engines(
        handler,
        {},
        [&](tun_inbound&, tun_inbound& kernel) -> pace::task<void>
        {
            // The client finishes first: the handler still answers after reading EOF.
            auto first = co_await open(kernel, 40020, port::echo);
            co_await first->write_all(bytes("request"));
            co_await first->shutdown_write();
            const auto reply = co_await read_to_end(*first);
            CHECK(text(reply) == "request");

            // The handler finishes first: the client still sends after reading EOF, and the handler reads it.
            auto second = co_await open(kernel, 40021, port::source);
            std::array<std::byte, 8> request{};
            put_u64(request, 5000);
            co_await second->write_all(request);
            const auto data = co_await read_to_end(*second);
            CHECK(data.size() == 5000);
            const std::vector<std::byte> trailing(3000, std::byte{1});
            co_await second->write_all(trailing);
            co_await second->shutdown_write();
            co_await until([&] { return handler.streams_finished == 2; });
            CHECK(handler.source_trailing_bytes == 3000);
        }
    );
}

TEST_CASE("tun engine: resets reach the other side")
{
    test_handler handler;
    with_engines(
        handler,
        {},
        [&](tun_inbound&, tun_inbound& kernel) -> pace::task<void>
        {
            // The client closes with unread data: RST, and the handler's pending read fails.
            auto client = co_await open(kernel, 40030, port::hold);
            std::array<std::byte, 1> one{};
            const auto first_read = co_await client->read_some(one);
            CHECK(first_read == 1);
            co_await until([&] { return handler.streams_holding == 1; });
            client->close();
            co_await until([&] { return !handler.stream_errors.empty(); });
            CHECK(handler.stream_errors.front() == std::errc::connection_reset);

            // The handler fails: the client sees a reset rather than a clean end.
            auto failing = co_await open(kernel, 40031, port::fail);
            co_await failing->write_all(bytes("x"));
            std::exception_ptr error;
            try
            {
                (void)co_await read_to_end(*failing);
            }
            catch (...)
            {
                error = std::current_exception();
            }
            REQUIRE(error);
            CHECK(read_error(error) == std::errc::connection_reset);
        }
    );
}

TEST_CASE("tun engine: many concurrent connections")
{
    constexpr int connections = 200;
    test_handler handler;
    with_engines(
        handler,
        {},
        [&](tun_inbound& engine, tun_inbound& kernel) -> pace::task<void>
        {
            int good = 0;
            co_await pace::with_task_group(
                [&](pace::task_group& group) -> pace::task<void>
                {
                    for (int i = 0; i < connections; ++i)
                    {
                        (void)group.spawn(
                            [&, i]() -> pace::task<void>
                            {
                                auto client = co_await open(kernel, static_cast<std::uint16_t>(41000 + i), port::echo);
                                bool ok = false;
                                co_await echo_transfer(*client, 48 * 1024 + static_cast<std::uint64_t>(i), 8192, ok);
                                good += ok ? 1 : 0;
                            }
                        );
                    }
                    co_return;
                }
            );
            CHECK(good == connections);
            co_await until([&] { return handler.streams_finished == connections; });
            std::set<std::uint64_t> ids;
            for (const auto& meta : handler.sessions)
            {
                ids.insert(meta.id);
            }
            CHECK(ids.size() == static_cast<std::size_t>(connections));
            CHECK(engine.statistics().tcp_sessions == static_cast<std::uint64_t>(connections));
        }
    );
}

TEST_CASE("tun engine: stopping fails open streams with operation_canceled and resets the clients")
{
    constexpr int connections = 20;
    test_handler handler;
    handler.hold_bytes = 1000;
    with_engines(
        handler,
        {},
        [&](tun_inbound& engine, tun_inbound& kernel) -> pace::task<void>
        {
            std::vector<std::unique_ptr<tcp_stream>> clients;
            for (int i = 0; i < connections; ++i)
            {
                clients.push_back(co_await open(kernel, static_cast<std::uint16_t>(42000 + i), port::hold));
            }
            co_await until([&] { return handler.streams_holding == connections; });
            engine.stop();
            co_await until([&] { return handler.stream_errors.size() == connections; });
            CHECK(
                std::ranges::all_of(
                    handler.stream_errors,
                    [](std::error_code e) { return e == std::errc::operation_canceled; }
                )
            );
            CHECK(!engine.running());
            int reset = 0;
            for (auto& client : clients)
            {
                std::exception_ptr error;
                try
                {
                    (void)co_await read_to_end(*client); // the 1000 held bytes, then the RST
                }
                catch (...)
                {
                    error = std::current_exception();
                }
                reset += error && read_error(error) == std::errc::connection_reset ? 1 : 0;
            }
            CHECK(reset == connections);
        }
    );
}

TEST_CASE("tun engine: deferred accept lets the handler refuse with an ICMP error")
{
    test_handler handler;
    setup s;
    s.options.defer_tcp_accept = true;
    with_engines(
        handler,
        s,
        [&](tun_inbound&, tun_inbound& kernel) -> pace::task<void>
        {
            std::exception_ptr error;
            try
            {
                (void)co_await open(kernel, 40040, port::refuse);
            }
            catch (...)
            {
                error = std::current_exception();
            }
            REQUIRE(error);
            CHECK(read_error(error) == std::errc::host_unreachable);

            // Accepted implicitly by the handler's first read.
            auto client = co_await open(kernel, 40041, port::echo);
            co_await client->write_all(bytes("deferred"));
            co_await client->shutdown_write();
            const auto echoed = co_await read_to_end(*client);
            CHECK(text(echoed) == "deferred");
        }
    );
}

namespace
{
struct packet_collector final : tau::edge::tun::packet_sink
{
    std::vector<std::vector<std::byte>> packets;

    void on_packet(std::span<const std::byte> packet) override
    {
        packets.emplace_back(packet.begin(), packet.end());
    }
};

struct udp_packet
{
    tau::tun::endpoint source;
    tau::tun::endpoint destination;
    std::vector<std::byte> payload;
};

/// The next UDP packet the engine wrote (other packets are skipped).
pace::task<udp_packet> next_udp(memory_packet_io& io, packet_collector& collector)
{
    for (;;)
    {
        while (collector.packets.empty())
        {
            co_await io.wait_readable();
            (void)io.read_batch(collector, 64);
        }
        const auto packet = std::move(collector.packets.front());
        collector.packets.erase(collector.packets.begin());
        const auto ip = tau::tun::parse_ip(packet);
        if (!ip || ip->protocol != tau::tun::ip_protocol::udp)
        {
            continue;
        }
        const auto udp = tau::tun::parse_udp(*ip);
        REQUIRE(udp);
        co_return udp_packet{
            {ip->source, udp->source_port},
            {ip->destination, udp->destination_port},
            {udp->payload.begin(), udp->payload.end()},
        };
    }
}

void send_udp(memory_packet_io& io, const tau::tun::endpoint& from, const tau::tun::endpoint& to, std::string_view data)
{
    std::vector<std::byte> packet;
    tau::tun::build_udp(packet, from, to, bytes(data));
    const std::span<const std::byte> views[] = {packet};
    REQUIRE(io.write_batch(views) == 1);
}
} // namespace

TEST_CASE("tun engine: UDP round trip, one session per client endpoint, idle close")
{
    test_handler handler;
    auto config = engine_config();
    config.udp.idle_timeout = 300ms;
    config.udp.dns_idle_timeout = 300ms;
    pace::run(
        [&](pace::io_context& io) -> pace::task<void>
        {
            memory_link link(io);
            tun_inbound engine(link.first(), "tun-in", config, handler);
            auto& device = link.second();
            packet_collector collector;
            co_await pace::with_task_group(
                [&](pace::task_group& group) -> pace::task<void>
                {
                    (void)group.spawn(engine.run());
                    while (!engine.running())
                    {
                        co_await pace::yield();
                    }
                    const auto client = ep("10.0.0.2", 5000);
                    send_udp(device, client, ep("8.8.8.8", 53), "query one");
                    auto reply = co_await next_udp(device, collector);
                    CHECK(reply.source == ep("8.8.8.8", 53));
                    CHECK(reply.destination == client);
                    CHECK(text(reply.payload) == "query one");

                    // Another destination from the same endpoint: the same session (full cone).
                    send_udp(device, client, ep("9.9.9.9", 443), "second peer");
                    reply = co_await next_udp(device, collector);
                    CHECK(reply.source == ep("9.9.9.9", 443));
                    CHECK(text(reply.payload) == "second peer");
                    REQUIRE(handler.sessions.size() == 1);
                    CHECK(handler.sessions[0].transport == tau::edge::network::udp);
                    CHECK(handler.sessions[0].source == tau::edge::target{"10.0.0.2", 5000});
                    CHECK(handler.sessions[0].destination == tau::edge::target{"8.8.8.8", 53});

                    // IPv6, and a datagram close to the MTU.
                    const std::string large(8000, 'L');
                    send_udp(device, ep("fd00::2", 6000), ep("2001:db8::53", 53), large);
                    reply = co_await next_udp(device, collector);
                    CHECK(reply.source == ep("2001:db8::53", 53));
                    CHECK(reply.destination == ep("fd00::2", 6000));
                    CHECK(text(reply.payload) == large);
                    CHECK(handler.sessions.size() == 2);

                    // Idle: the stack ends the sessions and the handlers' receive() fails with operation_canceled.
                    co_await until([&] { return handler.datagram_errors.size() == 2; });
                    CHECK(
                        std::ranges::all_of(
                            handler.datagram_errors,
                            [](std::error_code e) { return e == std::errc::operation_canceled; }
                        )
                    );

                    // The next datagram starts a new session.
                    send_udp(device, client, ep("8.8.8.8", 53), "again");
                    reply = co_await next_udp(device, collector);
                    CHECK(text(reply.payload) == "again");
                    REQUIRE(handler.sessions.size() == 3);
                    CHECK(handler.sessions[2].id != handler.sessions[0].id);
                    CHECK(engine.statistics().udp_sessions == 3);
                    engine.stop();
                }
            );
            // The session open at stop() ended too.
            CHECK(handler.datagram_errors.size() == 3);
        }
    );
}

namespace
{
/// Echo for handlers running on several threads.
class threaded_echo_handler final : public tau::edge::session_handler
{
public:
    std::atomic<int> finished{0};
    std::mutex mutex;
    std::set<std::thread::id> threads;

    pace::task<void> handle_stream(tau::edge::session_meta, std::unique_ptr<tau::edge::stream> client) override
    {
        {
            std::lock_guard lock(mutex);
            threads.insert(std::this_thread::get_id());
        }
        std::vector<std::byte> buffer(64 * 1024);
        while (const auto count = co_await client->read_some(buffer))
        {
            co_await client->write_all(std::span(buffer).first(count));
        }
        co_await client->shutdown_write();
        ++finished;
    }

    pace::task<void> handle_datagram(tau::edge::session_meta, std::unique_ptr<tau::edge::datagram_session>) override
    {
        co_return;
    }
};

pace::task<void> echo_through(
    tun_inbound& kernel,
    tun_inbound& engine,
    std::uint16_t client_port,
    std::atomic<int>& good
)
{
    while (!kernel.running() || !engine.running())
    {
        co_await pace::yield();
    }
    auto client = co_await open(kernel, client_port, port::echo);
    bool ok = false;
    co_await echo_transfer(*client, 2 << 20, 32 * 1024, ok);
    good += ok ? 1 : 0;
}

pace::task<void> drive_workers(
    pace::runtime& workers,
    tau::edge::tun::tun_inbound_group& engines,
    std::vector<std::unique_ptr<tun_inbound>>& kernels,
    std::atomic<int>& good,
    std::exception_ptr& failure
)
{
    try
    {
        co_await pace::with_deadline(
            pace::deadline::after(60s),
            pace::with_task_group(
                [&](pace::task_group& group) -> pace::task<void>
                {
                    (void)group.spawn(engines.run());
                    for (std::size_t i = 0; i < kernels.size(); ++i)
                    {
                        (void)group.spawn(pace::on(workers.context(i), kernels[i]->run()));
                    }
                    co_await pace::with_task_group(
                        [&](pace::task_group& clients) -> pace::task<void>
                        {
                            for (std::size_t i = 0; i < kernels.size(); ++i)
                            {
                                for (std::uint16_t c = 0; c < 4; ++c)
                                {
                                    const auto client_port = static_cast<std::uint16_t>(43000 + c);
                                    (void)clients.spawn(
                                        pace::on(
                                            workers.context(i),
                                            echo_through(*kernels[i], engines.engine(i), client_port, good)
                                        )
                                    );
                                }
                            }
                            co_return;
                        }
                    );
                    engines.stop();
                    for (auto& kernel : kernels)
                    {
                        kernel->stop();
                    }
                }
            )
        );
    }
    catch (...)
    {
        failure = std::current_exception();
    }
    workers.stop();
}
} // namespace

TEST_CASE("tun engine group: one engine per worker context")
{
    constexpr std::size_t worker_count = 3;
    pace::runtime workers(worker_count);
    threaded_echo_handler handler;
    refusing_handler refuse;
    tau::edge::tun::tun_inbound_group engines("tun-mq", engine_config(), handler);
    std::vector<std::unique_ptr<memory_link>> links;
    std::vector<std::unique_ptr<tun_inbound>> kernels;
    for (std::size_t i = 0; i < worker_count; ++i)
    {
        links.push_back(std::make_unique<memory_link>(workers.context(i)));
        engines.add(links.back()->first());
        kernels.push_back(std::make_unique<tun_inbound>(links.back()->second(), "kernel", kernel_config(), refuse));
    }
    std::atomic<int> good{0};
    std::exception_ptr failure;
    workers.context(0).spawn(drive_workers(workers, engines, kernels, good, failure));
    workers.run_on_current_thread();
    if (failure)
    {
        FAIL("worker failure: " << read_error(failure).message());
    }
    CHECK(good == static_cast<int>(worker_count * 4));
    CHECK(handler.finished == static_cast<int>(worker_count * 4));
    CHECK(handler.threads.size() == worker_count);
    CHECK(refuse.calls == 0);
}
