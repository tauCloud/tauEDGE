// Throughput of the TUN inbound engine, to compare with tau_tun's raw numbers (PLAN §6.2, deps/src/tau_tun/README.md).
//
//   tauedge_tun_bench [MiB=1024] [mtu=1500] [offload=1] [buffer=KiB] [memory]
//
// Device mode (default; root/administrator, and wintun.dll beside the binary on Windows): creates a device with
// 10.94.0.1/24 and routes 10.95.0.0/24 into it. The engine runs on its own thread with an in-process handler:
// port 9000 discards what it reads (upload, kernel -> engine), port 9001 sends MiB and closes (download, engine ->
// kernel). A kernel TCP socket on the main thread drives each direction. Compare with
// `tau_tun_device_bench MiB offload mtu=N`, which runs the bare stack with the same traffic.
//
// Memory mode (`memory`, no privileges): the engine under test and a second engine playing the kernel share one
// thread and an in-memory link, so the figure is both ends' CPU cost; compare with `tau_tun_bench MiB mtu`.
//
// Each direction reports Gbit/s, the engine thread's CPU use, packets per device wakeup and per write batch; the
// download also reports the stack's view of its TCP connection (congestion window, bytes in flight, the peer's
// window, RTT), to tell whether the send buffer, the peer or the congestion window bounds it. buffer=KiB sets the
// stack's TCP send and receive buffers (default_stack_config() otherwise).
#include <pace/net/tcp.hpp>
#include <pace/runtime.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <edge/core/outbound.hpp>
#include <edge/core/tun/tun_inbound.hpp>
#include <tau/tun/device.hpp>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <time.h>
#endif

using namespace std::chrono_literals;
namespace tun = tau::edge::tun;

namespace
{
constexpr std::uint16_t upload_port = 9000;
constexpr std::uint16_t download_port = 9001;

std::uint64_t thread_cpu_ns()
{
#ifdef _WIN32
    FILETIME creation, exit, kernel, user;
    ::GetThreadTimes(::GetCurrentThread(), &creation, &exit, &kernel, &user);
    const auto ticks = [](FILETIME t) { return (std::uint64_t{t.dwHighDateTime} << 32) | t.dwLowDateTime; };
    return (ticks(kernel) + ticks(user)) * 100;
#else
    timespec t{};
    ::clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t);
    return static_cast<std::uint64_t>(t.tv_sec) * 1'000'000'000u + static_cast<std::uint64_t>(t.tv_nsec);
#endif
}

/// What the engine thread has done, published every few milliseconds for the main thread.
struct activity
{
    std::atomic<std::uint64_t> cpu_ns{0};
    std::atomic<std::uint64_t> packets_read{0};
    std::atomic<std::uint64_t> read_wakeups{0};
    std::atomic<std::uint64_t> packets_written{0};
    std::atomic<std::uint64_t> write_batches{0};
    std::atomic<std::uint64_t> write_blocked{0};

    struct snapshot
    {
        std::uint64_t cpu_ns, packets_read, read_wakeups, packets_written, write_batches, write_blocked;
    };

    void publish(const tun::tun_inbound_statistics& stats)
    {
        cpu_ns.store(thread_cpu_ns(), std::memory_order_relaxed);
        packets_read.store(stats.packets_read, std::memory_order_relaxed);
        read_wakeups.store(stats.read_wakeups, std::memory_order_relaxed);
        packets_written.store(stats.packets_written, std::memory_order_relaxed);
        write_batches.store(stats.write_batches, std::memory_order_relaxed);
        write_blocked.store(stats.write_blocked, std::memory_order_relaxed);
    }

    snapshot take() const
    {
        return {
            cpu_ns.load(),
            packets_read.load(),
            read_wakeups.load(),
            packets_written.load(),
            write_batches.load(),
            write_blocked.load()
        };
    }
};

/// The stack's TCP state over a download, sampled from the handler's write loop.
struct tcp_samples
{
    std::uint64_t count = 0;
    std::uint64_t cwnd = 0, in_flight = 0, send_window = 0, send_buffered = 0, srtt_us = 0;
    std::uint32_t in_flight_max = 0, send_window_min = ~std::uint32_t{0};
    std::uint32_t send_buffer = 0;

    void add(const tau::tun::tcp_status& status)
    {
        ++count;
        cwnd += status.cwnd;
        in_flight += status.in_flight;
        send_window += status.send_window;
        send_buffered += status.send_buffered;
        srtt_us += static_cast<std::uint64_t>(status.srtt.count());
        in_flight_max = std::max(in_flight_max, status.in_flight);
        send_window_min = std::min(send_window_min, status.send_window);
    }

    void print() const
    {
        if (!count)
        {
            return;
        }
        std::printf(
            "  download: stack TCP (%llu samples) cwnd avg %llu, in flight avg %llu max %u, send buffered avg %llu "
            "of %u, peer window avg %llu min %u, srtt avg %llu us\n",
            static_cast<unsigned long long>(count),
            static_cast<unsigned long long>(cwnd / count),
            static_cast<unsigned long long>(in_flight / count),
            in_flight_max,
            static_cast<unsigned long long>(send_buffered / count),
            send_buffer,
            static_cast<unsigned long long>(send_window / count),
            send_window_min,
            static_cast<unsigned long long>(srtt_us / count)
        );
    }
};

/// Port 9000 discards, port 9001 sends `total` bytes.
class bench_handler final : public tau::edge::session_handler
{
public:
    explicit bench_handler(std::uint64_t total, tcp_samples* samples = nullptr)
        : total_(total)
        , samples_(samples)
    {
    }

    pace::task<void> handle_stream(tau::edge::session_meta meta, std::unique_ptr<tau::edge::stream> client) override
    {
        std::vector<std::byte> buffer(256 * 1024, std::byte{0x5a});
        if (meta.destination.port == download_port)
        {
            for (std::uint64_t sent = 0; sent < total_;)
            {
                const auto size = static_cast<std::size_t>(std::min<std::uint64_t>(buffer.size(), total_ - sent));
                co_await client->write_all(std::span(buffer).first(size));
                sent += size;
                if (auto* tcp = samples_ ? tun::as_tcp_stream(*client) : nullptr)
                {
                    if (const auto status = tcp->status())
                    {
                        samples_->add(*status);
                    }
                }
            }
            co_await client->shutdown_write();
        }
        while (co_await client->read_some(buffer))
        {
        }
        if (meta.destination.port == upload_port)
        {
            co_await client->shutdown_write();
        }
    }

    pace::task<void> handle_datagram(tau::edge::session_meta, std::unique_ptr<tau::edge::datagram_session>) override
    {
        co_return;
    }

private:
    std::uint64_t total_;
    tcp_samples* samples_;
};

class idle_handler final : public tau::edge::session_handler
{
public:
    pace::task<void> handle_stream(tau::edge::session_meta, std::unique_ptr<tau::edge::stream>) override
    {
        co_return;
    }

    pace::task<void> handle_datagram(tau::edge::session_meta, std::unique_ptr<tau::edge::datagram_session>) override
    {
        co_return;
    }
};

double gbits(std::uint64_t bytes, std::chrono::steady_clock::duration elapsed)
{
    return static_cast<double>(bytes) * 8 / std::chrono::duration<double>(elapsed).count() / 1e9;
}

void report(
    const char* direction,
    std::uint64_t bytes,
    std::chrono::steady_clock::duration elapsed,
    const activity::snapshot& before,
    const activity::snapshot& after
)
{
    const double seconds = std::chrono::duration<double>(elapsed).count();
    const auto read = after.packets_read - before.packets_read;
    const auto wakeups = after.read_wakeups - before.read_wakeups;
    const auto written = after.packets_written - before.packets_written;
    const auto batches = after.write_batches - before.write_batches;
    std::printf(
        "  %s: %llu MiB in %.2f s = %.2f Gbit/s; engine thread CPU %.0f%%; %llu packets read in %llu wakeups (%.1f "
        "each), %llu written in %llu batches (%.1f each), device full %llu times\n",
        direction,
        static_cast<unsigned long long>(bytes >> 20),
        seconds,
        gbits(bytes, elapsed),
        static_cast<double>(after.cpu_ns - before.cpu_ns) / 1e9 / seconds * 100,
        static_cast<unsigned long long>(read),
        static_cast<unsigned long long>(wakeups),
        wakeups ? static_cast<double>(read) / static_cast<double>(wakeups) : 0.0,
        static_cast<unsigned long long>(written),
        static_cast<unsigned long long>(batches),
        batches ? static_cast<double>(written) / static_cast<double>(batches) : 0.0,
        static_cast<unsigned long long>(after.write_blocked - before.write_blocked)
    );
}

pace::task<void> publish_activity(tun::tun_inbound& engine, activity& stats)
{
    for (;;)
    {
        stats.publish(engine.statistics());
        co_await pace::sleep_for(5ms);
    }
}

/// Upload then download through `open`, a factory for client streams; returns false on a short transfer.
template <class Open>
pace::task<bool> drive(std::uint64_t total, activity& stats, const tcp_samples& samples, Open open)
{
    std::vector<std::byte> chunk(256 * 1024, std::byte{'u'});
    bool ok = true;

    auto up = co_await open(upload_port);
    const auto before_up = stats.take();
    const auto start_up = std::chrono::steady_clock::now();
    for (std::uint64_t sent = 0; sent < total;)
    {
        const auto size = static_cast<std::size_t>(std::min<std::uint64_t>(chunk.size(), total - sent));
        co_await up->write_all(std::span(chunk).first(size));
        sent += size;
    }
    co_await up->shutdown_write();
    while (co_await up->read_some(chunk)) // the handler closes after reading everything
    {
    }
    const auto upload = std::chrono::steady_clock::now() - start_up;
    co_await pace::sleep_for(10ms);
    report("upload", total, upload, before_up, stats.take());
    up->close();

    auto down = co_await open(download_port);
    const auto before_down = stats.take();
    const auto start_down = std::chrono::steady_clock::now();
    std::uint64_t received = 0;
    while (const auto n = co_await down->read_some(chunk))
    {
        received += n;
    }
    const auto download = std::chrono::steady_clock::now() - start_down;
    co_await down->shutdown_write();
    co_await pace::sleep_for(10ms);
    report("download", received, download, before_down, stats.take());
    samples.print();
    down->close();
    ok = ok && received == total;
    co_return ok;
}

int run_memory(std::uint64_t total, std::uint16_t mtu, const tau::tun::stack_config& config)
{
    std::printf("memory link, MTU %u (engine and kernel-side engine on one thread)\n", mtu);
    bool ok = false;
    pace::run(
        [&](pace::io_context& io) -> pace::task<void>
        {
            tun::memory_link link(io, mtu);
            tcp_samples samples;
            samples.send_buffer = config.tcp.send_buffer;
            bench_handler handler(total, &samples);
            idle_handler idle;
            tun::tun_inbound engine(link.first(), "tun", config, handler);
            auto kernel_config = config;
            tun::tun_inbound kernel(link.second(), "kernel", kernel_config, idle);
            activity stats;
            co_await pace::with_task_group(
                [&](pace::task_group& group) -> pace::task<void>
                {
                    (void)group.spawn(engine.run());
                    (void)group.spawn(kernel.run());
                    (void)group.spawn(publish_activity(engine, stats));
                    while (!engine.running() || !kernel.running())
                    {
                        co_await pace::yield();
                    }
                    std::uint16_t next_port = 40000;
                    ok = co_await drive(
                        total,
                        stats,
                        samples,
                        [&](std::uint16_t port) -> pace::task<std::unique_ptr<tau::edge::stream>>
                        {
                            const auto local = tau::tun::endpoint{tau::tun::ip_address::v4(10, 94, 0, 2), next_port++};
                            const auto remote = tau::tun::endpoint{tau::tun::ip_address::v4(10, 95, 0, 1), port};
                            co_return co_await kernel.connect(local, remote);
                        }
                    );
                    group.cancel();
                }
            );
        }
    );
    return ok ? 0 : 1;
}

int run_device(std::uint64_t total, std::uint16_t mtu, bool offload, const tau::tun::stack_config& stack_config)
{
    tau::tun::device_config config;
#if defined(__linux__)
    config.name = "tauedgebench0";
#elif defined(_WIN32)
    config.name = "tauEDGE-bench";
#endif
    config.mtu = mtu;
    config.offload = offload;
    config.addresses = {*tau::tun::ip_prefix::parse("10.94.0.1/24")};
    config.routes = {*tau::tun::ip_prefix::parse("10.95.0.0/24")};
    auto device = tau::tun::device::create(config);
    if (!device)
    {
        std::fprintf(stderr, "device: %s\n", device.error().message().c_str());
        return 1;
    }

    activity stats;
    tcp_samples samples; // written on the engine thread, printed after the download on the main thread
    samples.send_buffer = stack_config.tcp.send_buffer;
    std::atomic<tun::tun_inbound*> running_engine{nullptr};
    std::thread engine_thread(
        [&]
        {
            pace::run(
                [&](pace::io_context& io) -> pace::task<void>
                {
                    tun::device_packet_io packets(io, *device);
                    bench_handler handler(total, &samples);
                    tun::tun_inbound engine(packets, "tun", stack_config, handler);
                    co_await pace::with_task_group(
                        [&](pace::task_group& group) -> pace::task<void>
                        {
                            (void)group.spawn(publish_activity(engine, stats));
                            (void)group.spawn(
                                [&]() -> pace::task<void>
                                {
                                    while (!engine.running())
                                    {
                                        co_await pace::yield();
                                    }
                                    running_engine.store(&engine);
                                }
                            );
                            co_await engine.run();
                            group.cancel();
                        }
                    );
                }
            );
        }
    );
    while (!running_engine.load())
    {
        std::this_thread::sleep_for(1ms);
    }

    bool ok = false;
    try
    {
        pace::run(
            [&](pace::io_context& io) -> pace::task<void>
            {
                ok = co_await drive(
                    total,
                    stats,
                    samples,
                    [&](std::uint16_t port) -> pace::task<std::unique_ptr<tau::edge::stream>>
                    {
                        auto stream = co_await pace::tcp::connect({"10.95.0.1", port}, {.context = &io});
                        co_return tau::edge::make_stream(std::move(stream));
                    }
                );
            }
        );
    }
    catch (const std::exception& e)
    {
        std::fprintf(stderr, "client: %s\n", e.what());
    }
    running_engine.load()->stop(); // thread-safe
    engine_thread.join();
    const auto device_stats = device->statistics();
    std::printf(
        "%s, MTU %u, offload %s (TSO reads %llu, merged writes %llu)\n",
        device->name().c_str(),
        device->mtu(),
        device_stats.offload ? "on" : "off",
        static_cast<unsigned long long>(device_stats.offload_reads),
        static_cast<unsigned long long>(device_stats.offload_writes)
    );
    device->close();
    return ok ? 0 : 1;
}
} // namespace

int main(int argc, char** argv)
{
    std::uint64_t megabytes = 1024;
    unsigned long mtu = 1500;
    bool offload = true;
    bool memory = false;
    unsigned long buffer_kib = 0;
    int positional = 0;
    for (int i = 1; i < argc; ++i)
    {
        const std::string_view arg = argv[i];
        if (arg == "memory")
        {
            memory = true;
        }
        else if (arg.starts_with("mtu="))
        {
            mtu = std::strtoul(argv[i] + 4, nullptr, 10);
        }
        else if (arg.starts_with("buffer="))
        {
            buffer_kib = std::strtoul(argv[i] + 7, nullptr, 10);
        }
        else if (arg.starts_with("offload="))
        {
            offload = std::atoi(argv[i] + 8) != 0;
        }
        else if (positional == 0 && !arg.empty() && arg.front() >= '0' && arg.front() <= '9')
        {
            megabytes = std::strtoull(argv[i], nullptr, 10);
            ++positional;
        }
        else
        {
            std::fprintf(stderr, "usage: tauedge_tun_bench [MiB=1024] [mtu=1500] [offload=1] [buffer=KiB] [memory]\n");
            return 2;
        }
    }
    const auto total = megabytes * 1024 * 1024;
    auto config = tun::default_stack_config();
    if (buffer_kib)
    {
        config.tcp.send_buffer = static_cast<std::uint32_t>(buffer_kib * 1024);
        config.tcp.receive_buffer = config.tcp.send_buffer;
    }
    std::printf("stack TCP buffers %u KiB\n", config.tcp.send_buffer / 1024);
    return memory ? run_memory(total, static_cast<std::uint16_t>(mtu), config)
                  : run_device(total, static_cast<std::uint16_t>(mtu), offload, config);
}
