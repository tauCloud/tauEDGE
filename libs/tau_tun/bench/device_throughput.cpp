// Kernel TCP through a real TUN device and the userspace stack, in both directions: what a tunnel built on
// tau_tun can carry on this machine (the kernel's TCP, the device, and the stack in one thread).
//
//   tau_tun_device_bench [MiB=1024] [offload=1] [option=value...]
//
// Options: utun-pending=N (macOS) overrides how many packets utun lets wait in its control socket;
// socket-buffer=KiB fixes the kernel sockets' send and receive buffers (which turns off their autotuning);
// mtu=N sets the device MTU (1500 by default).
//
// Needs root/administrator (and wintun.dll beside the binary on Windows). Creates a device with 10.80.0.1/24
// and routes 10.81.0.0/24 into it. Upload: a kernel socket sends to 10.81.0.1:9000, where the stack discards
// everything. Download: a kernel socket connects to 10.81.0.1:9001 and the stack sends until it has sent MiB.
//
// Each direction also reports where the time went: the stack thread's CPU use and packets per wakeup, the
// kernel socket's own view of the connection (congestion window, retransmissions, RTT; Linux and macOS), and
// the device's error and drop counters (macOS and FreeBSD).
#include <tau/tun/device.hpp>
#include <tau/tun/stack.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
using socket_type = SOCKET;
constexpr socket_type bad_socket = INVALID_SOCKET;
void close_socket(socket_type s)
{
    ::closesocket(s);
}
#else
#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#if defined(__APPLE__) || defined(__FreeBSD__)
#include <ifaddrs.h>
#include <net/if_dl.h>
#endif
using socket_type = int;
constexpr socket_type bad_socket = -1;
void close_socket(socket_type s)
{
    ::close(s);
}
#endif

using namespace tau::tun;
using namespace std::chrono_literals;

namespace
{
constexpr std::uint16_t upload_port = 9000;
constexpr std::uint16_t download_port = 9001;

// CPU time of the calling thread, in nanoseconds.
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

// What the stack thread has done so far, published for the main thread.
struct activity
{
    std::atomic<std::uint64_t> cpu_ns{0};
    std::atomic<std::uint64_t> wakeups{0};      // loop iterations that read at least one packet
    std::atomic<std::uint64_t> packets_read{0};
    std::atomic<std::uint64_t> packets_written{0};
    std::atomic<std::uint64_t> read_ns{0};  // wall time inside device reads
    std::atomic<std::uint64_t> input_ns{0}; // wall time inside stack input
    std::atomic<std::uint64_t> write_ns{0}; // wall time inside device writes, waits for room included
    std::atomic<std::uint64_t> write_full{0}; // writes refused because the device queue was full

    struct snapshot
    {
        std::uint64_t cpu_ns, wakeups, packets_read, packets_written, read_ns, input_ns, write_ns, write_full;
    };
    snapshot take() const
    {
        return {cpu_ns.load(), wakeups.load(), packets_read.load(), packets_written.load(), read_ns.load(),
                input_ns.load(), write_ns.load(), write_full.load()};
    }
};

// The kernel's view of a TCP connection, where the platform has one.
struct tcp_view
{
    bool valid = false;
    std::uint64_t cwnd = 0, ssthresh = 0, send_window = 0;
    std::uint64_t srtt_us = 0, rttvar_us = 0;
    std::uint64_t packets = 0, retransmitted = 0, out_of_order_bytes = 0;
};

tcp_view query_tcp(socket_type s)
{
    tcp_view view;
#if defined(__APPLE__)
    tcp_connection_info info{};
    socklen_t length = sizeof(info);
    if (::getsockopt(s, IPPROTO_TCP, TCP_CONNECTION_INFO, &info, &length) == 0)
    {
        view = {true, info.tcpi_snd_cwnd, info.tcpi_snd_ssthresh, info.tcpi_snd_wnd, info.tcpi_srtt * 1000ull,
                info.tcpi_rttvar * 1000ull, info.tcpi_txpackets, info.tcpi_txretransmitpackets,
                info.tcpi_rxoutoforderbytes};
    }
#elif defined(__linux__)
    tcp_info info{};
    socklen_t length = sizeof(info);
    if (::getsockopt(s, IPPROTO_TCP, TCP_INFO, &info, &length) == 0)
    {
        view = {true,
                std::uint64_t{info.tcpi_snd_cwnd} * info.tcpi_snd_mss,
                info.tcpi_snd_ssthresh >= 0x7fffffffu ? 0 : std::uint64_t{info.tcpi_snd_ssthresh} * info.tcpi_snd_mss,
                0,
                info.tcpi_rtt,
                info.tcpi_rttvar,
                0, // glibc's tcp_info stops before tcpi_segs_out
                info.tcpi_total_retrans,
                0};
    }
#else
    (void)s;
#endif
    return view;
}

// The congestion window over a transfer, sampled from the sending loop.
struct cwnd_trace
{
    socket_type socket;
    std::chrono::steady_clock::time_point next = std::chrono::steady_clock::now();
    std::uint64_t min = ~std::uint64_t{0}, max = 0, sum = 0, samples = 0;

    void sample()
    {
        const auto now = std::chrono::steady_clock::now();
        if (now < next)
        {
            return;
        }
        next = now + 20ms;
        const auto view = query_tcp(socket);
        if (view.valid)
        {
            min = std::min(min, view.cwnd);
            max = std::max(max, view.cwnd);
            sum += view.cwnd;
            ++samples;
        }
    }
};

// Interface error and drop counters (the utun/tun driver counts a packet it could not queue for the reader as
// an output error).
struct interface_counters
{
    bool valid = false;
    std::uint64_t input_errors = 0, output_errors = 0, input_drops = 0;
};

interface_counters query_interface([[maybe_unused]] const std::string& name)
{
    interface_counters counters;
#if defined(__APPLE__) || defined(__FreeBSD__)
    ifaddrs* list = nullptr;
    if (::getifaddrs(&list) != 0)
    {
        return counters;
    }
    for (auto* entry = list; entry; entry = entry->ifa_next)
    {
        if (entry->ifa_addr && entry->ifa_addr->sa_family == AF_LINK && entry->ifa_data && name == entry->ifa_name)
        {
            const auto* data = static_cast<const if_data*>(entry->ifa_data);
            counters = {true, data->ifi_ierrors, data->ifi_oerrors, data->ifi_iqdrops};
        }
    }
    ::freeifaddrs(list);
#endif
    return counters;
}

void report(const char* direction, std::chrono::steady_clock::duration elapsed, const activity::snapshot& before,
            const activity::snapshot& after, const tcp_view& tcp, const cwnd_trace* trace,
            const interface_counters& if_before, const interface_counters& if_after)
{
    const double seconds = std::chrono::duration<double>(elapsed).count();
    const auto wakeups = after.wakeups - before.wakeups;
    const auto read = after.packets_read - before.packets_read;
    const auto per_packet = [&](std::uint64_t ns) { return read ? static_cast<double>(ns) / static_cast<double>(read) : 0.0; };
    std::printf("  %s: stack thread CPU %.0f%%, %llu packets read in %llu wakeups (%.1f each), %llu written; "
                "per packet read %.2f us, stack input %.2f us\n",
                direction, static_cast<double>(after.cpu_ns - before.cpu_ns) / 1e9 / seconds * 100,
                static_cast<unsigned long long>(read), static_cast<unsigned long long>(wakeups),
                wakeups ? static_cast<double>(read) / static_cast<double>(wakeups) : 0.0,
                static_cast<unsigned long long>(after.packets_written - before.packets_written),
                per_packet(after.read_ns - before.read_ns) / 1000, per_packet(after.input_ns - before.input_ns) / 1000);
    const auto written = after.packets_written - before.packets_written;
    std::printf("  %s: per packet written %.2f us, device queue full %llu times\n", direction,
                written ? static_cast<double>(after.write_ns - before.write_ns) / static_cast<double>(written) / 1000 : 0.0,
                static_cast<unsigned long long>(after.write_full - before.write_full));
    if (tcp.valid)
    {
        std::printf("  %s: kernel TCP %llu packets, %llu retransmitted, srtt %llu us (var %llu), cwnd %llu "
                    "ssthresh %llu snd_wnd %llu, out-of-order received %llu bytes\n",
                    direction, static_cast<unsigned long long>(tcp.packets),
                    static_cast<unsigned long long>(tcp.retransmitted), static_cast<unsigned long long>(tcp.srtt_us),
                    static_cast<unsigned long long>(tcp.rttvar_us), static_cast<unsigned long long>(tcp.cwnd),
                    static_cast<unsigned long long>(tcp.ssthresh), static_cast<unsigned long long>(tcp.send_window),
                    static_cast<unsigned long long>(tcp.out_of_order_bytes));
    }
    if (trace && trace->samples)
    {
        std::printf("  %s: cwnd over the transfer min %llu avg %llu max %llu bytes (%llu samples)\n", direction,
                    static_cast<unsigned long long>(trace->min),
                    static_cast<unsigned long long>(trace->sum / trace->samples),
                    static_cast<unsigned long long>(trace->max), static_cast<unsigned long long>(trace->samples));
    }
    if (if_before.valid && if_after.valid)
    {
        std::printf("  %s: interface input errors %llu, output errors %llu, input drops %llu\n", direction,
                    static_cast<unsigned long long>(if_after.input_errors - if_before.input_errors),
                    static_cast<unsigned long long>(if_after.output_errors - if_before.output_errors),
                    static_cast<unsigned long long>(if_after.input_drops - if_before.input_drops));
    }
}

// The stack's view of the download connection, sampled while it sends.
struct sender_trace
{
    std::uint64_t samples = 0;
    std::uint64_t cwnd_sum = 0, flight_sum = 0, window_sum = 0;
    std::uint32_t cwnd_max = 0, flight_max = 0, window_min = ~std::uint32_t{0};
    std::optional<tcp_status> last;

    void add(const tcp_status& status)
    {
        ++samples;
        cwnd_sum += status.cwnd;
        flight_sum += status.in_flight;
        window_sum += status.send_window;
        cwnd_max = std::max(cwnd_max, status.cwnd);
        flight_max = std::max(flight_max, status.in_flight);
        window_min = std::min(window_min, status.send_window);
        last = status;
    }

    void print() const
    {
        if (!samples || !last)
        {
            return;
        }
        std::printf("  download: stack TCP cwnd avg %llu max %u, in flight avg %llu max %u, peer window avg %llu min "
                    "%u; srtt %lld us (var %lld), %llu segments, %llu retransmitted, ssthresh %s\n",
                    static_cast<unsigned long long>(cwnd_sum / samples), cwnd_max,
                    static_cast<unsigned long long>(flight_sum / samples), flight_max,
                    static_cast<unsigned long long>(window_sum / samples), window_min,
                    static_cast<long long>(last->srtt.count()), static_cast<long long>(last->rttvar.count()),
                    static_cast<unsigned long long>(last->segments_sent),
                    static_cast<unsigned long long>(last->retransmissions),
                    last->ssthresh ? std::to_string(*last->ssthresh).c_str() : "none");
    }
};

// The stack side: discards what arrives on the upload port, sends `total` bytes on the download port.
class service
{
public:
    service(device& dev, std::size_t total, activity& stats)
        : device_(dev)
        , stats_(stats)
        , stack_(make_config(dev.mtu()))
        , total_(total)
        , thread_([this] { run(); })
    {
    }
    ~service()
    {
        stop_ = true;
        thread_.join();
    }

    sender_trace trace() const
    {
        std::lock_guard lock(trace_mutex_);
        return trace_;
    }

private:
    static stack_config make_config(std::uint16_t mtu)
    {
        stack_config config;
        config.mtu = mtu;
        config.tcp.auto_accept = true;
        config.tcp.receive_buffer = 4 * 1024 * 1024;
        config.tcp.send_buffer = 4 * 1024 * 1024;
        return config;
    }

    void wait(std::chrono::milliseconds timeout)
    {
#ifdef _WIN32
        ::WaitForSingleObject(device_.wait_handle(), static_cast<DWORD>(timeout.count()));
#else
        pollfd fd{device_.wait_handle(), POLLIN, 0};
        ::poll(&fd, 1, static_cast<int>(timeout.count()));
#endif
    }

    void pump(time_point now)
    {
        while (sender_ && sent_ < total_)
        {
            const auto n = stack_.tcp_send(*sender_, std::span(chunk_).first(std::min(chunk_.size(), total_ - sent_)), now);
            if (n == 0)
            {
                return;
            }
            sent_ += n;
        }
        if (sender_ && sent_ >= total_)
        {
            if (auto status = stack_.tcp_get_status(*sender_))
            {
                std::lock_guard lock(trace_mutex_);
                trace_.add(*status);
            }
            stack_.tcp_shutdown(*sender_, now);
            sender_.reset();
        }
    }

    void run()
    {
        std::array<std::byte, 65536> buffer{};
        std::vector<std::vector<std::byte>> outgoing;
        std::vector<std::span<const std::byte>> views;
        while (!stop_)
        {
            auto now = clock::now();
            auto timeout = 10ms;
            if (auto deadline = stack_.next_deadline())
            {
                timeout = std::clamp(std::chrono::duration_cast<std::chrono::milliseconds>(*deadline - now), 0ms, 10ms);
            }
            wait(timeout);
            now = clock::now();
            std::uint64_t read_count = 0;
            std::uint64_t read_ns = 0, input_ns = 0;
            for (; read_count < 4096; ++read_count) // bounded, so output gets its turn under load
            {
                const auto t0 = std::chrono::steady_clock::now();
                auto read = device_.read(buffer);
                const auto t1 = std::chrono::steady_clock::now();
                read_ns += static_cast<std::uint64_t>(std::chrono::nanoseconds(t1 - t0).count());
                if (!read)
                {
                    break;
                }
                stack_.input(std::span(buffer).first(*read), now);
                input_ns += static_cast<std::uint64_t>(std::chrono::nanoseconds(std::chrono::steady_clock::now() - t1).count());
            }
            stats_.read_ns.fetch_add(read_ns, std::memory_order_relaxed);
            stats_.input_ns.fetch_add(input_ns, std::memory_order_relaxed);
            if (read_count)
            {
                stats_.wakeups.fetch_add(1, std::memory_order_relaxed);
                stats_.packets_read.fetch_add(read_count, std::memory_order_relaxed);
            }
            stack_.advance(now);
            while (auto event = stack_.pop_event())
            {
                switch (event->type)
                {
                case stack_event::kind::tcp_established:
                    if (event->destination.port == download_port)
                    {
                        sender_ = event->connection;
                        pump(now);
                    }
                    break;
                case stack_event::kind::tcp_writable:
                    pump(now);
                    break;
                case stack_event::kind::tcp_readable: {
                    std::array<std::byte, 65536> sink{};
                    while (stack_.tcp_receive(event->connection, sink, now) > 0)
                    {
                    }
                    if (stack_.tcp_eof(event->connection))
                    {
                        stack_.tcp_close(event->connection, now);
                    }
                    break;
                }
                default:
                    break;
                }
            }
            pump(now);
            if (sender_ && now >= next_sample_)
            {
                next_sample_ = now + 20ms;
                if (auto status = stack_.tcp_get_status(*sender_))
                {
                    std::lock_guard lock(trace_mutex_);
                    trace_.add(*status);
                }
            }
            outgoing.clear();
            while (auto packet = stack_.pop_output())
            {
                outgoing.push_back(std::move(*packet));
            }
            views.assign(outgoing.begin(), outgoing.end());
            std::size_t written = 0;
            const auto write_start = std::chrono::steady_clock::now();
            for (int attempt = 0; attempt < 1000 && written < views.size(); ++attempt)
            {
                if (auto n = device_.write_batch(std::span(views).subspan(written)))
                {
                    written += *n;
                }
                else
                {
                    stats_.write_full.fetch_add(1, std::memory_order_relaxed);
                    std::this_thread::sleep_for(50us);
                }
            }
            if (!views.empty())
            {
                stats_.write_ns.fetch_add(static_cast<std::uint64_t>(std::chrono::nanoseconds(
                                              std::chrono::steady_clock::now() - write_start).count()),
                                          std::memory_order_relaxed);
            }
            stats_.packets_written.fetch_add(written, std::memory_order_relaxed);
            for (auto& packet : outgoing)
            {
                stack_.recycle(std::move(packet));
            }
            stats_.cpu_ns.store(thread_cpu_ns(), std::memory_order_relaxed);
        }
    }

    device& device_;
    activity& stats_;
    stack stack_;
    std::size_t total_;
    std::size_t sent_ = 0;
    std::optional<connection_id> sender_;
    time_point next_sample_{};
    mutable std::mutex trace_mutex_;
    sender_trace trace_;
    std::vector<std::byte> chunk_ = std::vector<std::byte>(256 * 1024, std::byte{0x5a});
    std::atomic<bool> stop_{false};
    std::thread thread_;
};

socket_type connect_to(std::uint16_t port, int socket_buffer)
{
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    ::inet_pton(AF_INET, "10.81.0.1", &address.sin_addr);
    for (int attempt = 0; attempt < 50; ++attempt)
    {
        const socket_type s = ::socket(AF_INET, SOCK_STREAM, 0);
        if (socket_buffer > 0)
        {
            for (int option : {SO_SNDBUF, SO_RCVBUF})
            {
                (void)::setsockopt(s, SOL_SOCKET, option, reinterpret_cast<const char*>(&socket_buffer),
                                   sizeof(socket_buffer));
            }
        }
        if (::connect(s, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0)
        {
            return s;
        }
        close_socket(s);
        std::this_thread::sleep_for(100ms);
    }
    return bad_socket;
}

double gbits(std::size_t bytes, std::chrono::steady_clock::duration elapsed)
{
    return static_cast<double>(bytes) * 8 / std::chrono::duration<double>(elapsed).count() / 1e9;
}
} // namespace

int main(int argc, char** argv)
{
    const std::size_t megabytes = argc > 1 ? std::strtoull(argv[1], nullptr, 10) : 1024;
    const bool offload = argc > 2 ? std::atoi(argv[2]) != 0 : true;
    long utun_pending = 0;
    int socket_buffer = 0;
    unsigned long mtu = 1500;
    for (int i = 3; i < argc; ++i)
    {
        const std::string_view arg = argv[i];
        if (arg.starts_with("utun-pending="))
        {
            utun_pending = std::strtol(argv[i] + 13, nullptr, 10);
        }
        else if (arg.starts_with("socket-buffer="))
        {
            socket_buffer = static_cast<int>(std::strtol(argv[i] + 14, nullptr, 10)) * 1024;
        }
        else if (arg.starts_with("mtu="))
        {
            mtu = std::strtoul(argv[i] + 4, nullptr, 10);
        }
        else
        {
            std::fprintf(stderr, "unknown option %s\n", argv[i]);
            return 2;
        }
    }
    const std::size_t total = megabytes * 1024 * 1024;
#ifdef _WIN32
    WSADATA wsa;
    ::WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
    device_config config;
#if defined(__linux__)
    config.name = "taubench0";
#elif defined(_WIN32)
    config.name = "tauEDGE-bench";
#endif
    config.mtu = static_cast<std::uint16_t>(mtu);
    config.offload = offload;
    config.addresses = {*ip_prefix::parse("10.80.0.1/24")};
    config.routes = {*ip_prefix::parse("10.81.0.0/24")};
    auto dev = device::create(config);
    if (!dev)
    {
        std::fprintf(stderr, "device: %s\n", dev.error().message().c_str());
        return 1;
    }
#if defined(__APPLE__)
    if (utun_pending > 0)
    {
        const auto pending = static_cast<std::uint32_t>(utun_pending);
        if (::setsockopt(dev->wait_handle(), 2 /* SYSPROTO_CONTROL */, 16 /* UTUN_OPT_MAX_PENDING_PACKETS */, &pending,
                         sizeof(pending)) != 0)
        {
            std::perror("UTUN_OPT_MAX_PENDING_PACKETS");
        }
        std::printf("utun pending packets %u\n", pending);
    }
#endif
    int status = 0;
    {
        activity thread_stats;
        service stack_side(*dev, total, thread_stats);

        // Upload: kernel -> device -> stack.
        const socket_type up = connect_to(upload_port, socket_buffer);
        if (up == bad_socket)
        {
            std::fprintf(stderr, "upload: connect failed\n");
            return 1;
        }
        std::vector<char> chunk(256 * 1024, 'u');
        std::size_t sent = 0;
        cwnd_trace trace{up};
        const auto if_up = query_interface(dev->name());
        const auto stats_up = thread_stats.take();
        const auto start = std::chrono::steady_clock::now();
        while (sent < total)
        {
            trace.sample();
            const auto n = ::send(up, chunk.data(), static_cast<int>(std::min(chunk.size(), total - sent)), 0);
            if (n <= 0)
            {
                status = 1;
                break;
            }
            sent += static_cast<std::size_t>(n);
        }
        const auto tcp_up = query_tcp(up);
        ::shutdown(up, 1);
        char byte;
        (void)::recv(up, &byte, 1, 0); // the stack closes after reading everything
        const auto upload = std::chrono::steady_clock::now() - start;
        const auto stats_up_end = thread_stats.take();
        const auto if_up_end = query_interface(dev->name());
        close_socket(up);

        // Download: stack -> device -> kernel.
        const socket_type down = connect_to(download_port, socket_buffer);
        if (down == bad_socket)
        {
            std::fprintf(stderr, "download: connect failed\n");
            return 1;
        }
        std::size_t received = 0;
        const auto if_down = query_interface(dev->name());
        const auto stats_down = thread_stats.take();
        const auto start_down = std::chrono::steady_clock::now();
        for (;;)
        {
            const auto n = ::recv(down, chunk.data(), static_cast<int>(chunk.size()), 0);
            if (n <= 0)
            {
                break;
            }
            received += static_cast<std::size_t>(n);
        }
        const auto download = std::chrono::steady_clock::now() - start_down;
        const auto tcp_down = query_tcp(down);
        const auto stats_down_end = thread_stats.take();
        const auto if_down_end = query_interface(dev->name());
        close_socket(down);
        if (received != total)
        {
            status = 1;
        }
        const auto stats = dev->statistics();
        if (socket_buffer > 0)
    {
        std::printf("socket buffers %d KiB\n", socket_buffer / 1024);
    }
    std::printf("%s, MTU %u, offload %s: upload %zu MiB in %.2f s = %.2f Gbit/s; download %zu MiB in %.2f s = "
                    "%.2f Gbit/s; TSO reads %llu, merged writes %llu\n",
                    dev->name().c_str(), dev->mtu(), stats.offload ? "on" : "off", sent >> 20,
                    std::chrono::duration<double>(upload).count(), gbits(sent, upload), received >> 20,
                    std::chrono::duration<double>(download).count(), gbits(received, download),
                    static_cast<unsigned long long>(stats.offload_reads),
                    static_cast<unsigned long long>(stats.offload_writes));
        report("upload", upload, stats_up, stats_up_end, tcp_up, &trace, if_up, if_up_end);
        report("download", download, stats_down, stats_down_end, tcp_down, nullptr, if_down, if_down_end);
        stack_side.trace().print();
    }
    dev->close();
#ifdef _WIN32
    ::WSACleanup();
#endif
    return status;
}
