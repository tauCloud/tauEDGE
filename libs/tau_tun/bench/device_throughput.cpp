// Kernel TCP through a real TUN device and the userspace stack, in both directions: what a tunnel built on
// tau_tun can carry on this machine (the kernel's TCP, the device, and the stack in one thread).
//
//   tau_tun_device_bench [MiB=1024] [offload=1]
//
// Needs root/administrator (and wintun.dll beside the binary on Windows). Creates a device with 10.80.0.1/24
// and routes 10.81.0.0/24 into it. Upload: a kernel socket sends to 10.81.0.1:9000, where the stack discards
// everything. Download: a kernel socket connects to 10.81.0.1:9001 and the stack sends until it has sent MiB.
#include <tau/tun/device.hpp>
#include <tau/tun/stack.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <optional>
#include <span>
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
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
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

// The stack side: discards what arrives on the upload port, sends `total` bytes on the download port.
class service
{
public:
    service(device& dev, std::size_t total)
        : device_(dev)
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
            for (int i = 0; i < 4096; ++i) // bounded, so output gets its turn under load
            {
                auto read = device_.read(buffer);
                if (!read)
                {
                    break;
                }
                stack_.input(std::span(buffer).first(*read), now);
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
            outgoing.clear();
            while (auto packet = stack_.pop_output())
            {
                outgoing.push_back(std::move(*packet));
            }
            views.assign(outgoing.begin(), outgoing.end());
            std::size_t written = 0;
            for (int attempt = 0; attempt < 1000 && written < views.size(); ++attempt)
            {
                if (auto n = device_.write_batch(std::span(views).subspan(written)))
                {
                    written += *n;
                }
                else
                {
                    std::this_thread::sleep_for(50us);
                }
            }
            for (auto& packet : outgoing)
            {
                stack_.recycle(std::move(packet));
            }
        }
    }

    device& device_;
    stack stack_;
    std::size_t total_;
    std::size_t sent_ = 0;
    std::optional<connection_id> sender_;
    std::vector<std::byte> chunk_ = std::vector<std::byte>(256 * 1024, std::byte{0x5a});
    std::atomic<bool> stop_{false};
    std::thread thread_;
};

socket_type connect_to(std::uint16_t port)
{
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    ::inet_pton(AF_INET, "10.81.0.1", &address.sin_addr);
    for (int attempt = 0; attempt < 50; ++attempt)
    {
        const socket_type s = ::socket(AF_INET, SOCK_STREAM, 0);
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
    config.mtu = 1500;
    config.offload = offload;
    config.addresses = {*ip_prefix::parse("10.80.0.1/24")};
    config.routes = {*ip_prefix::parse("10.81.0.0/24")};
    auto dev = device::create(config);
    if (!dev)
    {
        std::fprintf(stderr, "device: %s\n", dev.error().message().c_str());
        return 1;
    }
    int status = 0;
    {
        service stack_side(*dev, total);

        // Upload: kernel -> device -> stack.
        const socket_type up = connect_to(upload_port);
        if (up == bad_socket)
        {
            std::fprintf(stderr, "upload: connect failed\n");
            return 1;
        }
        std::vector<char> chunk(256 * 1024, 'u');
        std::size_t sent = 0;
        const auto start = std::chrono::steady_clock::now();
        while (sent < total)
        {
            const auto n = ::send(up, chunk.data(), static_cast<int>(std::min(chunk.size(), total - sent)), 0);
            if (n <= 0)
            {
                status = 1;
                break;
            }
            sent += static_cast<std::size_t>(n);
        }
        ::shutdown(up, 1);
        char byte;
        (void)::recv(up, &byte, 1, 0); // the stack closes after reading everything
        const auto upload = std::chrono::steady_clock::now() - start;
        close_socket(up);

        // Download: stack -> device -> kernel.
        const socket_type down = connect_to(download_port);
        if (down == bad_socket)
        {
            std::fprintf(stderr, "download: connect failed\n");
            return 1;
        }
        std::size_t received = 0;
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
        close_socket(down);
        if (received != total)
        {
            status = 1;
        }
        const auto stats = dev->statistics();
        std::printf("%s, MTU %u, offload %s: upload %zu MiB in %.2f s = %.2f Gbit/s; download %zu MiB in %.2f s = "
                    "%.2f Gbit/s; TSO reads %llu, merged writes %llu\n",
                    dev->name().c_str(), dev->mtu(), stats.offload ? "on" : "off", sent >> 20,
                    std::chrono::duration<double>(upload).count(), gbits(sent, upload), received >> 20,
                    std::chrono::duration<double>(download).count(), gbits(received, download),
                    static_cast<unsigned long long>(stats.offload_reads),
                    static_cast<unsigned long long>(stats.offload_writes));
    }
    dev->close();
#ifdef _WIN32
    ::WSACleanup();
#endif
    return status;
}
