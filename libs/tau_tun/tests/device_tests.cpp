#include <doctest/doctest.h>

#include <tau/tun/device.hpp>
#include <tau/tun/packet.hpp>
#include <tau/tun/stack.hpp>

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <map>
#include <random>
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
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
using socket_type = int;
#endif

using namespace tau::tun;
using namespace std::chrono_literals;

namespace
{
bool privileged()
{
    return std::getenv("TAU_TUN_PRIVILEGED") != nullptr;
}

std::span<const std::byte> bytes_of(std::string_view text)
{
    return std::as_bytes(std::span(text.data(), text.size()));
}
} // namespace

TEST_CASE("ip_prefix")
{
    auto prefix = ip_prefix::parse("10.1.2.3/20");
    REQUIRE(prefix);
    CHECK(prefix->length == 20);
    CHECK(prefix->network().to_string() == "10.1.0.0/20");
    CHECK(prefix->contains(*ip_address::parse("10.1.15.255")));
    CHECK_FALSE(prefix->contains(*ip_address::parse("10.1.16.0")));
    CHECK_FALSE(prefix->contains(*ip_address::parse("::1")));
    CHECK(ip_prefix::parse("fd00::1/64")->network().to_string() == "fd00::/64");
    CHECK(ip_prefix::parse("192.0.2.1")->length == 32);
    CHECK(ip_prefix::parse("::")->length == 128);
    CHECK(ip_prefix::parse("0.0.0.0/0")->contains(*ip_address::parse("8.8.8.8")));
    CHECK_FALSE(ip_prefix::parse("10.0.0.0/33"));
    CHECK_FALSE(ip_prefix::parse("10.0.0.0/"));
    CHECK_FALSE(ip_prefix::parse("nope/8"));
}

#ifndef _WIN32
TEST_CASE("adopted descriptors: raw and address-family framing")
{
    for (auto mode : {framing::none, framing::address_family})
    {
        int pair[2];
        REQUIRE(::socketpair(AF_UNIX, SOCK_DGRAM, 0, pair) == 0);
        auto dev = device::adopt(pair[0], mode, 1500, true);
        REQUIRE(dev);
        std::array<std::byte, 2048> buffer{};
        CHECK(dev->read(buffer).error() == std::make_error_code(std::errc::operation_would_block));

        std::vector<std::byte> packet;
        build_udp(packet, {*ip_address::parse("fd00::2"), 1}, {*ip_address::parse("fd00::1"), 2}, bytes_of("x"));
        REQUIRE(dev->write(packet));
        std::array<std::byte, 2048> raw{};
        const auto received = ::recv(pair[1], raw.data(), raw.size(), 0);
        if (mode == framing::none)
        {
            CHECK(static_cast<std::size_t>(received) == packet.size());
        }
        else
        {
            REQUIRE(static_cast<std::size_t>(received) == packet.size() + 4);
            std::uint32_t family = 0;
            std::memcpy(&family, raw.data(), 4);
            CHECK(ntohl(family) == AF_INET6);
        }
        // And back: the peer writes a framed packet, the device strips the header.
        std::vector<std::byte> framed;
        if (mode == framing::address_family)
        {
            const std::uint32_t family = htonl(AF_INET6);
            framed.resize(4);
            std::memcpy(framed.data(), &family, 4);
        }
        framed.insert(framed.end(), packet.begin(), packet.end());
        REQUIRE(::send(pair[1], framed.data(), framed.size(), 0) == static_cast<ssize_t>(framed.size()));
        auto read = dev->read(buffer);
        REQUIRE(read);
        CHECK(*read == packet.size());
        CHECK(std::memcmp(buffer.data(), packet.data(), packet.size()) == 0);
        // DNS needs a named interface; arguments are validated first.
        CHECK(dev->set_dns(dns_settings{}).error() == std::make_error_code(std::errc::invalid_argument));
        CHECK(dev->set_dns(dns_settings{{*ip_address::parse("10.0.0.53")}, {}, {"bad domain"}}).error() ==
              std::make_error_code(std::errc::invalid_argument));
        CHECK(dev->set_dns(dns_settings{{*ip_address::parse("10.0.0.53")}, {}, {}}).error() ==
              std::make_error_code(std::errc::operation_not_supported));
        dev->close();
        ::close(pair[1]);
    }
}
#endif

namespace
{
// Runs a stack on a real device in a thread: TCP echo for every connection, UDP echo for every datagram.
class echo_service
{
public:
    explicit echo_service(device& dev)
        : device_(dev)
        , stack_(make_config(dev.mtu()))
        , thread_([this] { run(); })
    {
    }
    ~echo_service()
    {
        stop_ = true;
        thread_.join();
    }

    std::atomic<int> tcp_connections{0};
    std::atomic<int> udp_datagrams{0};
    std::atomic<int> dns_queries{0};
    /// The address every A query is answered with.
    static constexpr std::array<std::uint8_t, 4> answer_address{10, 78, 0, 99};

private:
    std::vector<std::vector<std::byte>> outgoing_;
    // A minimal authoritative answer: A queries get answer_address, everything else NOERROR without records.
    static std::optional<std::vector<std::byte>> answer_dns(const std::vector<std::byte>& query)
    {
        if (query.size() < 12)
        {
            return std::nullopt;
        }
        std::size_t position = 12;
        while (position < query.size() && query[position] != std::byte{0})
        {
            position += 1 + std::to_integer<std::size_t>(query[position]);
        }
        if (position + 5 > query.size())
        {
            return std::nullopt;
        }
        const std::size_t question_end = position + 5; // root label, type, class
        const bool type_a = query[position + 1] == std::byte{0} && query[position + 2] == std::byte{1};
        std::vector<std::byte> answer(query.begin(), query.begin() + static_cast<std::ptrdiff_t>(question_end));
        answer[2] = std::byte{0x81}; // response, recursion desired
        answer[3] = std::byte{0x80}; // recursion available, NOERROR
        answer[4] = std::byte{0};
        answer[5] = std::byte{1}; // one question
        answer[6] = std::byte{0};
        answer[7] = type_a ? std::byte{1} : std::byte{0};
        for (int i = 8; i < 12; ++i)
        {
            answer[static_cast<std::size_t>(i)] = std::byte{0}; // no authority or additional records
        }
        if (type_a)
        {
            for (int value : {0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4})
            {
                answer.push_back(static_cast<std::byte>(value)); // name pointer, A, IN, TTL 5, length 4
            }
            for (auto octet : answer_address)
            {
                answer.push_back(static_cast<std::byte>(octet));
            }
        }
        return answer;
    }

    static stack_config make_config(std::uint16_t mtu)
    {
        stack_config config;
        config.mtu = mtu;
        config.tcp.auto_accept = true;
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

    void run()
    {
        std::array<std::byte, 65536> buffer{};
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
            for (;;)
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
                handle(*event, now);
            }
            for (auto& [id, pending] : pending_)
            {
                flush(id, pending, now);
            }
            // One batch per round, as an event loop would: on Linux with offload, runs of segments of one
            // connection become single GSO writes.
            outgoing_.clear();
            while (auto packet = stack_.pop_output())
            {
                outgoing_.push_back(std::move(*packet));
            }
            std::vector<std::span<const std::byte>> views(outgoing_.begin(), outgoing_.end());
            std::size_t written = 0;
            for (int attempt = 0; attempt < 100 && written < views.size(); ++attempt)
            {
                if (auto n = device_.write_batch(std::span(views).subspan(written)))
                {
                    written += *n;
                }
                else
                {
                    std::this_thread::sleep_for(1ms);
                }
            }
            for (auto& packet : outgoing_)
            {
                stack_.recycle(std::move(packet));
            }
        }
    }

    void flush(connection_id id, std::deque<std::byte>& pending, time_point now)
    {
        while (!pending.empty())
        {
            std::vector<std::byte> chunk(pending.begin(),
                                         pending.begin() + static_cast<std::ptrdiff_t>(std::min<std::size_t>(
                                                               pending.size(), 16384)));
            const auto sent = stack_.tcp_send(id, chunk, now);
            pending.erase(pending.begin(), pending.begin() + static_cast<std::ptrdiff_t>(sent));
            if (sent < chunk.size())
            {
                return;
            }
        }
        if (stack_.tcp_eof(id) && !shut_.contains(id))
        {
            shut_[id] = true;
            stack_.tcp_shutdown(id, now);
        }
    }

    void handle(const stack_event& event, time_point now)
    {
        switch (event.type)
        {
        case stack_event::kind::tcp_incoming:
            ++tcp_connections;
            break;
        case stack_event::kind::tcp_readable:
        {
            auto& pending = pending_[event.connection];
            std::array<std::byte, 16384> chunk{};
            while (const auto n = stack_.tcp_receive(event.connection, chunk, now))
            {
                pending.insert(pending.end(), chunk.begin(), chunk.begin() + static_cast<std::ptrdiff_t>(n));
            }
            flush(event.connection, pending, now);
            break;
        }
        case stack_event::kind::tcp_closed:
            pending_.erase(event.connection);
            shut_.erase(event.connection);
            break;
        case stack_event::kind::udp_datagram:
            if (event.destination.port == 53)
            {
                ++dns_queries;
                if (auto answer = answer_dns(event.payload))
                {
                    stack_.udp_send(event.destination, event.source, *answer, now);
                }
                break;
            }
            ++udp_datagrams;
            stack_.udp_send(event.destination, event.source, event.payload, now);
            break;
        default:
            break;
        }
    }

    device& device_;
    stack stack_;
    std::map<connection_id, std::deque<std::byte>> pending_;
    std::map<connection_id, bool> shut_;
    std::atomic<bool> stop_{false};
    std::thread thread_;
};

#ifdef _WIN32
void close_socket(socket_type s)
{
    ::closesocket(s);
}
constexpr socket_type bad_socket = INVALID_SOCKET;
#else
void close_socket(socket_type s)
{
    ::close(s);
}
constexpr socket_type bad_socket = -1;
#endif

sockaddr_storage make_address(const char* text, std::uint16_t port, socklen_t& length)
{
    sockaddr_storage storage{};
    if (std::strchr(text, ':'))
    {
        auto* in6 = reinterpret_cast<sockaddr_in6*>(&storage);
        in6->sin6_family = AF_INET6;
        in6->sin6_port = htons(port);
        ::inet_pton(AF_INET6, text, &in6->sin6_addr);
        length = sizeof(sockaddr_in6);
    }
    else
    {
        auto* in = reinterpret_cast<sockaddr_in*>(&storage);
        in->sin_family = AF_INET;
        in->sin_port = htons(port);
        ::inet_pton(AF_INET, text, &in->sin_addr);
        length = sizeof(sockaddr_in);
    }
    return storage;
}

void set_timeout(socket_type s, int seconds)
{
#ifdef _WIN32
    DWORD value = static_cast<DWORD>(seconds * 1000);
#else
    timeval value{seconds, 0};
#endif
    ::setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&value), sizeof(value));
    ::setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&value), sizeof(value));
}

// Kernel TCP client: send `data`, half-close, read the echo to EOF.
std::vector<std::byte> kernel_tcp_echo(const char* host, std::uint16_t port, const std::vector<std::byte>& data)
{
    socklen_t length = 0;
    const auto address = make_address(host, port, length);
    socket_type s = bad_socket;
    // Fresh addresses (IPv6 in particular) can take a moment to become usable.
    for (int attempt = 0; attempt < 50; ++attempt)
    {
        s = ::socket(address.ss_family, SOCK_STREAM, 0);
        REQUIRE(s != bad_socket);
        set_timeout(s, 10);
        if (::connect(s, reinterpret_cast<const sockaddr*>(&address), length) == 0)
        {
            break;
        }
        close_socket(s);
        s = bad_socket;
        std::this_thread::sleep_for(100ms);
    }
    REQUIRE_MESSAGE(s != bad_socket, "connect to ", host, " failed");
    std::thread writer([&] {
        std::size_t offset = 0;
        while (offset < data.size())
        {
            const auto n = ::send(s, reinterpret_cast<const char*>(data.data() + offset),
                                  static_cast<int>(std::min<std::size_t>(data.size() - offset, 65536)), 0);
            if (n <= 0)
            {
                break;
            }
            offset += static_cast<std::size_t>(n);
        }
#ifdef _WIN32
        ::shutdown(s, SD_SEND);
#else
        ::shutdown(s, SHUT_WR);
#endif
    });
    std::vector<std::byte> echoed;
    std::array<char, 65536> buffer{};
    for (;;)
    {
        const auto n = ::recv(s, buffer.data(), static_cast<int>(buffer.size()), 0);
        if (n <= 0)
        {
            break;
        }
        const auto* first = reinterpret_cast<const std::byte*>(buffer.data());
        echoed.insert(echoed.end(), first, first + n);
    }
    writer.join();
    close_socket(s);
    return echoed;
}

std::string kernel_udp_echo(const char* host, std::uint16_t port, std::string_view message)
{
    socklen_t length = 0;
    const auto address = make_address(host, port, length);
    socket_type s = ::socket(address.ss_family, SOCK_DGRAM, 0);
    REQUIRE(s != bad_socket);
    set_timeout(s, 2);
    std::string reply;
    for (int attempt = 0; attempt < 10 && reply.empty(); ++attempt)
    {
        ::sendto(s, message.data(), static_cast<int>(message.size()), 0, reinterpret_cast<const sockaddr*>(&address),
                 length);
        std::vector<char> buffer(65536);
        const auto n = ::recv(s, buffer.data(), static_cast<int>(buffer.size()), 0);
        if (n > 0)
        {
            reply.assign(buffer.data(), static_cast<std::size_t>(n));
        }
    }
    close_socket(s);
    return reply;
}

#if defined(__linux__)
// Linux UDP segmentation: one send() of `count` datagrams of `size` bytes (UDP_SEGMENT), which reaches the
// device as a single USO packet when offload is on. Returns how many echoed datagrams came back intact.
int kernel_udp_gso_echo(const char* host, std::uint16_t port, int count, int size)
{
    socklen_t length = 0;
    const auto address = make_address(host, port, length);
    socket_type s = ::socket(address.ss_family, SOCK_DGRAM, 0);
    REQUIRE(s != bad_socket);
    set_timeout(s, 2);
    REQUIRE(::connect(s, reinterpret_cast<const sockaddr*>(&address), length) == 0);
    const int segment = size;
    REQUIRE(::setsockopt(s, IPPROTO_UDP, 103 /* UDP_SEGMENT (SOL_UDP) */, &segment, sizeof(segment)) == 0);
    std::vector<char> data(static_cast<std::size_t>(count * size));
    for (std::size_t i = 0; i < data.size(); ++i)
    {
        data[i] = static_cast<char>('a' + (i / static_cast<std::size_t>(size)) % 26);
    }
    REQUIRE(::send(s, data.data(), data.size(), 0) == static_cast<ssize_t>(data.size()));
    int intact = 0;
    std::vector<char> buffer(65536);
    for (int i = 0; i < count; ++i)
    {
        const auto n = ::recv(s, buffer.data(), buffer.size(), 0);
        if (n != size)
        {
            break;
        }
        intact += buffer[0] == buffer[static_cast<std::size_t>(size - 1)] ? 1 : 0;
    }
    close_socket(s);
    return intact;
}
#endif

// Resolves `name` to IPv4 through the system resolver, retrying while new settings propagate.
std::string system_resolve(const char* name)
{
    const auto give_up = std::chrono::steady_clock::now() + 20s;
    while (std::chrono::steady_clock::now() < give_up)
    {
        addrinfo hints{};
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        addrinfo* result = nullptr;
        if (::getaddrinfo(name, nullptr, &hints, &result) == 0 && result)
        {
            char text[INET_ADDRSTRLEN] = {};
            ::inet_ntop(AF_INET, &reinterpret_cast<sockaddr_in*>(result->ai_addr)->sin_addr, text, sizeof(text));
            ::freeaddrinfo(result);
            if (std::string_view(text) == "10.78.0.99")
            {
                return text;
            }
        }
        std::this_thread::sleep_for(500ms);
    }
    return {};
}

device_config test_device_config()
{
    device_config config;
#if defined(__linux__) || defined(__FreeBSD__)
    config.name = "tautest0";
#elif defined(_WIN32)
    config.name = "tauEDGE-test";
#endif
    config.mtu = 1400;
    config.addresses = {*ip_prefix::parse("10.77.0.1/24"), *ip_prefix::parse("fd77::1/64")};
    config.routes = {*ip_prefix::parse("10.78.0.0/24"), *ip_prefix::parse("fd78::/64")};
    // Split DNS for tau.test, answered by the stack itself (10.78.0.53 is routed into the device). FreeBSD's
    // resolvconf only does a full tunnel.
#if !defined(__FreeBSD__)
    config.dns = dns_settings{{*ip_address::parse("10.78.0.53")}, {}, {"tau.test"}};
#endif
    return config;
}
} // namespace

// Needs root/administrator (and wintun.dll on Windows): set TAU_TUN_PRIVILEGED=1 to run.
TEST_CASE("kernel TCP and UDP through a real TUN device" * doctest::skip(!privileged()))
{
#ifdef _WIN32
    WSADATA wsa;
    REQUIRE(::WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
#endif
#if defined(__linux__)
    // With and without segmentation offload: the kernel hands over 64 KB TCP pieces and takes merged writes.
    for (const bool offload : {true, false})
#else
    for (const bool offload : {true})
#endif
    {
    CAPTURE(offload);
    auto config = test_device_config();
    config.offload = offload;
    auto dev = device::create(config);
    REQUIRE_MESSAGE(dev, (dev ? "" : dev.error().message()));
    MESSAGE("created ", dev->name(), " index ", dev->index(), " offload ", dev->statistics().offload);
    {
        echo_service service(*dev);
        std::mt19937 random(42);
        std::vector<std::byte> data(2 * 1024 * 1024);
        for (auto& b : data)
        {
            b = static_cast<std::byte>(random());
        }
        const auto progress = [](const char* step) {
            std::fprintf(stderr, "[device test] %s\n", step);
            std::fflush(stderr);
        };
        for (const char* host : {"10.78.0.5", "fd78::5"})
        {
            CAPTURE(host);
            progress(host);
            const auto echoed = kernel_tcp_echo(host, 7000, data);
            CHECK(echoed.size() == data.size());
            CHECK((echoed == data));
            CHECK(kernel_udp_echo(host, 5353, "hello tun") == "hello tun");
            // Larger than the 1400-byte MTU: the kernel fragments, the stack reassembles, and the echo is
            // fragmented by the stack and reassembled by the kernel.
            const std::string large(4000, 'z');
            CHECK(kernel_udp_echo(host, 5354, large) == large);
#if defined(__linux__)
            // 20 datagrams in one send(): with offload, one USO read and merged echo writes.
            CHECK(kernel_udp_gso_echo(host, 5355, 20, 1000) == 20);
#endif
        }
        CHECK(service.tcp_connections >= 2);
        CHECK(service.udp_datagrams >= 4);

        // Split DNS: the system resolver sends tau.test queries into the tunnel.
#if defined(__FreeBSD__)
        CHECK(dev->set_dns(dns_settings{{*ip_address::parse("10.78.0.53")}, {}, {"tau.test"}}).error() ==
              std::make_error_code(std::errc::operation_not_supported));
#else
        progress("split DNS");
        CHECK(system_resolve("probe.tau.test") == "10.78.0.99");
#endif
        // Full tunnel: every name goes to the tunnel's server.
        progress("full-tunnel DNS");
#if defined(__APPLE__)
        // Not configured through the system resolver on macOS (see device::set_dns).
        CHECK(dev->set_dns(dns_settings{{*ip_address::parse("10.78.0.53")}, {}, {}}).error() ==
              std::make_error_code(std::errc::operation_not_supported));
#else
        REQUIRE(dev->set_dns(dns_settings{{*ip_address::parse("10.78.0.53")}, {}, {}}));
        CHECK(system_resolve("full-tunnel-check.example") == "10.78.0.99");
#endif
        dev->clear_dns();
        progress("DNS reverted");
#if defined(__APPLE__) || defined(__FreeBSD__)
        CHECK(service.dns_queries >= 1);
#else
        CHECK(service.dns_queries >= 2);
#endif
    }
    const auto stats = dev->statistics();
    MESSAGE("offload reads ", stats.offload_reads, ", merged writes ", stats.offload_writes);
#if defined(__linux__)
    CHECK(stats.offload == offload);
    if (offload)
    {
        CHECK(stats.offload_reads > 0);
        CHECK(stats.offload_writes > 0);
    }
#endif
    dev->close();
    }
#ifdef _WIN32
    ::WSACleanup();
#endif
}
