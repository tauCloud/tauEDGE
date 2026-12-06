#include <doctest/doctest.h>

#include <tau/tun/device.hpp>
#include <tau/tun/route.hpp>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <random>
#include <string>
#include <thread>

#if defined(__APPLE__)
#include <TargetConditionals.h>
#endif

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
#include <netinet/in.h>
#include <sys/socket.h>
#include <cerrno>
#include <unistd.h>
using socket_type = int;
#endif

using namespace tau::tun;
using namespace std::chrono_literals;

namespace
{
ip_prefix prefix(const char* text)
{
    auto parsed = ip_prefix::parse(text);
    REQUIRE_MESSAGE(parsed, text);
    return *parsed;
}

ip_address address(const char* text)
{
    auto parsed = ip_address::parse(text);
    REQUIRE_MESSAGE(parsed, text);
    return *parsed;
}

ip_address random_address(std::mt19937_64& random, ip_version version)
{
    ip_address out;
    out.version = version;
    for (std::size_t i = 0; i < out.size(); ++i)
    {
        out.bytes[i] = static_cast<std::uint8_t>(random());
    }
    return out;
}

std::size_t covering(const std::vector<ip_prefix>& prefixes, const ip_address& a)
{
    std::size_t count = 0;
    for (const auto& p : prefixes)
    {
        count += p.contains(a) ? 1 : 0;
    }
    return count;
}

bool privileged()
{
    return std::getenv("TAU_TUN_PRIVILEGED") != nullptr;
}
} // namespace

TEST_CASE("subtract_prefixes")
{
    SUBCASE("one address out of everything")
    {
        const std::vector include{prefix("0.0.0.0/0"), prefix("::/0")};
        const std::vector exclude{prefix("9.9.9.9"), prefix("2620:fe::fe")};
        const auto result = subtract_prefixes(include, exclude);
        CHECK(result.size() == 32 + 128);
        CHECK(covering(result, address("9.9.9.9")) == 0);
        CHECK(covering(result, address("2620:fe::fe")) == 0);
        CHECK(covering(result, address("9.9.9.8")) == 1);
        CHECK(covering(result, address("9.9.9.10")) == 1);
        CHECK(covering(result, address("2620:fe::ff")) == 1);
        std::mt19937_64 random(7);
        for (int i = 0; i < 2000; ++i)
        {
            for (auto version : {ip_version::v4, ip_version::v6})
            {
                const auto a = random_address(random, version);
                const bool excluded = std::ranges::any_of(exclude, [&](const ip_prefix& e) { return e.contains(a); });
                CHECK(covering(result, a) == (excluded ? 0u : 1u));
            }
        }
    }
    SUBCASE("private ranges out of a full tunnel")
    {
        const std::vector include{prefix("0.0.0.0/0")};
        const std::vector exclude{prefix("10.0.0.0/8"), prefix("172.16.0.0/12"), prefix("192.168.0.0/16"),
                                  prefix("192.168.1.0/24")};
        const auto result = subtract_prefixes(include, exclude);
        std::mt19937_64 random(11);
        for (int i = 0; i < 5000; ++i)
        {
            const auto a = random_address(random, ip_version::v4);
            const bool excluded = std::ranges::any_of(exclude, [&](const ip_prefix& e) { return e.contains(a); });
            CHECK(covering(result, a) == (excluded ? 0u : 1u));
        }
        CHECK(covering(result, address("172.32.0.1")) == 1);
        CHECK(covering(result, address("172.31.255.255")) == 0);
    }
    SUBCASE("normalization")
    {
        // Host bits are cleared and prefixes inside others are dropped.
        const std::vector include{prefix("10.1.2.3/8"), prefix("10.1.0.0/16"), prefix("192.0.2.0/24")};
        const auto result = subtract_prefixes(include, {});
        REQUIRE(result.size() == 2);
        CHECK(result[0].to_string() == "10.0.0.0/8");
        CHECK(result[1].to_string() == "192.0.2.0/24");
    }
    SUBCASE("exclusions that cover, miss or belong to the other family")
    {
        const std::vector include{prefix("10.1.0.0/16")};
        CHECK(subtract_prefixes(include, std::vector{prefix("10.0.0.0/8")}).empty());
        const auto unchanged = subtract_prefixes(include, std::vector{prefix("10.2.0.0/16"), prefix("::/0")});
        REQUIRE(unchanged.size() == 1);
        CHECK(unchanged[0] == include[0]);
        const auto half = subtract_prefixes(include, std::vector{prefix("10.1.128.0/17")});
        REQUIRE(half.size() == 1);
        CHECK(half[0].to_string() == "10.1.0.0/17");
    }
}

TEST_CASE("default_interface")
{
#if defined(__ANDROID__) || (defined(__APPLE__) && !TARGET_OS_OSX)
    CHECK(default_interface(ip_version::v4).error() == std::make_error_code(std::errc::operation_not_supported));
#else
    auto v4 = default_interface(ip_version::v4);
    if (!v4)
    {
        // A machine without a network has no default route; CI runners do.
        REQUIRE_MESSAGE(!privileged(), v4.error().message());
        CHECK(v4.error() == std::make_error_code(std::errc::network_unreachable));
        return;
    }
    MESSAGE("IPv4 default route: ", v4->name, " index ", v4->index,
            " via ", v4->gateway ? v4->gateway->to_string() : std::string("(on-link)"));
    CHECK(v4->index != 0);
    CHECK_FALSE(v4->name.empty());
    if (v4->gateway)
    {
        CHECK(v4->gateway->version == ip_version::v4);
    }
    // Skipping that interface finds another default route or none.
    auto other = default_interface(ip_version::v4, v4->index);
    CHECK((other ? other->index != v4->index : other.error() == std::make_error_code(std::errc::network_unreachable)));
    auto v6 = default_interface(ip_version::v6);
    MESSAGE("IPv6 default route: ", v6 ? v6->name : v6.error().message());
#endif
}

TEST_CASE("route_monitor never blocks")
{
#if defined(__ANDROID__) || (defined(__APPLE__) && !TARGET_OS_OSX)
    CHECK_FALSE(route_monitor::create());
#else
    auto monitor = route_monitor::create();
    REQUIRE_MESSAGE(monitor, (monitor ? "" : monitor.error().message()));
    (void)monitor->drain();
    auto moved = std::move(*monitor);
    (void)moved.drain();
#endif
}

#if !defined(__ANDROID__) && !(defined(__APPLE__) && !TARGET_OS_OSX)
namespace
{
#ifdef _WIN32
constexpr socket_type bad_socket = INVALID_SOCKET;
void close_socket(socket_type s)
{
    ::closesocket(s);
}
#else
constexpr socket_type bad_socket = -1;
void close_socket(socket_type s)
{
    ::close(s);
}
#endif

// The source address the kernel picks for `host`, i.e. which route it takes. Connecting a UDP socket sends
// nothing, so this does not disturb whatever the routes now capture.
std::string source_for(const char* host, const std::function<void(socket_type, ip_version)>& prepare = {})
{
    sockaddr_storage storage{};
    socklen_t length = 0;
    ip_version version = ip_version::v4;
    if (std::strchr(host, ':'))
    {
        auto* in6 = reinterpret_cast<sockaddr_in6*>(&storage);
        in6->sin6_family = AF_INET6;
        in6->sin6_port = htons(443);
        ::inet_pton(AF_INET6, host, &in6->sin6_addr);
        length = sizeof(sockaddr_in6);
        version = ip_version::v6;
    }
    else
    {
        auto* in = reinterpret_cast<sockaddr_in*>(&storage);
        in->sin_family = AF_INET;
        in->sin_port = htons(443);
        ::inet_pton(AF_INET, host, &in->sin_addr);
        length = sizeof(sockaddr_in);
    }
    socket_type s = ::socket(storage.ss_family, SOCK_DGRAM, 0);
    REQUIRE(s != bad_socket);
    if (prepare)
    {
        prepare(s, version);
    }
    std::string result;
    if (::connect(s, reinterpret_cast<const sockaddr*>(&storage), length) != 0)
    {
#ifdef _WIN32
        result = "(connect error " + std::to_string(::WSAGetLastError()) + ")";
#else
        result = std::string("(connect: ") + std::strerror(errno) + ")";
#endif
    }
    else
    {
        sockaddr_storage local{};
        socklen_t local_length = sizeof(local);
        if (::getsockname(s, reinterpret_cast<sockaddr*>(&local), &local_length) == 0)
        {
            char text[INET6_ADDRSTRLEN] = {};
            const void* raw = local.ss_family == AF_INET6
                                  ? static_cast<const void*>(&reinterpret_cast<sockaddr_in6*>(&local)->sin6_addr)
                                  : static_cast<const void*>(&reinterpret_cast<sockaddr_in*>(&local)->sin_addr);
            ::inet_ntop(local.ss_family, raw, text, sizeof(text));
            result = text;
        }
    }
    close_socket(s);
    return result;
}

bool routed(const std::string& source)
{
    return !source.empty() && !source.starts_with('(');
}

#if defined(__linux__)
std::string command_output(const char* command)
{
    std::string out;
    if (FILE* pipe = ::popen(command, "r"))
    {
        char buffer[512];
        while (std::fgets(buffer, sizeof(buffer), pipe))
        {
            out += buffer;
        }
        ::pclose(pipe);
    }
    return out;
}
#endif

void check_full_tunnel(const device_config& config, const egress_interface& physical)
{
    std::fprintf(stderr, "[full tunnel] %s\n", config.policy_routing ? "policy routing" : "/1 halves");
    std::fflush(stderr);
    auto monitor = route_monitor::create();
    REQUIRE(monitor);
    (void)monitor->drain();

    // From here until close() every unbound socket on this machine routes into a device nobody reads. Keep the
    // window short and send nothing: the runner's own connections just retransmit afterwards.
    auto dev = device::create(config);
    REQUIRE_MESSAGE(dev, (dev ? "" : dev.error().message()));
    // What a caller does after route_monitor reports a change (here nothing changed: it re-pins the same route).
    const auto pinned = dev->update_egress();
    CHECK_MESSAGE(!pinned, pinned.message());
    const auto v4_inside = source_for("1.1.1.1");
    const auto v4_excluded = source_for("9.9.9.9");
#if defined(__FreeBSD__)
    // No per-socket interface binding on FreeBSD: the tunnel's own traffic relies on excluded routes.
    const auto v4_bound = source_for("9.9.9.9", [&](socket_type s, ip_version family) {
        CHECK(bind_to_interface(static_cast<native_socket>(s), family, physical.index) ==
              std::make_error_code(std::errc::operation_not_supported));
    });
#else
    const auto v4_bound = source_for("1.1.1.1", [&](socket_type s, ip_version family) {
        CHECK_FALSE(bind_to_interface(static_cast<native_socket>(s), family, physical.index));
    });
#endif
#if defined(__linux__)
    std::string v4_marked;
    if (config.policy_routing)
    {
        v4_marked = source_for("1.1.1.1", [&](socket_type s, ip_version) {
            CHECK_FALSE(set_socket_mark(s, config.policy_routing->fwmark));
        });
    }
#endif
    const auto v6_inside = source_for("2606:4700:4700::1111");
    auto still_default = default_interface(ip_version::v4, dev->index());
    bool changed = false;
    for (int i = 0; i < 40 && !changed; ++i)
    {
        changed = monitor->drain();
        if (!changed)
        {
            std::this_thread::sleep_for(50ms);
        }
    }
#if defined(__APPLE__)
    if (!routed(v4_bound))
    {
        // What the scoped lookup saw.
        const auto command = "route -n get -ifscope " + physical.name + " 1.1.1.1; netstat -rn -f inet | grep -v utun";
        std::system(command.c_str());
    }
#endif
    dev->close();

    CHECK(v4_inside == "10.79.0.1");
    CHECK(v6_inside == "fd79::1");
    CHECK(v4_excluded != "10.79.0.1");
    CHECK_MESSAGE(routed(v4_excluded), v4_excluded);
    CHECK(v4_bound != "10.79.0.1");
    CHECK_MESSAGE(routed(v4_bound), v4_bound);
#if defined(__linux__)
    if (config.policy_routing)
    {
        CHECK(v4_marked != "10.79.0.1");
        CHECK_MESSAGE(routed(v4_marked), v4_marked);
    }
#endif
    // The tunnel's routes do not hide the system's default route.
    REQUIRE_MESSAGE(still_default, still_default.error().message());
    CHECK(still_default->index == physical.index);
    CHECK(changed);
}
} // namespace

namespace
{
// Routes changed on a live device: added, excluded and removed, checked by the source address the kernel picks.
// Uses the benchmarking range 198.18.0.0/15 and documentation IPv6 space, so nothing else is disturbed.
void check_set_routes(device_config config)
{
    std::fprintf(stderr, "[set_routes] %s\n", config.policy_routing ? "policy routing" : "main table");
    std::fflush(stderr);
    config.addresses = {prefix("10.79.1.1/24"), prefix("fd79:1::1/64")};
    config.routes = {prefix("198.18.0.0/24")};
    auto dev = device::create(config);
    REQUIRE_MESSAGE(dev, (dev ? "" : dev.error().message()));
    CHECK(source_for("198.18.0.6") == "10.79.1.1");
    CHECK(source_for("198.18.1.6") != "10.79.1.1");

    // Grow the IPv4 route, exclude one address, add IPv6.
    auto error = dev->set_routes({prefix("198.18.0.0/23"), prefix("2001:db8:79::/48")}, {prefix("198.18.0.5")});
    REQUIRE_MESSAGE(!error, error.message());
    CHECK(dev->installed_routes().size() == 32 - 23 + 1);
    CHECK(source_for("198.18.0.6") == "10.79.1.1");
    CHECK(source_for("198.18.1.6") == "10.79.1.1");
    CHECK(source_for("198.18.0.5") != "10.79.1.1");
    CHECK(source_for("2001:db8:79::7") == "fd79:1::1");
#if defined(__linux__)
    if (config.policy_routing)
    {
        // The IPv6 rules came with the first IPv6 route.
        CHECK(command_output("ip -6 rule show").find("7461") != std::string::npos);
    }
#endif

    // Remove everything.
    error = dev->set_routes({}, {});
    REQUIRE_MESSAGE(!error, error.message());
    CHECK(dev->installed_routes().empty());
    CHECK(source_for("198.18.0.6") != "10.79.1.1");
    CHECK(source_for("2001:db8:79::7") != "fd79:1::1");
#if defined(__linux__)
    if (config.policy_routing)
    {
        CHECK(command_output("ip -4 rule show; ip -6 rule show").find("7461") == std::string::npos);
    }
#endif
    // Same set again: nothing to do.
    CHECK_FALSE(dev->set_routes({}, {prefix("198.18.0.5")}));
    dev->close();
}
} // namespace

TEST_CASE("set_routes changes the routes of a live device" * doctest::skip(!privileged()))
{
#ifdef _WIN32
    WSADATA wsa;
    REQUIRE(::WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
#endif
    device_config config;
#if defined(__linux__)
    config.name = "tautest2";
#elif defined(_WIN32)
    config.name = "tauEDGE-routes";
#endif
    config.mtu = 1400;
    check_set_routes(config);
#if defined(__linux__)
    config.policy_routing = linux_policy_routing{};
    check_set_routes(config);
#endif
    // Adopted descriptors leave routes to the system VPN framework.
#ifndef _WIN32
    int pipe_fds[2];
    REQUIRE(::pipe(pipe_fds) == 0);
    auto adopted = device::adopt(pipe_fds[0], framing::none, 1500, true);
    REQUIRE(adopted);
    CHECK(adopted->set_routes({prefix("198.18.0.0/24")}, {}) == std::make_error_code(std::errc::operation_not_supported));
    ::close(pipe_fds[1]);
#endif
#ifdef _WIN32
    ::WSACleanup();
#endif
}

// Routes everything into a device for well under a second: needs root/administrator, like the device test.
TEST_CASE("full tunnel: /0 routes, exclusions and the tunnel's own sockets" * doctest::skip(!privileged()))
{
#ifdef _WIN32
    WSADATA wsa;
    REQUIRE(::WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
#endif
    auto physical = default_interface(ip_version::v4);
    REQUIRE_MESSAGE(physical, physical.error().message());

    device_config config;
#if defined(__linux__)
    config.name = "tautest1";
#elif defined(_WIN32)
    config.name = "tauEDGE-full";
#endif
    config.mtu = 1400;
    config.addresses = {prefix("10.79.0.1/24"), prefix("fd79::1/64")};
    config.routes = {prefix("0.0.0.0/0"), prefix("::/0")};
    config.excluded_routes = {prefix("9.9.9.9")};
    check_full_tunnel(config, *physical);

#if defined(__linux__)
    // A stale rule from a process that crashed is replaced, and nothing is left after close().
    REQUIRE(std::system("ip -4 rule add not fwmark 0x7461 table 29793 priority 7462") == 0);
    config.policy_routing = linux_policy_routing{};
    check_full_tunnel(config, *physical);
    const auto rules = command_output("ip -4 rule show; ip -6 rule show");
    CHECK_MESSAGE(rules.find("29793") == std::string::npos, rules);
    CHECK_MESSAGE(rules.find("7461:") == std::string::npos, rules);
#else
    config.policy_routing = linux_policy_routing{};
    CHECK(device::create(config).error() == std::make_error_code(std::errc::operation_not_supported));
#endif
#ifdef _WIN32
    ::WSACleanup();
#endif
}
#endif
