#include <doctest/doctest.h>

#include <tau/tun/packet.hpp>
#include <tau/tun/stack.hpp>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <format>
#include <functional>
#include <random>
#include <string_view>
#include <vector>

using namespace tau::tun;
using namespace std::chrono_literals;

namespace
{
bool tracing()
{
    static const bool enabled = std::getenv("TAU_TUN_TRACE") != nullptr;
    return enabled;
}

std::string describe(const std::vector<std::byte>& packet)
{
    auto ip = parse_ip(packet);
    if (!ip)
    {
        return "invalid";
    }
    if (ip->protocol != ip_protocol::tcp)
    {
        return std::format("proto {}", ip->protocol);
    }
    auto seg = parse_tcp(*ip);
    if (!seg)
    {
        return "bad tcp";
    }
    std::string flags;
    for (auto [bit, name] : {std::pair{tcp_flag::syn, 'S'}, {tcp_flag::ack, '.'}, {tcp_flag::fin, 'F'},
                             {tcp_flag::rst, 'R'}, {tcp_flag::psh, 'P'}})
    {
        if (seg->has(bit))
        {
            flags += name;
        }
    }
    return std::format("{:<4} seq={} ack={} len={} win={}", flags, seg->seq, seg->ack, seg->payload.size(),
                       seg->window);
}

// Two stacks joined by a simulated link. Stack A plays the device's kernel (active opener); stack B is the
// TUN-side stack that terminates connections. Time is simulated: steps jump to the next delivery or timer.
struct network
{
    struct side
    {
        stack net;
        std::vector<stack_event> events;
        std::function<void(const stack_event&)> on_event;
    };
    struct in_flight
    {
        time_point at;
        std::uint64_t order;
        bool to_b;
        std::vector<std::byte> packet;
    };

    side a;
    side b;
    time_point now{};
    std::chrono::microseconds latency{1000};
    double loss = 0;
    double reorder = 0;
    std::mt19937_64 rng{7};
    std::uniform_real_distribution<double> chance{0.0, 1.0};
    std::vector<in_flight> wire;
    std::uint64_t sequence = 0;
    /// Return false to drop a packet (after loss/reorder).
    std::function<bool(bool to_b, const std::vector<std::byte>&)> filter;

    network(stack_config config_a, stack_config config_b)
        : a{stack(with_seed(config_a, 1)), {}, {}}
        , b{stack(with_seed(config_b, 2)), {}, {}}
    {
    }

    static stack_config with_seed(stack_config config, std::uint64_t seed)
    {
        config.seed = seed;
        return config;
    }

    void collect(side& from, bool to_b)
    {
        while (auto packet = from.net.pop_output())
        {
            if (tracing())
            {
                std::fprintf(stderr, "%8lld %s %s\n",
                             static_cast<long long>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                                        now.time_since_epoch())
                                                        .count()),
                             to_b ? "A->B" : "B->A", describe(*packet).c_str());
            }
            if (filter && !filter(to_b, *packet))
            {
                continue;
            }
            if (loss > 0 && chance(rng) < loss)
            {
                continue;
            }
            auto delay = latency;
            if (reorder > 0 && chance(rng) < reorder)
            {
                delay += 3ms;
            }
            wire.push_back({now + delay, sequence++, to_b, std::move(*packet)});
        }
        while (auto event = from.net.pop_event())
        {
            if (tracing())
            {
                std::fprintf(stderr, "         %s event %d conn %llu\n", to_b ? "A" : "B", static_cast<int>(event->type),
                             static_cast<unsigned long long>(event->connection));
            }
            from.events.push_back(*event);
            if (from.on_event)
            {
                from.on_event(from.events.back());
            }
        }
    }

    void collect_all()
    {
        // Event handlers may queue more output; loop until both sides are quiet.
        for (int round = 0; round < 64; ++round)
        {
            const auto before = wire.size();
            collect(a, true);
            collect(b, false);
            if (wire.size() == before)
            {
                break;
            }
        }
    }

    bool step(time_point limit)
    {
        collect_all();
        std::optional<time_point> next;
        for (const auto& f : wire)
        {
            next = next ? std::min(*next, f.at) : f.at;
        }
        for (auto deadline : {a.net.next_deadline(), b.net.next_deadline()})
        {
            if (deadline)
            {
                next = next ? std::min(*next, *deadline) : *deadline;
            }
        }
        if (!next || *next > limit)
        {
            return false;
        }
        now = std::max(now, *next);
        std::ranges::sort(wire, [](const in_flight& x, const in_flight& y) {
            return x.at != y.at ? x.at < y.at : x.order < y.order;
        });
        std::vector<in_flight> due;
        while (!wire.empty() && wire.front().at <= now)
        {
            due.push_back(std::move(wire.front()));
            wire.erase(wire.begin());
        }
        for (auto& f : due)
        {
            (f.to_b ? b : a).net.input(f.packet, now);
        }
        a.net.advance(now);
        b.net.advance(now);
        collect_all();
        return true;
    }

    template <class Predicate>
    bool run_until(Predicate done, std::chrono::milliseconds budget = 60s)
    {
        const auto limit = now + budget;
        while (!done())
        {
            if (!step(limit))
            {
                return done();
            }
        }
        return true;
    }

    void run_for(std::chrono::milliseconds duration)
    {
        const auto limit = now + duration;
        while (step(limit))
        {
        }
        now = limit;
    }
};

stack_config seeded_config()
{
    stack_config config;
    config.seed = 1;
    return config;
}

tcp_header header_of(std::uint32_t seq, std::uint32_t ack, std::uint8_t flags, std::uint16_t window = 0)
{
    tcp_header header;
    header.seq = seq;
    header.ack = ack;
    header.flags = flags;
    header.window = window;
    return header;
}

const endpoint client{*ip_address::parse("10.0.0.2"), 40000};
const endpoint server{*ip_address::parse("93.184.216.34"), 443};
const endpoint client6{*ip_address::parse("fd00::2"), 40000};
const endpoint server6{*ip_address::parse("2001:db8::1"), 443};

std::span<const std::byte> bytes_of(std::string_view text)
{
    return std::as_bytes(std::span(text.data(), text.size()));
}

std::vector<std::byte> pattern(std::size_t size, std::uint32_t seed)
{
    std::vector<std::byte> out(size);
    std::mt19937 generator(seed);
    for (auto& b : out)
    {
        b = static_cast<std::byte>(generator());
    }
    return out;
}

bool has_event(const network::side& side, stack_event::kind kind)
{
    return std::ranges::any_of(side.events, [&](const stack_event& e) { return e.type == kind; });
}

std::optional<stack_event> find_event(const network::side& side, stack_event::kind kind)
{
    auto it = std::ranges::find_if(side.events, [&](const stack_event& e) { return e.type == kind; });
    return it == side.events.end() ? std::nullopt : std::optional(*it);
}

// Reads everything available on `id` into `sink`.
void drain(stack& net, connection_id id, std::vector<std::byte>& sink, time_point now)
{
    std::array<std::byte, 8192> buffer{};
    while (const auto n = net.tcp_receive(id, buffer, now))
    {
        sink.insert(sink.end(), buffer.begin(), buffer.begin() + static_cast<std::ptrdiff_t>(n));
    }
}

// A bulk transfer that keeps refilling the send buffer from `data` until it is all queued, then shuts down.
struct sender
{
    std::vector<std::byte> data;
    std::size_t offset = 0;
    bool shutdown = false;

    void pump(stack& net, connection_id id, time_point now)
    {
        while (offset < data.size())
        {
            const auto n = net.tcp_send(id, std::span(data).subspan(offset), now);
            if (n == 0)
            {
                return;
            }
            offset += n;
        }
        if (!shutdown)
        {
            shutdown = true;
            net.tcp_shutdown(id, now);
        }
    }
};

struct transfer_result
{
    std::vector<std::byte> at_b; // what B received from A
    std::vector<std::byte> at_a; // what A received from B
    bool a_closed = false;
    bool b_closed = false;
    close_reason a_reason = close_reason::normal;
    close_reason b_reason = close_reason::normal;
};

// Full-duplex transfer: A sends `from_a`, B sends `from_b`, both shut down when done.
transfer_result transfer(network& net, const endpoint& local, const endpoint& remote, std::vector<std::byte> from_a,
                         std::vector<std::byte> from_b, std::chrono::milliseconds budget = 120s)
{
    transfer_result result;
    sender send_a{std::move(from_a)};
    sender send_b{std::move(from_b)};
    connection_id b_id = 0;

    net.b.on_event = [&](const stack_event& e) {
        switch (e.type)
        {
        case stack_event::kind::tcp_incoming:
            b_id = e.connection;
            net.b.net.tcp_accept(e.connection, net.now);
            break;
        case stack_event::kind::tcp_established:
        case stack_event::kind::tcp_writable:
            send_b.pump(net.b.net, b_id, net.now);
            break;
        case stack_event::kind::tcp_readable:
            drain(net.b.net, b_id, result.at_b, net.now);
            break;
        case stack_event::kind::tcp_closed:
            result.b_closed = true;
            result.b_reason = e.reason;
            break;
        default:
            break;
        }
    };
    auto connected = net.a.net.tcp_connect(remote, local, net.now);
    REQUIRE(connected);
    const auto a_id = *connected;
    net.a.on_event = [&](const stack_event& e) {
        switch (e.type)
        {
        case stack_event::kind::tcp_established:
        case stack_event::kind::tcp_writable:
            send_a.pump(net.a.net, a_id, net.now);
            break;
        case stack_event::kind::tcp_readable:
            drain(net.a.net, a_id, result.at_a, net.now);
            break;
        case stack_event::kind::tcp_closed:
            result.a_closed = true;
            result.a_reason = e.reason;
            break;
        default:
            break;
        }
    };
    net.run_until([&] { return result.a_closed && result.b_closed; }, budget);
    return result;
}
} // namespace

TEST_CASE("handshake, echo and graceful close")
{
    network net({}, {});
    // A connects to `server` from `client`: A's local is the client, its remote is the server.
    auto result = transfer(net, server, client, std::vector<std::byte>(bytes_of("ping").begin(), bytes_of("ping").end()),
                           std::vector<std::byte>(bytes_of("pong!").begin(), bytes_of("pong!").end()));
    CHECK(result.a_closed);
    CHECK(result.b_closed);
    CHECK(result.a_reason == close_reason::normal);
    CHECK(result.b_reason == close_reason::normal);
    CHECK((result.at_b == std::vector<std::byte>(bytes_of("ping").begin(), bytes_of("ping").end())));
    CHECK((result.at_a == std::vector<std::byte>(bytes_of("pong!").begin(), bytes_of("pong!").end())));

    const auto incoming = find_event(net.b, stack_event::kind::tcp_incoming);
    REQUIRE(incoming);
    CHECK(incoming->source == client);
    CHECK(incoming->destination == server);

    // TIME-WAIT drains.
    net.run_for(65s);
    CHECK(net.a.net.statistics().tcp_connections == 0);
    CHECK(net.b.net.statistics().tcp_connections == 0);
}

TEST_CASE("IPv6 transfer")
{
    network net({}, {});
    auto data = pattern(200'000, 3);
    auto result = transfer(net, server6, client6, data, {});
    CHECK(result.a_closed);
    CHECK(result.b_closed);
    CHECK((result.at_b == data));
}

TEST_CASE("bulk transfer in both directions over a lossy, reordering link")
{
    network net({}, {});
    net.loss = 0.02;
    net.reorder = 0.05;
    auto up = pattern(1'500'000, 11);
    auto down = pattern(900'000, 12);
    auto result = transfer(net, server, client, up, down, 600s);
    CHECK(result.a_closed);
    CHECK(result.b_closed);
    CHECK(result.a_reason == close_reason::normal);
    CHECK(result.b_reason == close_reason::normal);
    CHECK(result.at_b.size() == up.size());
    CHECK((result.at_b == up));
    CHECK((result.at_a == down));
    CHECK(net.a.net.statistics().tcp_retransmissions > 0);
}

TEST_CASE("window scaling lets a large receive buffer fill the pipe")
{
    stack_config config;
    config.tcp.receive_buffer = 4 * 1024 * 1024;
    config.tcp.send_buffer = 4 * 1024 * 1024;
    network net(config, config);
    net.latency = 25ms; // 50 ms RTT
    auto data = pattern(8 * 1024 * 1024, 5);
    const auto start = net.now;
    auto result = transfer(net, server, client, data, {});
    REQUIRE((result.at_b == data));
    // A 64 KiB window would need over 6 s (128 RTTs); scaling and slow start finish far sooner.
    CHECK(net.now - start < 3s);
}

TEST_CASE("a receiver that stops reading closes the window without timing out")
{
    stack_config small;
    small.tcp.receive_buffer = 16 * 1024;
    network net({}, small);
    connection_id b_id = 0;
    bool b_reading = false;
    std::vector<std::byte> received;
    net.b.on_event = [&](const stack_event& e) {
        if (e.type == stack_event::kind::tcp_incoming)
        {
            b_id = e.connection;
            net.b.net.tcp_accept(e.connection, net.now);
        }
        else if (e.type == stack_event::kind::tcp_readable && b_reading)
        {
            drain(net.b.net, b_id, received, net.now);
        }
    };
    auto a_id = *net.a.net.tcp_connect(client, server, net.now);
    sender send{pattern(200'000, 9)};
    bool a_closed = false;
    net.a.on_event = [&](const stack_event& e) {
        if (e.type == stack_event::kind::tcp_established || e.type == stack_event::kind::tcp_writable)
        {
            send.pump(net.a.net, a_id, net.now);
        }
        if (e.type == stack_event::kind::tcp_closed)
        {
            a_closed = true;
        }
    };
    // Ten simulated minutes with a full receive buffer: persist probes, no RTO abort.
    net.run_for(600'000ms);
    CHECK_FALSE(a_closed);
    CHECK(net.b.net.tcp_readable(b_id) == 16 * 1024);
    // Everything was queued and FIN requested; the FIN waits behind the closed window.
    CHECK(net.a.net.tcp_get_state(a_id) == tcp_state::fin_wait_1);

    b_reading = true;
    drain(net.b.net, b_id, received, net.now);
    net.run_until([&] { return received.size() == send.data.size(); }, 600s);
    CHECK((received == send.data));
}

TEST_CASE("rejecting a SYN refuses the connection")
{
    network net({}, {});
    net.b.on_event = [&](const stack_event& e) {
        if (e.type == stack_event::kind::tcp_incoming)
        {
            net.b.net.tcp_reject(e.connection);
        }
    };
    auto a_id = *net.a.net.tcp_connect(client, server, net.now);
    net.run_until([&] { return has_event(net.a, stack_event::kind::tcp_closed); });
    auto closed = find_event(net.a, stack_event::kind::tcp_closed);
    REQUIRE(closed);
    CHECK(closed->connection == a_id);
    CHECK(closed->reason == close_reason::refused);
    CHECK_FALSE(has_event(net.b, stack_event::kind::tcp_closed));
}

TEST_CASE("auto_accept completes the handshake without the application")
{
    stack_config config;
    config.tcp.auto_accept = true;
    network net({}, config);
    (void)net.a.net.tcp_connect(client, server, net.now);
    net.run_until([&] {
        return has_event(net.a, stack_event::kind::tcp_established) &&
               has_event(net.b, stack_event::kind::tcp_established);
    });
    CHECK(has_event(net.b, stack_event::kind::tcp_incoming));
    CHECK(has_event(net.b, stack_event::kind::tcp_established));
}

TEST_CASE("an unanswered SYN times out and a pending accept expires")
{
    stack_config fast;
    fast.tcp.syn_retries = 2;
    fast.tcp.accept_timeout = 5s;
    network net(fast, fast);
    // B never accepts: A retries its SYN, B's pending entry expires.
    auto a_id = *net.a.net.tcp_connect(client, server, net.now);
    net.run_until([&] { return has_event(net.a, stack_event::kind::tcp_closed); }, 120s);
    auto closed = find_event(net.a, stack_event::kind::tcp_closed);
    REQUIRE(closed);
    CHECK(closed->connection == a_id);
    CHECK(closed->reason == close_reason::timeout);
    net.run_until([&] { return has_event(net.b, stack_event::kind::tcp_closed); }, 120s);
    const auto b_closed = find_event(net.b, stack_event::kind::tcp_closed);
    REQUIRE(b_closed);
    CHECK(b_closed->reason == close_reason::timeout);
}

TEST_CASE("a dead peer is detected by retransmission timeout")
{
    stack_config fast;
    fast.tcp.max_retransmissions = 4;
    network net(fast, fast);
    connection_id b_id = 0;
    net.b.on_event = [&](const stack_event& e) {
        if (e.type == stack_event::kind::tcp_incoming)
        {
            b_id = e.connection;
            net.b.net.tcp_accept(e.connection, net.now);
        }
    };
    auto a_id = *net.a.net.tcp_connect(client, server, net.now);
    net.run_until([&] { return has_event(net.b, stack_event::kind::tcp_established); });
    bool cut = true;
    net.filter = [&](bool to_b, const std::vector<std::byte>&) { return !(cut && !to_b); }; // B -> A lost
    auto data = pattern(10'000, 1);
    CHECK(net.a.net.tcp_send(a_id, data, net.now) == data.size());
    net.run_until([&] { return has_event(net.a, stack_event::kind::tcp_closed); }, 600s);
    auto closed = find_event(net.a, stack_event::kind::tcp_closed);
    REQUIRE(closed);
    CHECK(closed->reason == close_reason::timeout);
    // A sent RST when giving up; B (whose packets were lost, but which still hears A) is reset.
    net.run_until([&] { return has_event(net.b, stack_event::kind::tcp_closed); }, 10s);
    const auto b_closed = find_event(net.b, stack_event::kind::tcp_closed);
    REQUIRE(b_closed);
    CHECK(b_closed->reason == close_reason::reset);
    (void)b_id;
}

TEST_CASE("closing a handle with unread data resets the peer")
{
    network net({}, {});
    connection_id b_id = 0;
    net.b.on_event = [&](const stack_event& e) {
        if (e.type == stack_event::kind::tcp_incoming)
        {
            b_id = e.connection;
            net.b.net.tcp_accept(e.connection, net.now);
        }
    };
    auto a_id = *net.a.net.tcp_connect(client, server, net.now);
    net.run_until([&] { return has_event(net.b, stack_event::kind::tcp_established); });
    net.a.net.tcp_send(a_id, bytes_of("unread"), net.now);
    net.run_until([&] { return net.b.net.tcp_readable(b_id) == 6; });
    net.b.net.tcp_close(b_id, net.now);
    net.run_until([&] { return has_event(net.a, stack_event::kind::tcp_closed); });
    const auto a_closed = find_event(net.a, stack_event::kind::tcp_closed);
    REQUIRE(a_closed);
    CHECK(a_closed->reason == close_reason::reset);
    CHECK(net.b.net.statistics().tcp_connections == 0);
}

TEST_CASE("segments for unknown flows are answered with RST")
{
    stack net(seeded_config());
    std::vector<std::byte> packet;
    build_tcp(packet, client, server, header_of(100, 5000, tcp_flag::ack, 1000),
              bytes_of("x"));
    net.input(packet, {});
    auto reply = net.pop_output();
    REQUIRE(reply);
    auto ip = parse_ip(*reply);
    REQUIRE(ip);
    auto seg = parse_tcp(*ip);
    REQUIRE(seg);
    CHECK(seg->has(tcp_flag::rst));
    CHECK(seg->seq == 5000);
    CHECK(ip->source == server.address);
    CHECK(seg->destination_port == client.port);

    // An RST is never answered.
    build_tcp(packet, client, server, header_of(1, 0, tcp_flag::rst), {});
    net.input(packet, {});
    CHECK_FALSE(net.pop_output());
}

TEST_CASE("UDP datagrams in and out, ICMP echo")
{
    stack net(seeded_config());
    std::vector<std::byte> packet;
    build_udp(packet, client, server, bytes_of("query"));
    net.input(packet, {});
    auto event = net.pop_event();
    REQUIRE(event);
    CHECK(event->type == stack_event::kind::udp_datagram);
    CHECK(event->source == client);
    CHECK(event->destination == server);
    CHECK(event->payload.size() == 5);

    CHECK(net.udp_send(server, client, bytes_of("answer")));
    auto reply = net.pop_output();
    REQUIRE(reply);
    auto ip = parse_ip(*reply);
    REQUIRE(ip);
    auto udp = parse_udp(*ip);
    REQUIRE(udp);
    CHECK(udp->destination_port == client.port);
    CHECK(udp->payload.size() == 6);
    std::vector<std::byte> big(1500);
    CHECK_FALSE(net.udp_send(server, client, big));

    using namespace std::string_view_literals;
    build_icmp(packet, client6.address, server6.address, 128, 0, bytes_of("\x00\x01\x00\x02hi"sv));
    net.input(packet, {});
    reply = net.pop_output();
    REQUIRE(reply);
    ip = parse_ip(*reply);
    REQUIRE(ip);
    CHECK(ip->source == server6.address);
    auto icmp = parse_icmp(*ip);
    REQUIRE(icmp);
    CHECK(icmp->type == 129);
    CHECK(icmp->body.size() == 6);
}

TEST_CASE("malformed, fragmented and unsupported packets are counted")
{
    stack net(seeded_config());
    std::vector<std::byte> garbage{std::byte{0x45}, std::byte{0}};
    net.input(garbage, {});
    std::vector<std::byte> packet;
    build_udp(packet, client, server, bytes_of("x"));
    packet[9] = std::byte{47}; // GRE; fix the header checksum
    packet[10] = packet[11] = std::byte{0};
    const auto sum = checksum_fold(checksum_partial(std::span(packet).first(20)));
    packet[10] = static_cast<std::byte>(sum >> 8);
    packet[11] = static_cast<std::byte>(sum);
    net.input(packet, {});
    CHECK(net.statistics().dropped_malformed == 1);
    CHECK(net.statistics().dropped_unsupported == 1);
    CHECK_FALSE(net.pop_event());
}

TEST_CASE("randomized links: many seeds, loss and reordering rates")
{
    struct profile
    {
        double loss;
        double reorder;
        std::chrono::microseconds latency;
    };
    const profile profiles[] = {
        {0.0, 0.0, 200us}, {0.01, 0.0, 1ms}, {0.05, 0.1, 2ms}, {0.10, 0.2, 5ms}, {0.0, 0.3, 1ms}, {0.2, 0.0, 1ms},
    };
    const char* only = std::getenv("TAU_TUN_PROFILE"); // "seed:index" to run one combination
    // TAU_TUN_SEEDS widens the sweep for soak runs (default 8).
    const std::uint64_t seeds = std::getenv("TAU_TUN_SEEDS") ? std::strtoull(std::getenv("TAU_TUN_SEEDS"), nullptr, 10) : 8;
    for (std::uint64_t seed = 1; seed <= seeds; ++seed)
    {
        for (std::size_t index = 0; index < std::size(profiles); ++index)
        {
            const auto& p = profiles[index];
            if (only && std::format("{}:{}", seed, index) != only)
            {
                continue;
            }
            CAPTURE(seed);
            CAPTURE(p.loss);
            CAPTURE(p.reorder);
            stack_config config;
            config.tcp.receive_buffer = 64 * 1024 + static_cast<std::uint32_t>(seed) * 7919;
            config.tcp.send_buffer = 32 * 1024 + static_cast<std::uint32_t>(seed) * 3001;
            config.tcp.max_rto = 10s; // keeps FIN retransmissions well inside TIME-WAIT at 20 % loss
            network net(config, config);
            net.rng.seed(seed * 1000003);
            net.loss = p.loss;
            net.reorder = p.reorder;
            net.latency = p.latency;
            auto up = pattern(120'000 + seed * 1031, static_cast<std::uint32_t>(seed));
            auto down = pattern(80'000 + seed * 977, static_cast<std::uint32_t>(seed + 100));
            const bool v6 = seed % 2 == 0;
            auto result = transfer(net, v6 ? server6 : server, v6 ? client6 : client, up, down, 3600s);
            CHECK(result.a_closed);
            CHECK(result.b_closed);
            CHECK(result.a_reason == close_reason::normal);
            CHECK(result.b_reason == close_reason::normal);
            CHECK((result.at_b == up));
            CHECK((result.at_a == down));
            net.run_for(65s);
            CHECK(net.a.net.statistics().tcp_connections == 0);
            CHECK(net.b.net.statistics().tcp_connections == 0);
        }
    }
}
