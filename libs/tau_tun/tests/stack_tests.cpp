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
#include <unordered_map>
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
    /// Extra one-way delay for a packet entering the link now (delay spikes).
    std::function<std::chrono::microseconds(bool to_b)> extra_delay;
    /// Bottleneck in each direction: bytes per second (0 = unlimited) and a tail-drop queue of `queue_limit`
    /// bytes in front of it. Queueing raises the RTT as a real bottleneck does.
    double bandwidth = 0;
    std::size_t queue_limit = 0;
    time_point busy_until[2]{};
    std::uint64_t queue_drops = 0;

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
            if (extra_delay)
            {
                delay += extra_delay(to_b);
            }
            time_point leaves = now;
            if (bandwidth > 0)
            {
                auto& busy = busy_until[to_b ? 1 : 0];
                const time_point start = std::max(now, busy);
                const double queued = std::chrono::duration<double>(start - now).count() * bandwidth;
                if (queued + static_cast<double>(packet->size()) > static_cast<double>(queue_limit))
                {
                    ++queue_drops;
                    continue;
                }
                busy = start + std::chrono::duration_cast<std::chrono::nanoseconds>(
                                   std::chrono::duration<double>(static_cast<double>(packet->size()) / bandwidth));
                leaves = busy;
            }
            wire.push_back({leaves + delay, sequence++, to_b, std::move(*packet)});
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

std::vector<std::byte> to_vector(std::string_view text)
{
    const auto bytes = bytes_of(text);
    return {bytes.begin(), bytes.end()};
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
    auto result = transfer(net, server, client, to_vector("ping"),
                           to_vector("pong!"));
    CHECK(result.a_closed);
    CHECK(result.b_closed);
    CHECK(result.a_reason == close_reason::normal);
    CHECK(result.b_reason == close_reason::normal);
    CHECK((result.at_b == to_vector("ping")));
    CHECK((result.at_a == to_vector("pong!")));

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
    const auto sender_status = net.a.net.tcp_get_status(a_id);
    REQUIRE(sender_status);
    CHECK(sender_status->state == tcp_state::fin_wait_1);
    CHECK(sender_status->send_window == 0);
    CHECK(sender_status->send_buffered == 200'000 - 16 * 1024);
    CHECK(sender_status->cwnd >= sender_status->smss);
    CHECK(sender_status->srtt > 0us);
    CHECK(sender_status->segments_sent > 0);
    const auto receiver_status = net.b.net.tcp_get_status(b_id);
    REQUIRE(receiver_status);
    CHECK(receiver_status->receive_buffered == 16 * 1024);
    CHECK(receiver_status->receive_window == 0);
    CHECK_FALSE(net.a.net.tcp_get_status(a_id + 1000));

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

    CHECK(net.udp_send(server, client, bytes_of("answer"), {}));
    auto reply = net.pop_output();
    REQUIRE(reply);
    auto ip = parse_ip(*reply);
    REQUIRE(ip);
    auto udp = parse_udp(*ip);
    REQUIRE(udp);
    CHECK(udp->destination_port == client.port);
    CHECK(udp->payload.size() == 6);
    std::vector<std::byte> big(1500);
    CHECK(net.udp_send(server, client, big, {})); // fragmented into two packets
    CHECK(net.pop_output());
    CHECK(net.pop_output());
    CHECK_FALSE(net.pop_output());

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
            // Cover SACK and timestamps on both, one or neither side.
            stack_config other = config;
            config.tcp.sack = seed % 4 != 3;
            config.tcp.timestamps = seed % 3 != 2;
            other.tcp.sack = seed % 4 != 1;
            other.tcp.timestamps = seed % 5 != 4;
            CAPTURE(config.tcp.sack);
            CAPTURE(other.tcp.sack);
            network net(config, other);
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

namespace
{
std::vector<std::vector<std::byte>> udp_fragments(const endpoint& from, const endpoint& to,
                                                  const std::vector<std::byte>& payload, std::uint32_t id,
                                                  std::uint16_t mtu)
{
    std::vector<std::byte> whole;
    build_udp(whole, from, to, payload);
    std::vector<std::vector<std::byte>> fragments;
    build_fragments(fragments, from.address, to.address, ip_protocol::udp,
                    std::span<const std::byte>(whole).subspan(ip_header_size(from.address.version)), id, mtu);
    return fragments;
}
} // namespace

TEST_CASE("fragments are reassembled in any order, IPv4 and IPv6")
{
    for (const auto& [from, to] : {std::pair{client, server}, std::pair{client6, server6}})
    {
        stack net(seeded_config());
        const auto payload = pattern(5000, 77);
        auto fragments = udp_fragments(from, to, payload, 0x1234, 1280);
        REQUIRE(fragments.size() >= 4);
        for (const auto& f : fragments)
        {
            CHECK(f.size() <= 1280);
            auto ip = parse_ip(f);
            REQUIRE(ip);
            CHECK(ip->fragment);
        }
        std::ranges::reverse(fragments);
        std::swap(fragments[1], fragments[2]);
        for (const auto& f : fragments)
        {
            CHECK_FALSE(net.pop_event());
            net.input(f, {});
        }
        auto event = net.pop_event();
        REQUIRE(event);
        CHECK(event->type == stack_event::kind::udp_datagram);
        CHECK(event->source == from);
        CHECK((event->payload == payload));
        CHECK(net.statistics().reassembled_datagrams == 1);
    }
}

TEST_CASE("fragment limits of zero disable reassembly without arming timers")
{
    const auto fragments = udp_fragments(client, server, pattern(3000, 5), 7, 1000);
    for (bool no_bytes : {false, true})
    {
        auto config = seeded_config();
        (no_bytes ? config.max_reassembly_bytes : config.max_reassembly_datagrams) = 0;
        stack net(config);
        for (const auto& fragment : fragments)
        {
            net.input(fragment, {});
        }
        CHECK_FALSE(net.next_deadline());
        CHECK_FALSE(net.pop_event());
        CHECK(net.statistics().dropped_fragments == fragments.size());
    }
}

TEST_CASE("only identical fragment retransmissions are ignored")
{
    for (const auto& [from, to] : {std::pair{client, server}, std::pair{client6, server6}})
    {
        const auto fragments = udp_fragments(from, to, pattern(3000, 5), 7, 1000);
        REQUIRE(fragments.size() >= 3);
        stack net(seeded_config());
        net.input(fragments.back(), {});
        net.input(fragments.back(), {});
        net.input(fragments.front(), {});
        auto changed = fragments.front();
        changed.back() ^= std::byte{1};
        net.input(changed, {});
        CHECK_FALSE(net.next_deadline());
        CHECK(net.statistics().dropped_fragments == 3);
        for (const auto& fragment : fragments)
        {
            net.input(fragment, {});
        }
        CHECK(net.pop_event());
        CHECK(net.statistics().reassembled_datagrams == 1);
    }
}

TEST_CASE("overlapping fragments discard the datagram, incomplete ones expire")
{
    stack net(seeded_config());
    const auto payload = pattern(3000, 5);
    auto fragments = udp_fragments(client, server, payload, 7, 1000);
    REQUIRE(fragments.size() >= 3);
    // A forged fragment overlapping the second one (offset 8 bytes in) poisons the datagram.
    auto forged = udp_fragments(client, server, payload, 7, 1000)[1];
    auto ip = parse_ip(forged);
    REQUIRE(ip);
    const auto offset_field = static_cast<std::uint16_t>(((ip->fragment_offset + 8) / 8) | 0x2000);
    forged[6] = static_cast<std::byte>(offset_field >> 8);
    forged[7] = static_cast<std::byte>(offset_field);
    forged[10] = forged[11] = std::byte{0};
    const auto sum = checksum_fold(checksum_partial(std::span(forged).first(20)));
    forged[10] = static_cast<std::byte>(sum >> 8);
    forged[11] = static_cast<std::byte>(sum);
    net.input(fragments[0], {});
    net.input(fragments[1], {});
    net.input(forged, {});
    for (std::size_t i = 2; i < fragments.size(); ++i)
    {
        net.input(fragments[i], {});
    }
    CHECK_FALSE(net.pop_event());
    CHECK(net.statistics().dropped_fragments > 0);

    // A datagram missing a piece expires.
    stack timed(seeded_config());
    auto parts = udp_fragments(client, server, payload, 8, 1000);
    timed.input(parts[0], {});
    REQUIRE(timed.next_deadline());
    timed.advance(*timed.next_deadline());
    CHECK_FALSE(timed.next_deadline());
    for (std::size_t i = 1; i < parts.size(); ++i)
    {
        timed.input(parts[i], {});
    }
    CHECK_FALSE(timed.pop_event()); // the first piece is gone
}

namespace
{
std::vector<std::byte> udp_packet(const endpoint& from, const endpoint& to, std::string_view text = "x")
{
    std::vector<std::byte> packet;
    build_udp(packet, from, to, bytes_of(text));
    return packet;
}

std::vector<stack_event> events_of(stack& net)
{
    std::vector<stack_event> out;
    while (auto event = net.pop_event())
    {
        out.push_back(std::move(*event));
    }
    return out;
}
} // namespace

TEST_CASE("UDP sessions: one per device endpoint, idle timeouts, limits")
{
    stack_config config = seeded_config();
    config.udp.idle_timeout = 120s;
    config.udp.dns_idle_timeout = 10s;
    config.udp.max_sessions = 3;
    stack net(config);
    const endpoint dns{*ip_address::parse("1.1.1.1"), 53};
    const endpoint other{*ip_address::parse("8.8.8.8"), 443};
    const time_point t0{};

    net.input(udp_packet(client, server), t0);
    net.input(udp_packet(client, other), t0 + 1s); // same device endpoint: same session
    const endpoint client2{client.address, 40001};
    net.input(udp_packet(client2, dns), t0 + 2s);
    auto events = events_of(net);
    REQUIRE(events.size() == 3);
    CHECK(events[0].connection != 0);
    CHECK(events[1].connection == events[0].connection);
    CHECK(events[2].connection != events[0].connection);
    CHECK(net.statistics().udp_sessions == 2);

    // The DNS session expires first, after 10 s; it reports its first destination.
    REQUIRE(net.next_deadline());
    CHECK(*net.next_deadline() == t0 + 12s);
    net.advance(t0 + 12s);
    events = events_of(net);
    REQUIRE(events.size() == 1);
    CHECK(events[0].type == stack_event::kind::udp_closed);
    CHECK(events[0].source == client2);
    CHECK(events[0].destination == dns);

    // Replies keep a session alive.
    CHECK(net.udp_send(other, client, bytes_of("r"), t0 + 100s));
    (void)net.pop_output();
    net.advance(t0 + 150s);
    CHECK(events_of(net).empty());
    net.advance(t0 + 220s);
    events = events_of(net);
    REQUIRE(events.size() == 1);
    CHECK(events[0].type == stack_event::kind::udp_closed);
    CHECK(events[0].source == client);
    CHECK(events[0].destination == server);
    CHECK(net.statistics().udp_sessions == 0);

    // Past the limit the least recently active session is closed and reported.
    for (std::uint16_t port = 50000; port < 50004; ++port)
    {
        net.input(udp_packet({client.address, port}, server), t0 + 300s + std::chrono::seconds(port - 50000));
    }
    events = events_of(net);
    REQUIRE(events.size() == 5);
    CHECK(events[3].type == stack_event::kind::udp_closed);
    CHECK(events[3].source == endpoint{client.address, 50000});
    CHECK(net.statistics().udp_sessions == 3);

    // udp_close() ends a session silently; the next datagram opens a new one.
    const auto id = events[4].connection;
    net.udp_close(id);
    CHECK(net.statistics().udp_sessions == 2);
    net.input(udp_packet({client.address, 50003}, server), t0 + 310s);
    events = events_of(net);
    REQUIRE(events.size() == 1);
    CHECK(events[0].connection != id);
}

TEST_CASE("UDP filtering: full cone, address restricted, port restricted")
{
    const endpoint peer1{*ip_address::parse("203.0.113.1"), 3478};
    const endpoint peer1_other_port{peer1.address, 3479};
    const endpoint peer2{*ip_address::parse("203.0.113.2"), 3478};
    struct expectation
    {
        udp_filtering filtering;
        bool other_port;
        bool other_address;
    };
    for (const auto& [filtering, other_port, other_address] :
         {expectation{udp_filtering::endpoint_independent, true, true},
          expectation{udp_filtering::address_dependent, true, false},
          expectation{udp_filtering::address_and_port_dependent, false, false}})
    {
        stack_config config = seeded_config();
        config.udp.filtering = filtering;
        stack net(config);
        net.input(udp_packet(client, peer1), {});
        (void)events_of(net);
        CHECK(net.udp_send(peer1, client, bytes_of("a"), {}));
        CHECK(net.udp_send(peer1_other_port, client, bytes_of("b"), {}) == other_port);
        CHECK(net.udp_send(peer2, client, bytes_of("c"), {}) == other_address);
        // Sending to a peer opens the filter for it.
        net.input(udp_packet(client, peer2), {});
        CHECK(net.udp_send(peer2, client, bytes_of("d"), {}));
        // No session: not filtered.
        CHECK(net.udp_send(peer2, {client.address, 1}, bytes_of("e"), {}));
        CHECK(net.statistics().udp_filtered == (other_port ? 0u : 1u) + (other_address ? 0u : 1u));
    }
}

TEST_CASE("ICMP unreachable errors quote the flow they refer to")
{
    stack net(seeded_config());
    REQUIRE(net.icmp_unreachable(ip_protocol::udp, client, server, unreachable_reason::port));
    auto packet = net.pop_output();
    REQUIRE(packet);
    auto ip = parse_ip(*packet);
    REQUIRE(ip);
    CHECK(ip->source == server.address);
    CHECK(ip->destination == client.address);
    auto icmp = parse_icmp(*ip);
    REQUIRE(icmp);
    CHECK(icmp->type == 3);
    CHECK(icmp->code == 3);
    // Rest-of-header, then the quoted IP header and UDP ports.
    REQUIRE(icmp->body.size() == 4 + 20 + 8);
    auto quoted = parse_ip(icmp->body.subspan(4));
    REQUIRE(quoted);
    CHECK(quoted->source == client.address);
    CHECK(quoted->destination == server.address);
    CHECK(quoted->protocol == ip_protocol::udp);
    CHECK(std::to_integer<int>(icmp->body[24]) * 256 + std::to_integer<int>(icmp->body[25]) == client.port);
    CHECK(std::to_integer<int>(icmp->body[26]) * 256 + std::to_integer<int>(icmp->body[27]) == server.port);

    REQUIRE(net.icmp_unreachable(ip_protocol::udp, client6, server6, unreachable_reason::prohibited));
    packet = net.pop_output();
    REQUIRE(packet);
    ip = parse_ip(*packet);
    REQUIRE(ip);
    icmp = parse_icmp(*ip);
    REQUIRE(icmp);
    CHECK(icmp->type == 1);
    CHECK(icmp->code == 1);
    CHECK_FALSE(net.icmp_unreachable(ip_protocol::udp, client, server6, unreachable_reason::host));
    CHECK(net.statistics().icmp_errors_sent == 2);
}

TEST_CASE("tcp_reject with a reason answers the SYN with an ICMP error the other stack applies")
{
    network net({}, {});
    bool closed = false;
    close_reason reason = close_reason::normal;
    net.b.on_event = [&](const stack_event& e) {
        if (e.type == stack_event::kind::tcp_incoming)
        {
            net.b.net.tcp_reject(e.connection, unreachable_reason::host);
        }
    };
    net.a.on_event = [&](const stack_event& e) {
        if (e.type == stack_event::kind::tcp_closed)
        {
            closed = true;
            reason = e.reason;
        }
    };
    REQUIRE(net.a.net.tcp_connect(server, client, net.now));
    CHECK(net.run_until([&] { return closed; }, 5s));
    CHECK(reason == close_reason::unreachable);
    CHECK(net.b.net.statistics().icmp_errors_sent == 1);
    CHECK(net.b.net.statistics().tcp_resets_sent == 0);
}

TEST_CASE("udp_send fragments large datagrams and the peer reassembles them")
{
    for (const auto& [from, to] : {std::pair{server, client}, std::pair{server6, client6}})
    {
        stack sender(seeded_config());
        stack receiver(seeded_config());
        const auto payload = pattern(9000, 9);
        REQUIRE(sender.udp_send(from, to, payload, {}));
        std::size_t packets = 0;
        while (auto packet = sender.pop_output())
        {
            CHECK(packet->size() <= 1500);
            receiver.input(*packet, {});
            ++packets;
        }
        CHECK(packets == (from.address.version == ip_version::v4 ? 7 : 7));
        auto event = receiver.pop_event();
        REQUIRE(event);
        CHECK((event->payload == payload));
        CHECK(event->destination == to);
    }
    stack net(seeded_config());
    CHECK_FALSE(net.udp_send(server, client, std::vector<std::byte>(70'000), {}));
}

TEST_CASE("an out-of-order arrival is answered with a SACK block naming it first")
{
    stack net(seeded_config());
    const endpoint peer = client;
    std::vector<std::byte> packet;
    tcp_header syn = header_of(1000, 0, tcp_flag::syn, 65535);
    syn.sack_permitted = true;
    syn.timestamps = std::pair{100u, 0u};
    build_tcp(packet, peer, server, syn, {});
    net.input(packet, {});
    const auto incoming = net.pop_event();
    REQUIRE(incoming);
    net.tcp_accept(incoming->connection, {});
    auto synack = net.pop_output();
    REQUIRE(synack);
    auto synack_ip = parse_ip(*synack);
    auto synack_tcp = parse_tcp(*synack_ip);
    REQUIRE(synack_tcp);
    CHECK(synack_tcp->options.sack_permitted);
    REQUIRE(synack_tcp->options.timestamps);
    CHECK(synack_tcp->options.timestamps->second == 100u); // echoes our TSval
    const std::uint32_t their_iss = synack_tcp->seq;

    auto segment = [&](std::uint32_t seq, std::size_t size) {
        tcp_header h = header_of(seq, their_iss + 1, tcp_flag::ack, 65535);
        h.timestamps = std::pair{101u, synack_tcp->options.timestamps->first};
        std::vector<std::byte> data(size, std::byte{1});
        build_tcp(packet, peer, server, h, data);
        net.input(packet, {});
    };
    segment(1001, 0);      // handshake ACK
    segment(1001 + 2000, 500); // hole at 1001..3001
    segment(1001 + 4000, 500); // second hole
    std::vector<std::byte> keep;
    while (auto out = net.pop_output())
    {
        keep = *out;
    }
    auto ip = parse_ip(keep);
    REQUIRE(ip);
    auto ack = parse_tcp(*ip);
    REQUIRE(ack);
    CHECK(ack->ack == 1001);
    REQUIRE(ack->options.sack_count == 2);
    CHECK(ack->options.sack[0].first == 1001 + 4000); // the most recent arrival first
    CHECK(ack->options.sack[0].second == 1001 + 4500);
    CHECK(ack->options.sack[1].first == 1001 + 2000);
}

TEST_CASE("SACK recovery retransmits far less than go-back-N on a lossy link")
{
    std::uint64_t retransmissions[2] = {};
    for (int with_sack = 0; with_sack < 2; ++with_sack)
    {
        stack_config config;
        config.tcp.sack = with_sack == 1;
        config.tcp.receive_buffer = 512 * 1024;
        config.tcp.send_buffer = 512 * 1024;
        network net(config, config);
        net.rng.seed(42);
        net.loss = 0.03;
        net.latency = 10ms;
        auto data = pattern(2'000'000, 3);
        auto result = transfer(net, server, client, data, {}, 600s);
        REQUIRE((result.at_b == data));
        retransmissions[with_sack] = net.a.net.statistics().tcp_retransmissions;
    }
    MESSAGE("retransmissions without SACK ", retransmissions[0], ", with SACK ", retransmissions[1]);
    CHECK(retransmissions[1] < retransmissions[0]);
}

TEST_CASE("CUBIC refills a long path faster than NewReno after losses")
{
    // 100 ms RTT, 1% random loss, a 2 MiB window. CUBIC cuts less on a loss (to 0.7 rather than half) and grows
    // back along its curve rather than one segment per RTT. Across seeds and loss rates it finishes 15-30% sooner.
    std::chrono::nanoseconds elapsed[2] = {};
    for (int cubic = 0; cubic < 2; ++cubic)
    {
        stack_config config;
        config.tcp.congestion = cubic ? congestion_control::cubic : congestion_control::new_reno;
        config.tcp.receive_buffer = 2 * 1024 * 1024;
        config.tcp.send_buffer = 2 * 1024 * 1024;
        network net(config, config);
        net.rng.seed(5);
        net.loss = 0.01;
        net.latency = 50ms;
        auto data = pattern(16'000'000, 9);
        const auto start = net.now;
        auto result = transfer(net, server, client, data, {}, 600s);
        REQUIRE(result.b_closed);
        REQUIRE((result.at_b == data));
        elapsed[cubic] = net.now - start;
    }
    MESSAGE("16 MB over 100 ms RTT, 1% loss: NewReno ",
            std::chrono::duration_cast<std::chrono::milliseconds>(elapsed[0]).count(), " ms, CUBIC ",
            std::chrono::duration_cast<std::chrono::milliseconds>(elapsed[1]).count(), " ms");
    CHECK(elapsed[1] < elapsed[0]);
}

TEST_CASE("HyStart++ leaves slow start before the bottleneck queue overflows")
{
    // 80 Mbit/s bottleneck, 40 ms RTT (a 400 KB pipe) and a queue of the same size. Classic slow start grows
    // until the queue overflows and loses a large part of a window. HyStart++ sees the round's minimum RTT
    // rise and continues at a quarter of the rate (conservative slow start), so it overshoots by less. It
    // compares whole rounds, so with a window that doubles it still reacts a round late: fewer drops, not none.
    // No random loss or reordering here, so the result is the same on every platform.
    std::uint64_t drops[2] = {};
    std::uint64_t retransmissions[2] = {};
    for (int with_hystart = 0; with_hystart < 2; ++with_hystart)
    {
        stack_config config;
        config.tcp.hystart = with_hystart == 1;
        config.tcp.receive_buffer = 4 * 1024 * 1024;
        config.tcp.send_buffer = 4 * 1024 * 1024;
        network net(config, config);
        net.latency = 20ms;
        net.bandwidth = 10e6;
        net.queue_limit = 400'000;
        auto data = pattern(6'000'000, 21);
        auto result = transfer(net, server, client, data, {}, 600s);
        REQUIRE((result.at_b == data));
        drops[with_hystart] = net.queue_drops;
        retransmissions[with_hystart] = net.a.net.statistics().tcp_retransmissions;
    }
    MESSAGE("queue drops without HyStart++ ", drops[0], ", with ", drops[1], "; retransmissions ",
            retransmissions[0], " / ", retransmissions[1]);
    CHECK(drops[1] * 3 < drops[0] * 2);
    CHECK(retransmissions[1] < retransmissions[0]);
}

TEST_CASE("a delay spike causes a spurious timeout that is undone")
{
    // The link freezes for 600 ms (as a radio link may) and then delivers everything it held, in order: the
    // retransmission timer fires during the freeze, the originals arrive before the retransmission, and the
    // ACKs echo their timestamps. Without timestamps there is nothing to tell them apart.
    std::uint64_t undone[2] = {};
    for (int timestamps = 0; timestamps < 2; ++timestamps)
    {
        stack_config config;
        config.tcp.timestamps = timestamps == 1;
        network net(config, config);
        net.latency = 5ms;
        net.extra_delay = [&](bool to_b) {
            const auto t = net.now.time_since_epoch();
            (void)to_b;
            return t >= 150ms && t < 750ms ? std::chrono::duration_cast<std::chrono::microseconds>(750ms - t) : 0us;
        };
        auto data = pattern(3'000'000, 22);
        auto result = transfer(net, server, client, data, {}, 600s);
        REQUIRE((result.at_b == data));
        undone[timestamps] = net.a.net.statistics().tcp_spurious_recoveries;
    }
    CHECK(undone[0] == 0);
    CHECK(undone[1] >= 1);
}

TEST_CASE("reordering triggers fast retransmits that are recognised as spurious")
{
    stack_config config;
    network net(config, config);
    net.reorder = 0.03; // a reordered packet is 3 ms late on a 1 ms link: several segments overtake it
    auto data = pattern(3'000'000, 23);
    auto result = transfer(net, server, client, data, {}, 600s);
    REQUIRE((result.at_b == data));
    const auto& stats = net.a.net.statistics();
    MESSAGE("retransmissions ", stats.tcp_retransmissions, ", recoveries undone ", stats.tcp_spurious_recoveries);
    CHECK(stats.tcp_retransmissions > 0);
    CHECK(stats.tcp_spurious_recoveries > 0);
}

namespace
{
// A connection from `peer` to `server` on a single stack, driven by hand-built segments with timestamps.
struct manual_peer
{
    stack net{seeded_config()};
    endpoint peer = client;
    connection_id id = 0;
    std::uint32_t their_iss = 0;
    std::uint32_t their_tsval = 0; // the stack's latest TSval, to echo
    std::uint32_t next_seq = 1001;

    manual_peer()
    {
        std::vector<std::byte> packet;
        tcp_header syn = header_of(1000, 0, tcp_flag::syn, 65535);
        syn.timestamps = std::pair{100u, 0u};
        build_tcp(packet, peer, server, syn, {});
        net.input(packet, {});
        const auto incoming = net.pop_event();
        REQUIRE(incoming);
        id = incoming->connection;
        net.tcp_accept(id, {});
        const auto synack = last_segment();
        REQUIRE(synack);
        their_iss = synack->seq;
        send(100, tcp_flag::ack, {}); // completes the handshake
        (void)net.pop_event();        // tcp_established
    }

    // The stack's latest output, parsed; remembers its TSval.
    std::optional<tcp_segment> last_segment()
    {
        static std::vector<std::byte> keep;
        std::optional<tcp_segment> result;
        while (auto out = net.pop_output())
        {
            keep = std::move(*out);
            auto ip = parse_ip(keep);
            if (ip && ip->protocol == ip_protocol::tcp)
            {
                result = parse_tcp(*ip).value();
                if (result->options.timestamps)
                {
                    their_tsval = result->options.timestamps->first;
                }
            }
        }
        return result;
    }

    void send(std::uint32_t tsval, std::uint8_t flags, std::span<const std::byte> data,
              std::optional<std::uint32_t> seq = std::nullopt)
    {
        tcp_header h = header_of(seq.value_or(next_seq), their_iss + 1, flags, 65535);
        h.timestamps = std::pair{tsval, their_tsval};
        std::vector<std::byte> packet;
        build_tcp(packet, peer, server, h, data);
        net.input(packet, {});
        if (!seq)
        {
            next_seq += static_cast<std::uint32_t>(data.size()) + ((flags & tcp_flag::fin) ? 1 : 0);
        }
        last_segment();
    }
};

// ICMP error from `router` about `invoking` (a packet the stack sent): RFC 792 / 4443 layout.
std::vector<std::byte> icmp_error(const ip_address& router, const std::vector<std::byte>& invoking, std::uint8_t type,
                                  std::uint8_t code, std::uint32_t mtu = 0)
{
    const auto ip = parse_ip(invoking);
    REQUIRE(ip);
    std::vector<std::byte> body;
    if (ip->version == ip_version::v4)
    {
        body = {std::byte{0}, std::byte{0}, static_cast<std::byte>(mtu >> 8), static_cast<std::byte>(mtu)};
    }
    else
    {
        body = {static_cast<std::byte>(mtu >> 24), static_cast<std::byte>(mtu >> 16), static_cast<std::byte>(mtu >> 8),
                static_cast<std::byte>(mtu)};
    }
    const std::size_t quote = std::min<std::size_t>(invoking.size(), ip->version == ip_version::v4 ? 548 : 1232);
    body.insert(body.end(), invoking.begin(), invoking.begin() + static_cast<std::ptrdiff_t>(quote));
    std::vector<std::byte> packet;
    build_icmp(packet, router, ip->source, type, code, body);
    return packet;
}
} // namespace

TEST_CASE("PAWS drops segments with an old timestamp")
{
    manual_peer p;
    p.send(200, tcp_flag::ack | tcp_flag::psh, bytes_of("abc"));
    CHECK(p.net.tcp_readable(p.id) == 3);

    // An old duplicate: right sequence number, but a timestamp from before TS.Recent.
    p.send(150, tcp_flag::ack | tcp_flag::psh, bytes_of("old"), p.next_seq);
    CHECK(p.net.tcp_readable(p.id) == 3);
    CHECK(p.net.statistics().tcp_paws_rejected == 1);

    // The same bytes with a current timestamp are accepted.
    p.send(201, tcp_flag::ack | tcp_flag::psh, bytes_of("new"));
    CHECK(p.net.tcp_readable(p.id) == 6);

    // A reordered pure ACK that acknowledges nothing new is let through.
    p.send(180, tcp_flag::ack, {});
    CHECK(p.net.statistics().tcp_paws_rejected == 1);
    // An RST is never subject to PAWS.
    p.send(1, tcp_flag::rst, {}, p.next_seq);
    const auto closed = p.net.pop_event();
    REQUIRE(closed);
    CHECK(closed->type == stack_event::kind::tcp_readable);
    const auto reset = p.net.pop_event();
    REQUIRE(reset);
    CHECK(reset->type == stack_event::kind::tcp_closed);
    CHECK(reset->reason == close_reason::reset);
}

TEST_CASE("a SYN with a newer timestamp reuses a TIME-WAIT 4-tuple (RFC 6191)")
{
    manual_peer p;
    while (p.net.pop_event())
    {
    }
    p.net.tcp_close(p.id, {}); // our FIN; the handle is released
    const auto fin = p.last_segment();
    REQUIRE(fin);
    CHECK(fin->has(tcp_flag::fin));
    // The peer acknowledges our FIN and sends its own: we enter TIME-WAIT.
    tcp_header h = header_of(p.next_seq, fin->seq + 1, tcp_flag::ack | tcp_flag::fin, 65535);
    h.timestamps = std::pair{300u, p.their_tsval};
    std::vector<std::byte> packet;
    build_tcp(packet, p.peer, server, h, {});
    p.net.input(packet, {});
    p.last_segment();
    CHECK(p.net.statistics().tcp_connections == 1);

    // A SYN below RCV.NXT with an older timestamp belongs to the old incarnation.
    tcp_header syn = header_of(500, 0, tcp_flag::syn, 65535);
    syn.timestamps = std::pair{250u, 0u};
    build_tcp(packet, p.peer, server, syn, {});
    p.net.input(packet, {});
    CHECK_FALSE(p.net.pop_event());

    // The same sequence number with a newer timestamp starts a new connection.
    syn.timestamps = std::pair{400u, 0u};
    build_tcp(packet, p.peer, server, syn, {});
    p.net.input(packet, {});
    const auto incoming = p.net.pop_event();
    REQUIRE(incoming);
    CHECK(incoming->type == stack_event::kind::tcp_incoming);
    CHECK(incoming->connection != p.id);
}

TEST_CASE("keepalive probes an idle peer and resets a dead one")
{
    stack_config config;
    config.tcp.keepalive_idle = 10s;
    config.tcp.keepalive_interval = 1s;
    config.tcp.keepalive_probes = 3;
    network net({}, config);
    net.b.on_event = [&](const stack_event& e) {
        if (e.type == stack_event::kind::tcp_incoming)
        {
            net.b.net.tcp_accept(e.connection, net.now);
        }
    };
    (void)*net.a.net.tcp_connect(client, server, net.now);
    REQUIRE(net.run_until([&] { return has_event(net.b, stack_event::kind::tcp_established); }));

    // A live peer answers every probe: a minute of silence closes nothing.
    net.run_for(60s);
    CHECK_FALSE(has_event(net.b, stack_event::kind::tcp_closed));
    CHECK(net.b.net.statistics().tcp_keepalive_probes >= 5);

    // Once the peer goes silent, B gives up after the idle time plus its probes, and resets the peer.
    net.filter = [](bool to_b, const std::vector<std::byte>&) { return !to_b; };
    const auto start = net.now;
    REQUIRE(net.run_until([&] { return has_event(net.b, stack_event::kind::tcp_closed); }, 30s));
    CHECK(net.now - start <= 15s);
    CHECK(find_event(net.b, stack_event::kind::tcp_closed)->reason == close_reason::timeout);
    REQUIRE(net.run_until([&] { return has_event(net.a, stack_event::kind::tcp_closed); }, 5s));
    CHECK(find_event(net.a, stack_event::kind::tcp_closed)->reason == close_reason::reset);
}

TEST_CASE("ICMP packet-too-big shrinks the segment size and the transfer completes")
{
    for (const bool v6 : {false, true})
    {
        CAPTURE(v6);
        network net({}, {});
        const std::size_t path_mtu = v6 ? 1280 : 1200;
        const auto router = *ip_address::parse(v6 ? "fd00::1" : "10.0.0.1");
        std::size_t too_big = 0;
        // A router on the B -> A path with a smaller MTU: it drops what does not fit and says so.
        net.filter = [&](bool to_b, const std::vector<std::byte>& packet) {
            if (to_b || packet.size() <= path_mtu)
            {
                return true;
            }
            ++too_big;
            net.wire.push_back({net.now + net.latency, net.sequence++, true,
                                icmp_error(router, packet, v6 ? 2 : 3, v6 ? 0 : 4, static_cast<std::uint32_t>(path_mtu))});
            return false;
        };
        auto data = pattern(300'000, 5);
        auto result = transfer(net, v6 ? server6 : server, v6 ? client6 : client, {}, data, 60s);
        CHECK(result.a_closed);
        CHECK(result.b_closed);
        CHECK((result.at_a == data));
        CHECK(too_big > 0);
        CHECK(too_big <= 20); // only what was in flight before the first error arrived
        CHECK(net.b.net.statistics().icmp_errors_applied > 0);
    }
}

TEST_CASE("an ICMP unreachable ends a handshake; forged or stale errors are ignored")
{
    stack net(seeded_config());
    const auto id = net.tcp_connect(client, server, {});
    REQUIRE(id);
    const auto syn = net.pop_output();
    REQUIRE(syn);
    const auto router = *ip_address::parse("10.0.0.1");

    // A quoted sequence number that was never sent is not ours to act on.
    auto forged = *syn;
    forged[24] = static_cast<std::byte>(std::to_integer<int>(forged[24]) ^ 0x80); // seq high byte
    net.input(icmp_error(router, forged, 3, 3), {});
    CHECK(net.tcp_get_state(*id) == tcp_state::syn_sent);
    CHECK(net.statistics().icmp_errors_applied == 0);

    net.input(icmp_error(router, *syn, 3, 3), {}); // port unreachable
    const auto closed = net.pop_event();
    REQUIRE(closed);
    CHECK(closed->type == stack_event::kind::tcp_closed);
    CHECK(closed->reason == close_reason::unreachable);
    CHECK(net.statistics().tcp_connections == 0);
}

TEST_CASE("hundreds of concurrent connections over a lossy link")
{
    stack_config accepting;
    accepting.tcp.auto_accept = true;
    network net({}, accepting);
    net.loss = 0.02;
    net.latency = 5ms;
    constexpr int count = 300;
    const auto message = pattern(3000, 9);
    std::unordered_map<connection_id, std::vector<std::byte>> at_b;
    std::unordered_map<connection_id, std::size_t> sent;
    int a_closed = 0;
    net.b.on_event = [&](const stack_event& e) {
        if (e.type == stack_event::kind::tcp_readable)
        {
            drain(net.b.net, e.connection, at_b[e.connection], net.now);
            if (net.b.net.tcp_eof(e.connection))
            {
                net.b.net.tcp_close(e.connection, net.now);
            }
        }
    };
    net.a.on_event = [&](const stack_event& e) {
        if (e.type == stack_event::kind::tcp_established)
        {
            sent[e.connection] = net.a.net.tcp_send(e.connection, message, net.now);
            net.a.net.tcp_shutdown(e.connection, net.now);
        }
        else if (e.type == stack_event::kind::tcp_readable)
        {
            std::vector<std::byte> ignored;
            drain(net.a.net, e.connection, ignored, net.now);
        }
        else if (e.type == stack_event::kind::tcp_closed)
        {
            CHECK(e.reason == close_reason::normal);
            ++a_closed;
        }
    };
    for (int i = 0; i < count; ++i)
    {
        const endpoint from{client.address, static_cast<std::uint16_t>(20000 + i)};
        REQUIRE(net.a.net.tcp_connect(from, server, net.now));
    }
    REQUIRE(net.run_until([&] { return a_closed == count; }, 300s));
    CHECK(at_b.size() == static_cast<std::size_t>(count));
    for (const auto& [id, bytes] : at_b)
    {
        CHECK((bytes == message));
    }
    CHECK(std::ranges::all_of(sent, [&](const auto& entry) { return entry.second == message.size(); }));
    net.run_for(5s);
    CHECK(net.b.net.statistics().tcp_connections == 0); // B closed passively: no TIME-WAIT
}

TEST_CASE("flow_shard keeps every packet of a flow on one stack")
{
    constexpr std::size_t shards = 7;
    std::vector<std::byte> packet;
    std::size_t spread[shards] = {};
    for (std::uint16_t port = 1000; port < 1700; ++port)
    {
        const endpoint device{client.address, port};
        // TCP from the device and the stack's choice for tcp_connect() agree.
        tcp_header header = header_of(1, 0, tcp_flag::syn);
        build_tcp(packet, device, server, header, {});
        const auto shard = flow_shard(packet, shards);
        CHECK(shard == flow_shard(ip_protocol::tcp, device, server, shards));
        ++spread[shard];

        // An ICMP error about a segment the stack sent to the device goes where the connection is.
        std::vector<std::byte> sent;
        build_tcp(sent, server, device, header_of(5, 2, tcp_flag::ack), {});
        CHECK(flow_shard(icmp_error(client.address, sent, 3, 3), shards) == shard);

        // UDP, its fragments and ICMP go by address pair.
        build_udp(packet, device, server, std::vector<std::byte>(3000));
        const auto udp = flow_shard(packet, shards);
        CHECK(udp == flow_shard(ip_protocol::udp, device, server, shards));
        std::vector<std::vector<std::byte>> fragments;
        build_fragments(fragments, device.address, server.address, ip_protocol::udp,
                        std::span<const std::byte>(packet).subspan(20), port, 1500);
        for (const auto& fragment : fragments)
        {
            CHECK(flow_shard(fragment, shards) == udp);
        }
    }
    // 700 connections over 7 stacks: none is starved.
    for (auto count : spread)
    {
        CHECK(count > 50);
    }
    CHECK(flow_shard(std::vector<std::byte>(3), shards) == 0);
    CHECK(flow_shard(packet, 1) == 0);
}
