#include "byte_ring.hpp"
#include "cubic.hpp"
#include "hystart.hpp"
#include "reassembly.hpp"
#include "udp_sessions.hpp"

#include <tau/tun/packet.hpp>
#include <tau/tun/stack.hpp>

#include <algorithm>
#include <cassert>
#include <cstring>
#include <deque>
#include <limits>
#include <random>
#include <unordered_map>

namespace tau::tun
{
namespace
{
using std::chrono::duration_cast;
using microseconds = std::chrono::microseconds;

// RFC 9293 sequence-space comparisons (modulo 2^32).
bool seq_lt(std::uint32_t a, std::uint32_t b) noexcept
{
    return static_cast<std::int32_t>(a - b) < 0;
}
bool seq_le(std::uint32_t a, std::uint32_t b) noexcept
{
    return static_cast<std::int32_t>(a - b) <= 0;
}
bool seq_gt(std::uint32_t a, std::uint32_t b) noexcept
{
    return seq_lt(b, a);
}
bool seq_ge(std::uint32_t a, std::uint32_t b) noexcept
{
    return seq_le(b, a);
}

struct flow_key
{
    endpoint local;
    endpoint remote;
    friend bool operator==(const flow_key&, const flow_key&) = default;
};

struct flow_hash
{
    std::size_t operator()(const flow_key& key) const noexcept
    {
        const endpoint_hash hash;
        return hash(key.local) * 31 ^ hash(key.remote);
    }
};

struct ooo_segment
{
    std::uint32_t seq;
    std::vector<std::byte> data;
};

struct connection
{
    connection_id id = 0;
    endpoint local;  // impersonated end: source of what we send
    endpoint remote; // device-side peer
    tcp_state state = tcp_state::syn_pending;
    bool owned = true;       // the application holds the handle
    bool app_closed = false; // tcp_close(): discard further input

    // Send side.
    std::uint32_t iss = 0;
    std::uint32_t snd_una = 0;
    std::uint32_t snd_nxt = 0;
    std::uint32_t snd_max = 0; // highest sequence ever sent (snd_nxt rewinds on timeout)
    std::uint32_t snd_wnd = 0;
    std::uint32_t snd_wl1 = 0;
    std::uint32_t snd_wl2 = 0;
    std::uint8_t snd_wscale = 0;
    std::uint16_t smss = 536;
    std::uint32_t send_base = 0; // sequence number of send_buffer[0]
    detail::byte_ring send_buffer;
    bool fin_requested = false;
    // SACK scoreboard: sorted, merged ranges [first, second) above snd_una the peer reported holding.
    std::vector<std::pair<std::uint32_t, std::uint32_t>> sacked;
    std::uint32_t high_rxt = 0; // retransmissions during SACK recovery have covered everything below this

    // Negotiated options.
    bool sack_ok = false;
    bool timestamps_ok = false;
    std::uint32_t ts_recent = 0;     // peer's latest TSval to echo
    time_point ts_recent_time{};     // when ts_recent was taken (PAWS: older than 24 days is invalid)
    std::uint32_t last_ack_sent = 0; // RCV.NXT in our latest ACK

    // Receive side.
    std::uint32_t irs = 0;
    std::uint32_t rcv_nxt = 0;
    std::uint8_t rcv_wscale = 0;
    bool window_scaling = false; // both ends agreed (RFC 7323); otherwise both shifts are zero
    detail::byte_ring receive_buffer;
    std::vector<ooo_segment> out_of_order; // sorted by seq, non-overlapping not guaranteed
    std::size_t out_of_order_bytes = 0;
    std::uint32_t last_out_of_order = 0; // start of the most recent out-of-order arrival (first SACK block)
    std::optional<std::uint32_t> remote_fin; // sequence number of a FIN not yet reached
    bool fin_received = false;
    std::uint32_t advertised_window = 0;

    // Timers.
    std::optional<time_point> rto_deadline;
    std::optional<time_point> persist_deadline;
    std::optional<time_point> delayed_ack_deadline;
    std::optional<time_point> state_deadline; // accept timeout or TIME-WAIT expiry
    std::optional<time_point> keepalive_deadline;
    unsigned keepalive_probes = 0; // unanswered probes
    // The deadline this connection has in the timer heap; every deadline above is at or after it.
    std::optional<time_point> scheduled;
    microseconds srtt{0};
    microseconds rttvar{0};
    microseconds rto{0};
    bool have_rtt = false;
    std::optional<std::pair<std::uint32_t, time_point>> rtt_probe;
    unsigned retransmits = 0;
    std::uint64_t segments_sent = 0;
    std::uint64_t retransmitted_segments = 0;

    // Congestion control: slow start and recovery as NewReno; congestion avoidance per tcp_config::congestion.
    detail::cubic cubic;
    detail::hystart hystart;
    std::uint32_t cwnd = 0;
    std::uint32_t ssthresh = std::numeric_limits<std::uint32_t>::max();
    unsigned dup_acks = 0;
    bool in_recovery = false;
    std::uint32_t recover = 0;
    // What a congestion event changed, kept until the retransmitted data is acknowledged: if that ACK echoes
    // the original's timestamp, the retransmission was spurious and this is restored (Eifel).
    struct undo_state
    {
        std::uint32_t cwnd;
        std::uint32_t ssthresh;
        detail::cubic cubic;
        std::uint32_t tsval; // TSval of the first retransmission
        std::uint32_t seq;   // its sequence number (SND.UNA at the event)
    };
    std::optional<undo_state> undo;

    // Acknowledgement and event bookkeeping.
    bool ack_now = false;
    unsigned unacked_segments = 0;
    bool readable_pending = false;
    bool writable_wanted = false;

    [[nodiscard]] std::optional<time_point> earliest_deadline() const noexcept
    {
        std::optional<time_point> earliest;
        for (const auto& deadline : {rto_deadline, persist_deadline, delayed_ack_deadline, state_deadline,
                                     keepalive_deadline})
        {
            if (deadline && (!earliest || *deadline < *earliest))
            {
                earliest = deadline;
            }
        }
        return earliest;
    }
    [[nodiscard]] bool synchronized() const noexcept
    {
        return state != tcp_state::syn_pending && state != tcp_state::syn_sent &&
               state != tcp_state::syn_received;
    }
    [[nodiscard]] std::uint32_t fin_seq() const noexcept
    {
        return send_base + static_cast<std::uint32_t>(send_buffer.size());
    }
    [[nodiscard]] bool fin_sent() const noexcept { return fin_requested && seq_gt(snd_max, fin_seq()); }
    [[nodiscard]] std::uint32_t flight() const noexcept { return snd_nxt - snd_una; }
    [[nodiscard]] std::uint32_t sacked_bytes() const noexcept
    {
        std::uint32_t total = 0;
        for (const auto& [left, right] : sacked)
        {
            total += right - left;
        }
        return total;
    }
    [[nodiscard]] bool can_receive_data() const noexcept
    {
        return state == tcp_state::established || state == tcp_state::fin_wait_1 ||
               state == tcp_state::fin_wait_2;
    }
};

struct timer_entry
{
    time_point at;
    connection_id id;
};

// Min-heap order for std::push_heap/pop_heap.
bool later(const timer_entry& a, const timer_entry& b) noexcept
{
    return a.at > b.at;
}

// The peer's timestamp is newer than (or equal to) what we hold, modulo 2^32 (RFC 7323 5.3).
bool timestamp_not_older(std::uint32_t value, std::uint32_t recent) noexcept
{
    return static_cast<std::int32_t>(value - recent) >= 0;
}
} // namespace

struct stack::implementation
{
    stack_config config;
    stack_statistics stats;
    std::mt19937_64 rng;
    std::unordered_map<connection_id, connection> connections;
    std::unordered_map<flow_key, connection_id, flow_hash> flows;
    connection_id next_id = 1;
    std::deque<std::vector<std::byte>> output;
    std::vector<std::vector<std::byte>> spare_buffers;
    std::deque<stack_event> events;
    detail::reassembler reassembly;
    detail::udp_sessions udp;
    std::vector<detail::udp_sessions::closed> udp_closed; // scratch for expiry and eviction
    std::uint32_t next_fragment_id = 0;
    time_point clock{}; // the latest time any entry point was given; TSval source
    std::vector<std::byte> scratch; // segment payload staging
    // Lazy timer heap: at most one live entry per connection (the one matching connection::scheduled). A
    // deadline that moves later keeps its old entry, which fires early, finds nothing due and re-arms; one
    // that moves earlier pushes a new entry and leaves the old one stale.
    mutable std::vector<timer_entry> timers;

    std::uint32_t timestamp_value() const
    {
        return static_cast<std::uint32_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(clock.time_since_epoch()).count());
    }

    explicit implementation(stack_config value)
        : config(std::move(value))
        , reassembly(config.max_reassembly_bytes, config.max_reassembly_datagrams, config.fragment_timeout)
        , udp(config.udp)
    {
        if (config.seed)
        {
            rng.seed(*config.seed);
        }
        else
        {
            std::random_device device;
            rng.seed((static_cast<std::uint64_t>(device()) << 32) ^ device());
        }
        next_fragment_id = static_cast<std::uint32_t>(rng());
    }

    void dispatch(const ip_packet& ip, time_point now)
    {
        if (ip.fragment)
        {
            auto whole = reassembly.add(ip, now);
            stats.dropped_fragments = reassembly.dropped;
            stats.reassembled_datagrams = reassembly.completed;
            if (whole)
            {
                auto parsed = parse_ip(*whole);
                if (parsed && !parsed->fragment)
                {
                    dispatch(*parsed, now);
                }
            }
            return;
        }
        switch (ip.protocol)
        {
        case ip_protocol::tcp:
            on_tcp(ip, now);
            break;
        case ip_protocol::udp:
            on_udp(ip, now);
            break;
        case ip_protocol::icmp:
        case ip_protocol::icmpv6:
            if ((ip.protocol == ip_protocol::icmp) == (ip.version == ip_version::v4))
            {
                on_icmp(ip, now);
            }
            else
            {
                ++stats.dropped_unsupported;
            }
            break;
        default:
            ++stats.dropped_unsupported;
            break;
        }
    }

    // ---- infrastructure -------------------------------------------------------------------------------------

    std::vector<std::byte> take_buffer()
    {
        if (spare_buffers.empty())
        {
            return {};
        }
        auto buffer = std::move(spare_buffers.back());
        spare_buffers.pop_back();
        return buffer;
    }

    void emit_packet(std::vector<std::byte>&& packet)
    {
        ++stats.packets_out;
        output.push_back(std::move(packet));
    }

    void push_event(stack_event::kind type, const connection& c, close_reason reason = close_reason::normal)
    {
        stack_event event;
        event.type = type;
        event.connection = c.id;
        event.source = c.remote;
        event.destination = c.local;
        event.reason = reason;
        events.push_back(std::move(event));
    }

    connection* find(connection_id id)
    {
        auto it = connections.find(id);
        return it == connections.end() ? nullptr : &it->second;
    }
    const connection* find(connection_id id) const
    {
        auto it = connections.find(id);
        return it == connections.end() ? nullptr : &it->second;
    }
    // Only handles the application still owns.
    connection* owned(connection_id id)
    {
        auto* c = find(id);
        return c && c->owned ? c : nullptr;
    }
    const connection* owned(connection_id id) const
    {
        const auto* c = find(id);
        return c && c->owned ? c : nullptr;
    }

    void erase(connection& c)
    {
        flows.erase(flow_key{c.local, c.remote});
        connections.erase(c.id);
        stats.tcp_connections = connections.size();
    }

    // End the connection; report it if the application still holds the handle. `c` is invalid afterwards.
    void finish(connection& c, close_reason reason)
    {
        if (c.owned)
        {
            push_event(stack_event::kind::tcp_closed, c, reason);
        }
        erase(c);
    }

    // ---- timers ---------------------------------------------------------------------------------------------

    // Make sure the heap fires at or before the connection's earliest deadline. Every entry point calls this
    // for the connection it touched.
    void schedule(connection& c)
    {
        const auto next = c.earliest_deadline();
        if (!next || (c.scheduled && *c.scheduled <= *next))
        {
            return; // nothing to run, or an entry that fires first re-arms when it does
        }
        c.scheduled = next;
        timers.push_back({*next, c.id});
        std::ranges::push_heap(timers, later);
    }

    void reschedule(connection_id id)
    {
        if (auto* c = find(id))
        {
            schedule(*c);
        }
    }

    // An entry is live when its connection still exists and expects it.
    bool live(const timer_entry& entry) const
    {
        const auto* c = find(entry.id);
        return c && c->scheduled && *c->scheduled == entry.at;
    }

    void drop_stale_timers() const
    {
        while (!timers.empty() && !live(timers.front()))
        {
            std::ranges::pop_heap(timers, later);
            timers.pop_back();
        }
    }

    void run_timers(time_point now)
    {
        while (!timers.empty() && timers.front().at <= now)
        {
            std::ranges::pop_heap(timers, later);
            const timer_entry entry = timers.back();
            timers.pop_back();
            if (!live(entry))
            {
                continue;
            }
            auto& c = connections.at(entry.id);
            c.scheduled.reset();
            on_timers(c, now);
            reschedule(entry.id);
        }
        check_timers();
    }

    // Debug builds verify the invariant every entry point must keep: no deadline earlier than the heap entry.
    void check_timers() const
    {
#ifndef NDEBUG
        for (const auto& [id, c] : connections)
        {
            const auto next = c.earliest_deadline();
            assert(!next || (c.scheduled && *c.scheduled <= *next));
        }
#endif
    }

    std::uint16_t local_mss(ip_version version) const
    {
        const std::size_t overhead = ip_header_size(version) + 20;
        return static_cast<std::uint16_t>(config.mtu > overhead ? config.mtu - overhead : 536);
    }

    std::uint8_t choose_window_scale() const
    {
        std::uint8_t shift = 0;
        while (shift < 14 && (config.tcp.receive_buffer >> shift) > 0xffff)
        {
            ++shift;
        }
        return shift;
    }

    std::uint32_t receive_window(const connection& c) const
    {
        const auto used = c.receive_buffer.size();
        return used >= config.tcp.receive_buffer ? 0 : static_cast<std::uint32_t>(config.tcp.receive_buffer - used);
    }

    std::uint16_t window_field(connection& c, bool syn)
    {
        const std::uint32_t window = receive_window(c);
        const std::uint32_t scaled = syn ? window : window >> c.rcv_wscale;
        const auto field = static_cast<std::uint16_t>(std::min<std::uint32_t>(scaled, 0xffff));
        c.advertised_window = syn ? field : static_cast<std::uint32_t>(field) << c.rcv_wscale;
        return field;
    }

    void initial_congestion_window(connection& c)
    {
        // RFC 6928 initial window.
        const std::uint32_t mss = c.smss;
        c.cwnd = std::min(10 * mss, std::max(2 * mss, 14600u));
    }

    void reset_rto(connection& c)
    {
        c.rto = duration_cast<microseconds>(config.tcp.initial_rto);
        c.have_rtt = false;
    }

    // ---- segment output -------------------------------------------------------------------------------------

    void send_segment(connection& c, std::uint32_t seq, std::uint8_t flags, std::span<const std::byte> payload,
                      bool syn_options = false)
    {
        ++c.segments_sent;
        tcp_header header;
        header.seq = seq;
        header.flags = flags;
        const bool syn = (flags & tcp_flag::syn) != 0;
        if (flags & tcp_flag::ack)
        {
            header.ack = c.rcv_nxt;
        }
        header.window = window_field(c, syn);
        if (syn_options)
        {
            header.mss = local_mss(c.local.address.version);
            if (c.window_scaling)
            {
                header.window_scale = c.rcv_wscale;
            }
            header.sack_permitted = c.sack_ok;
        }
        add_data_options(c, header, (flags & tcp_flag::ack) != 0);
        auto packet = take_buffer();
        build_tcp(packet, c.local, c.remote, header, payload, config.hop_limit);
        emit_packet(std::move(packet));
        if (flags & tcp_flag::ack)
        {
            c.ack_now = false;
            c.unacked_segments = 0;
            c.delayed_ack_deadline.reset();
            c.last_ack_sent = c.rcv_nxt;
        }
    }

    // Timestamps on every segment once negotiated; SACK blocks on ACKs while data is held out of order.
    void add_data_options(connection& c, tcp_header& header, bool ack)
    {
        if (c.timestamps_ok)
        {
            header.timestamps = std::pair{timestamp_value(), ack ? c.ts_recent : 0u};
        }
        if (!ack || !c.sack_ok || c.out_of_order.empty())
        {
            return;
        }
        // Merge held segments into ranges; the one with the latest arrival goes first (RFC 2018 4).
        std::vector<std::pair<std::uint32_t, std::uint32_t>> ranges;
        for (const auto& segment : c.out_of_order)
        {
            const std::uint32_t end = segment.seq + static_cast<std::uint32_t>(segment.data.size());
            if (!ranges.empty() && seq_le(segment.seq, ranges.back().second))
            {
                if (seq_gt(end, ranges.back().second))
                {
                    ranges.back().second = end;
                }
            }
            else
            {
                ranges.emplace_back(segment.seq, end);
            }
        }
        const std::size_t limit = c.timestamps_ok ? 3 : 4;
        auto latest = std::ranges::find_if(ranges, [&](const auto& r) {
            return seq_le(r.first, c.last_out_of_order) && seq_lt(c.last_out_of_order, r.second);
        });
        if (latest != ranges.end())
        {
            header.sack[header.sack_count++] = *latest;
            ranges.erase(latest);
        }
        for (auto it = ranges.rbegin(); it != ranges.rend() && header.sack_count < limit; ++it)
        {
            header.sack[header.sack_count++] = *it;
        }
    }

    // Option bytes on data segments: payload shrinks so the packet still fits the MTU.
    std::uint32_t data_option_bytes(connection& c)
    {
        tcp_header probe;
        add_data_options(c, probe, true);
        return static_cast<std::uint32_t>(tcp_options_size(probe));
    }

    void send_ack(connection& c)
    {
        // snd_max, not snd_nxt: after a timeout rewinds snd_nxt, an ACK carrying an old sequence number would be
        // unacceptable to a peer that already received the newer data, and its acknowledgement would be ignored.
        send_segment(c, c.snd_max, tcp_flag::ack, {});
    }

    // RST in answer to a segment that matches no connection (RFC 9293 3.10.7.1).
    void send_reset_for(const ip_packet& ip, const tcp_segment& seg)
    {
        if (seg.has(tcp_flag::rst))
        {
            return;
        }
        const endpoint from{ip.destination, seg.destination_port};
        const endpoint to{ip.source, seg.source_port};
        tcp_header header;
        if (seg.has(tcp_flag::ack))
        {
            header.seq = seg.ack;
            header.flags = tcp_flag::rst;
        }
        else
        {
            header.ack = seg.seq + seg.sequence_length();
            header.flags = tcp_flag::rst | tcp_flag::ack;
        }
        auto packet = take_buffer();
        build_tcp(packet, from, to, header, {}, config.hop_limit);
        emit_packet(std::move(packet));
        ++stats.tcp_resets_sent;
    }

    void send_reset(connection& c)
    {
        tcp_header header;
        header.seq = c.snd_max; // snd_nxt may have been rewound by a timeout; the peer expects the highest sent
        header.ack = c.rcv_nxt;
        header.flags = tcp_flag::rst | tcp_flag::ack;
        auto packet = take_buffer();
        build_tcp(packet, c.local, c.remote, header, {}, config.hop_limit);
        emit_packet(std::move(packet));
        ++stats.tcp_resets_sent;
    }

    void send_syn(connection& c)
    {
        const std::uint8_t flags =
            c.state == tcp_state::syn_sent ? tcp_flag::syn : static_cast<std::uint8_t>(tcp_flag::syn | tcp_flag::ack);
        send_segment(c, c.iss, flags, {}, true);
    }

    // Send the data (and FIN, if it fits) that starts at `seq`, at most `limit` payload bytes.
    // Returns the sequence space used.
    std::uint32_t send_from(connection& c, std::uint32_t seq, std::uint32_t limit, time_point now)
    {
        const std::uint32_t offset = seq - c.send_base;
        const std::uint32_t buffered = static_cast<std::uint32_t>(c.send_buffer.size());
        if (offset > buffered)
        {
            return 0; // only the FIN lies beyond the buffer, and it was already sent
        }
        const std::uint32_t available = buffered - offset;
        const std::uint32_t options = data_option_bytes(c);
        const std::uint32_t segment = c.smss > options + 64 ? c.smss - options : 64;
        std::uint32_t length = std::min({available, limit, segment});
        // Never resend bytes the peer already SACKed: stop at the next SACKed range.
        for (const auto& [left, right] : c.sacked)
        {
            if (seq_gt(left, seq) && seq_lt(left, seq + length))
            {
                length = left - seq;
                break;
            }
        }
        const bool fin = c.fin_requested && offset + length == buffered && seq_le(seq + length, c.fin_seq());
        if (length == 0 && !fin)
        {
            return 0;
        }
        scratch.resize(length);
        c.send_buffer.copy(offset, scratch);
        const std::span<const std::byte> payload(scratch);
        std::uint8_t flags = tcp_flag::ack;
        if (length > 0 && offset + length == buffered)
        {
            flags |= tcp_flag::psh;
        }
        if (fin)
        {
            flags |= tcp_flag::fin;
        }
        const bool retransmission = seq_lt(seq, c.snd_max);
        send_segment(c, seq, flags, payload);
        const std::uint32_t used = length + (fin ? 1 : 0);
        if (retransmission)
        {
            ++stats.tcp_retransmissions;
            ++c.retransmitted_segments;
        }
        else if (!c.rtt_probe)
        {
            c.rtt_probe = std::pair{seq + used, now};
        }
        if (!c.rto_deadline)
        {
            c.rto_deadline = now + c.rto;
        }
        return used;
    }

    // Move snd_nxt past data the peer already SACKed (after a timeout rewound it).
    void skip_sacked(connection& c)
    {
        for (const auto& [left, right] : c.sacked)
        {
            if (seq_le(left, c.snd_nxt) && seq_lt(c.snd_nxt, right))
            {
                c.snd_nxt = right;
            }
        }
    }

    // Bytes below `limit` that are in flight from the sender's view: not SACKed.
    std::uint32_t unsacked_below(const connection& c, std::uint32_t limit) const
    {
        std::uint32_t total = limit - c.snd_una;
        for (const auto& [left, right] : c.sacked)
        {
            if (seq_ge(left, limit))
            {
                break;
            }
            total -= (seq_lt(right, limit) ? right : limit) - left;
        }
        return total;
    }

    // RFC 6675: everything unSACKed below the point where at least three segments' worth of data above it was
    // SACKed is considered lost.
    // RFC 6675 IsLost(): a byte is deemed lost once more than (DupThresh - 1) * SMSS bytes above it are SACKed.
    // Returns the end of the region deemed lost: every unSACKed byte below it.
    std::uint32_t lost_boundary(const connection& c) const
    {
        std::uint32_t above = 0;
        for (auto it = c.sacked.rbegin(); it != c.sacked.rend(); ++it)
        {
            above += it->second - it->first;
            if (above > 2u * c.smss)
            {
                return it->first;
            }
        }
        return c.sacked.empty() ? c.snd_una : c.sacked.front().first; // the first hole, after 3 duplicate ACKs
    }

    // SACK-based loss recovery: fill holes first, then new data, while the estimated pipe is below cwnd.
    void recovery_transmit(connection& c, time_point now)
    {
        for (int guard = 0; guard < 1024; ++guard)
        {
            const std::uint32_t boundary = lost_boundary(c);
            const std::uint32_t from = seq_gt(c.high_rxt, c.snd_una) ? c.high_rxt : c.snd_una;
            // pipe = unSACKed in flight minus what is deemed lost and not yet retransmitted.
            std::uint32_t pipe = unsacked_below(c, c.snd_max);
            if (seq_lt(from, boundary))
            {
                pipe -= unsacked_below(c, boundary) - unsacked_below(c, from);
            }
            if (pipe >= c.cwnd)
            {
                return;
            }
            // Next hole: the first unSACKed byte at or after `from`, below the loss boundary.
            std::uint32_t hole = from;
            for (const auto& [left, right] : c.sacked)
            {
                if (seq_le(left, hole) && seq_lt(hole, right))
                {
                    hole = right;
                }
            }
            if (seq_lt(hole, boundary))
            {
                const std::uint32_t used = send_from(c, hole, boundary - hole, now);
                if (used == 0)
                {
                    return;
                }
                c.high_rxt = hole + used;
                continue;
            }
            c.high_rxt = seq_gt(boundary, c.high_rxt) ? boundary : c.high_rxt;
            // New data, still bounded by the peer's window.
            const std::uint32_t outstanding = c.snd_max - c.snd_una;
            if (outstanding >= c.snd_wnd)
            {
                return;
            }
            const std::uint32_t used = send_from(c, c.snd_max, c.snd_wnd - outstanding, now);
            if (used == 0)
            {
                return;
            }
            c.snd_max += used;
            c.snd_nxt = c.snd_max;
        }
    }

    // Send what the windows allow.
    void transmit(connection& c, time_point now)
    {
        if (!c.synchronized() || c.state == tcp_state::time_wait || c.state == tcp_state::closed)
        {
            return;
        }
        if (c.in_recovery && c.sack_ok)
        {
            recovery_transmit(c, now);
            return;
        }
        for (;;)
        {
            skip_sacked(c);
            const std::uint32_t window = std::min(c.cwnd, c.snd_wnd);
            const std::uint32_t flight = unsacked_below(c, c.snd_nxt);
            const std::uint32_t usable = window > flight ? window - flight : 0;
            const std::uint32_t offset = c.snd_nxt - c.send_base;
            const bool has_data = offset < c.send_buffer.size();
            const bool fin_pending = c.fin_requested && c.snd_nxt == c.fin_seq();
            if (!has_data && !fin_pending)
            {
                break;
            }
            if (has_data && usable == 0)
            {
                if (c.snd_wnd == 0 && flight == 0 && !c.persist_deadline)
                {
                    c.persist_deadline = now + c.rto;
                }
                break;
            }
            const std::uint32_t used = send_from(c, c.snd_nxt, has_data ? usable : 0, now);
            if (used == 0)
            {
                break;
            }
            c.snd_nxt += used;
            if (seq_gt(c.snd_nxt, c.snd_max))
            {
                c.snd_max = c.snd_nxt;
            }
        }
    }

    void flush(connection& c, time_point now)
    {
        transmit(c, now);
        if (c.ack_now)
        {
            send_ack(c);
        }
        else if (c.unacked_segments > 0 && !c.delayed_ack_deadline)
        {
            c.delayed_ack_deadline = now + config.tcp.delayed_ack;
        }
    }

    // ---- RTT and congestion -------------------------------------------------------------------------------

    // The ACK for retransmitted data echoed an older timestamp than the retransmission carried: the original
    // arrived, so the loss was not real. Restore the window and stop resending (RFC 3522, RFC 4015).
    void undo_congestion(connection& c)
    {
        c.cwnd = std::max(c.cwnd, c.undo->cwnd);
        c.ssthresh = c.undo->ssthresh;
        c.cubic = c.undo->cubic;
        c.in_recovery = false;
        c.dup_acks = 0;
        c.snd_nxt = c.snd_max; // after a spurious timeout, send new data rather than going back
        ++stats.tcp_spurious_recoveries;
    }

    void rtt_sample(connection& c, microseconds sample)
    {
        c.hystart.on_rtt(sample);
        // RFC 6298.
        if (!c.have_rtt)
        {
            c.srtt = sample;
            c.rttvar = sample / 2;
            c.have_rtt = true;
        }
        else
        {
            const auto delta = c.srtt > sample ? c.srtt - sample : sample - c.srtt;
            c.rttvar = (3 * c.rttvar + delta) / 4;
            c.srtt = (7 * c.srtt + sample) / 8;
        }
        const auto granularity = microseconds(1000);
        c.rto = c.srtt + std::max(granularity, 4 * c.rttvar);
        c.rto = std::clamp(c.rto, duration_cast<microseconds>(config.tcp.min_rto),
                           duration_cast<microseconds>(config.tcp.max_rto));
    }

    // ---- state changes ------------------------------------------------------------------------------------

    void become_established(connection& c, time_point now)
    {
        c.state = tcp_state::established;
        c.retransmits = 0;
        c.rto_deadline.reset();
        c.state_deadline.reset();
        initial_congestion_window(c);
        heard_from_peer(c, now);
        if (c.owned)
        {
            push_event(stack_event::kind::tcp_established, c);
        }
    }

    // Any acceptable segment proves the peer alive: restart the keepalive idle period.
    void heard_from_peer(connection& c, time_point now)
    {
        if (config.tcp.keepalive_idle)
        {
            c.keepalive_deadline = now + *config.tcp.keepalive_idle;
            c.keepalive_probes = 0;
        }
    }

    // Report a normal close once both directions are done and the application has read everything; the
    // handle is released at that point. Returns false if the connection was erased.
    bool complete_if_drained(connection& c)
    {
        if (!c.owned && c.state == tcp_state::closed)
        {
            erase(c); // a released handle whose passive close finished: nothing is left to report
            return false;
        }
        if (!c.owned || !c.receive_buffer.empty())
        {
            return true;
        }
        if (c.state == tcp_state::time_wait)
        {
            push_event(stack_event::kind::tcp_closed, c, close_reason::normal);
            c.owned = false;
            return true;
        }
        if (c.state == tcp_state::closed)
        {
            finish(c, close_reason::normal);
            return false;
        }
        return true;
    }

    // Both directions are done. TIME-WAIT keeps the flow to absorb retransmitted FINs.
    void enter_time_wait(connection& c, time_point now)
    {
        c.state = tcp_state::time_wait;
        c.rto_deadline.reset();
        c.persist_deadline.reset();
        c.delayed_ack_deadline.reset();
        c.keepalive_deadline.reset();
        c.state_deadline = now + config.tcp.time_wait;
        // Nothing is sent or reassembled any more; keep the entry small.
        c.send_buffer.release();
        c.out_of_order = {};
        c.out_of_order_bytes = 0;
        complete_if_drained(c);
    }

    void notify_readable(connection& c)
    {
        if (c.owned && !c.readable_pending)
        {
            c.readable_pending = true;
            push_event(stack_event::kind::tcp_readable, c);
        }
    }

    // ---- input ------------------------------------------------------------------------------------------

    void on_tcp(const ip_packet& ip, time_point now)
    {
        auto parsed = parse_tcp(ip);
        if (!parsed)
        {
            ++stats.dropped_malformed;
            return;
        }
        const tcp_segment& seg = *parsed;
        const flow_key key{{ip.destination, seg.destination_port}, {ip.source, seg.source_port}};
        auto it = flows.find(key);
        if (it != flows.end())
        {
            auto& c = connections.at(it->second);
            const bool fresh_syn = seg.has(tcp_flag::syn) && !seg.has(tcp_flag::ack) && !seg.has(tcp_flag::rst);
            // A new SYN may reuse a 4-tuple in TIME-WAIT when its sequence number or (RFC 6191) its timestamp
            // shows it is newer than the old incarnation.
            const bool newer =
                seq_gt(seg.seq, c.rcv_nxt) ||
                (c.timestamps_ok && seg.options.timestamps &&
                 static_cast<std::int32_t>(seg.options.timestamps->first - c.ts_recent) > 0);
            if (!(c.state == tcp_state::time_wait && fresh_syn && newer))
            {
                const auto id = c.id;
                on_segment(c, seg, now);
                reschedule(id);
                return;
            }
            erase(c); // the old incarnation is done
        }
        if (const auto id = on_new_flow(ip, seg, key, now))
        {
            reschedule(*id);
        }
    }

    std::optional<connection_id> on_new_flow(const ip_packet& ip, const tcp_segment& seg, const flow_key& key,
                                             time_point now)
    {
        if (!seg.has(tcp_flag::syn) || seg.has(tcp_flag::ack) || seg.has(tcp_flag::rst))
        {
            send_reset_for(ip, seg);
            return std::nullopt;
        }
        if (connections.size() >= config.tcp.max_connections)
        {
            send_reset_for(ip, seg);
            return std::nullopt;
        }
        connection c;
        c.id = next_id++;
        c.local = key.local;
        c.remote = key.remote;
        c.state = tcp_state::syn_pending;
        c.irs = seg.seq;
        c.rcv_nxt = seg.seq + 1;
        c.iss = static_cast<std::uint32_t>(rng());
        c.snd_una = c.snd_nxt = c.snd_max = c.iss;
        c.send_base = c.iss + 1;
        c.snd_wnd = seg.window; // never scaled in a SYN
        c.snd_wl1 = seg.seq;
        c.smss = std::min(seg.options.mss.value_or(ip.version == ip_version::v4 ? 536 : 1220),
                          local_mss(ip.version));
        if (config.tcp.window_scaling && seg.options.window_scale)
        {
            c.window_scaling = true;
            c.snd_wscale = std::min<std::uint8_t>(*seg.options.window_scale, 14);
            c.rcv_wscale = choose_window_scale();
        }
        c.sack_ok = config.tcp.sack && seg.options.sack_permitted;
        c.timestamps_ok = config.tcp.timestamps && seg.options.timestamps.has_value();
        if (c.timestamps_ok)
        {
            c.ts_recent = seg.options.timestamps->first;
            c.ts_recent_time = now;
        }
        c.state_deadline = now + config.tcp.accept_timeout;
        reset_rto(c);
        const auto id = c.id;
        flows.emplace(key, id);
        auto& stored = connections.emplace(id, std::move(c)).first->second;
        stats.tcp_connections = connections.size();
        push_event(stack_event::kind::tcp_incoming, stored);
        if (config.tcp.auto_accept)
        {
            accept(stored, now);
        }
        return id;
    }

    void accept(connection& c, time_point now)
    {
        c.state = tcp_state::syn_received;
        c.snd_nxt = c.snd_max = c.iss + 1;
        c.state_deadline.reset();
        send_syn(c);
        c.rto_deadline = now + c.rto;
    }

    void on_segment(connection& c, const tcp_segment& seg, time_point now)
    {
        switch (c.state)
        {
        case tcp_state::syn_pending:
            if (seg.has(tcp_flag::rst))
            {
                finish(c, close_reason::reset);
            }
            return; // retransmitted SYNs wait for the application's decision
        case tcp_state::syn_sent:
            on_syn_sent(c, seg, now);
            return;
        default:
            break;
        }
        on_synchronized(c, seg, now);
    }

    void on_syn_sent(connection& c, const tcp_segment& seg, time_point now)
    {
        const bool ack_ok = seg.has(tcp_flag::ack) && seg.ack == c.iss + 1;
        if (seg.has(tcp_flag::ack) && !ack_ok)
        {
            if (!seg.has(tcp_flag::rst))
            {
                tcp_header header;
                header.seq = seg.ack;
                header.flags = tcp_flag::rst;
                auto packet = take_buffer();
                build_tcp(packet, c.local, c.remote, header, {}, config.hop_limit);
                emit_packet(std::move(packet));
                ++stats.tcp_resets_sent;
            }
            return;
        }
        if (seg.has(tcp_flag::rst))
        {
            if (ack_ok)
            {
                finish(c, close_reason::refused);
            }
            return;
        }
        if (!seg.has(tcp_flag::syn) || !ack_ok)
        {
            return; // simultaneous open is not supported
        }
        c.irs = seg.seq;
        c.rcv_nxt = seg.seq + 1;
        c.snd_una = seg.ack;
        c.smss = std::min(seg.options.mss.value_or(c.local.address.version == ip_version::v4 ? 536 : 1220),
                          local_mss(c.local.address.version));
        if (c.window_scaling && seg.options.window_scale)
        {
            c.snd_wscale = std::min<std::uint8_t>(*seg.options.window_scale, 14);
        }
        else
        {
            c.window_scaling = false; // the peer did not agree to scaling
            c.rcv_wscale = 0;
        }
        c.sack_ok = c.sack_ok && seg.options.sack_permitted;
        c.timestamps_ok = c.timestamps_ok && seg.options.timestamps.has_value();
        if (c.timestamps_ok)
        {
            c.ts_recent = seg.options.timestamps->first;
            c.ts_recent_time = now;
        }
        c.snd_wnd = seg.window;
        c.snd_wl1 = seg.seq;
        c.snd_wl2 = seg.ack;
        if (c.rtt_probe)
        {
            rtt_sample(c, duration_cast<microseconds>(now - c.rtt_probe->second));
            c.rtt_probe.reset();
        }
        become_established(c, now);
        c.ack_now = true;
        flush(c, now);
    }

    void on_synchronized(connection& c, const tcp_segment& seg, time_point now)
    {
        // 0. PAWS (RFC 7323 5.3 R1): a segment whose timestamp is older than TS.Recent is an old duplicate,
        // possibly from a previous wrap of the sequence space. TS.Recent untouched for 24 days is invalid
        // (5.5). Like Linux, a pure ACK that acknowledges nothing new is let through: reordered ACKs are common
        // and harmless, and dropping them would lose SACK and duplicate-ACK information.
        if (c.timestamps_ok && seg.options.timestamps && !seg.has(tcp_flag::rst) &&
            !timestamp_not_older(seg.options.timestamps->first, c.ts_recent) &&
            now - c.ts_recent_time < std::chrono::days(24))
        {
            const bool harmless_ack = seg.sequence_length() == 0 && seg.has(tcp_flag::ack) &&
                                      seg.ack == c.snd_una && seg.seq == c.rcv_nxt;
            if (!harmless_ack)
            {
                ++stats.tcp_paws_rejected;
                send_ack(c);
                return;
            }
        }

        // 1. Sequence acceptability (RFC 9293 3.10.7.4).
        const std::uint32_t window = receive_window(c);
        const std::uint32_t length = seg.sequence_length();
        bool acceptable;
        if (length == 0)
        {
            acceptable = window == 0 ? seg.seq == c.rcv_nxt
                                     : seq_ge(seg.seq, c.rcv_nxt) && seq_lt(seg.seq, c.rcv_nxt + window);
        }
        else
        {
            acceptable = window != 0 && ((seq_ge(seg.seq, c.rcv_nxt) && seq_lt(seg.seq, c.rcv_nxt + window)) ||
                                         (seq_ge(seg.seq + length - 1, c.rcv_nxt) &&
                                          seq_lt(seg.seq + length - 1, c.rcv_nxt + window)));
        }
        // A zero window still takes ACKs and window updates carried by the next expected segment.
        const bool zero_window_probe = !acceptable && window == 0 && seg.seq == c.rcv_nxt;
        if (!acceptable && !zero_window_probe)
        {
            if (!seg.has(tcp_flag::rst))
            {
                send_ack(c);
            }
            return;
        }
        heard_from_peer(c, now);

        // 2. RST (RFC 5961: only an exact match resets; otherwise challenge).
        if (seg.has(tcp_flag::rst))
        {
            if (seg.seq == c.rcv_nxt)
            {
                finish(c, close_reason::reset);
            }
            else
            {
                send_ack(c);
            }
            return;
        }

        // 3. SYN in a synchronized state: challenge ACK. A retransmitted SYN in SYN-RECEIVED repeats the SYN-ACK.
        if (seg.has(tcp_flag::syn))
        {
            if (c.state == tcp_state::syn_received && seg.seq == c.irs)
            {
                send_syn(c);
            }
            else
            {
                send_ack(c);
            }
            return;
        }

        // RFC 7323 4.3: remember the TSval to echo from segments that advance the left window edge.
        if (c.timestamps_ok && seg.options.timestamps && seq_le(seg.seq, c.last_ack_sent) &&
            timestamp_not_older(seg.options.timestamps->first, c.ts_recent))
        {
            c.ts_recent = seg.options.timestamps->first;
            c.ts_recent_time = now;
        }

        // 4. ACK.
        if (!seg.has(tcp_flag::ack))
        {
            return;
        }
        if (c.state == tcp_state::syn_received)
        {
            if (seg.ack != c.iss + 1)
            {
                tcp_header header;
                header.seq = seg.ack;
                header.flags = tcp_flag::rst;
                auto packet = take_buffer();
                build_tcp(packet, c.local, c.remote, header, {}, config.hop_limit);
                emit_packet(std::move(packet));
                ++stats.tcp_resets_sent;
                return;
            }
            c.snd_una = seg.ack;
            c.snd_wnd = static_cast<std::uint32_t>(seg.window) << c.snd_wscale;
            c.snd_wl1 = seg.seq;
            c.snd_wl2 = seg.ack;
            if (!c.have_rtt && c.retransmits == 0 && c.rto_deadline)
            {
                // The SYN-ACK was sent once: its RTT is a valid sample.
                rtt_sample(c, duration_cast<microseconds>(now - (*c.rto_deadline - c.rto)));
            }
            become_established(c, now);
            if (c.fin_requested)
            {
                c.state = tcp_state::fin_wait_1;
            }
        }
        if (!on_ack(c, seg, now))
        {
            return; // the connection ended
        }

        // 5. Data.
        if (!seg.payload.empty() || seg.has(tcp_flag::fin))
        {
            if (c.app_closed && seq_gt(seg.seq + static_cast<std::uint32_t>(seg.payload.size()), c.rcv_nxt))
            {
                // Data for a closed handle would be lost: abort (RFC 9293 3.10.4 note, RFC 2525).
                send_reset(c);
                erase(c);
                return;
            }
            if (!zero_window_probe)
            {
                on_data(c, seg, now);
            }
            else
            {
                c.ack_now = true;
            }
        }

        // 6. Reply.
        if (c.state == tcp_state::time_wait || c.state == tcp_state::closed)
        {
            if (c.ack_now)
            {
                send_ack(c);
            }
            return;
        }
        flush(c, now);
    }

    void record_sack(connection& c, const tcp_segment& seg)
    {
        for (std::size_t i = 0; i < seg.options.sack_count; ++i)
        {
            auto [left, right] = seg.options.sack[i];
            // Only ranges that are new to us, above the cumulative ACK and within what we sent.
            if (!seq_lt(left, right) || !seq_gt(right, seg.ack) || seq_gt(right, c.snd_max))
            {
                continue;
            }
            if (seq_lt(left, seg.ack))
            {
                left = seg.ack;
            }
            auto position = std::ranges::find_if(c.sacked, [&](const auto& r) { return seq_gt(r.first, left); });
            position = c.sacked.insert(position, {left, right});
            // Merge with neighbours.
            if (position != c.sacked.begin() && seq_ge(std::prev(position)->second, position->first))
            {
                --position;
                if (seq_gt(std::next(position)->second, position->second))
                {
                    position->second = std::next(position)->second;
                }
                c.sacked.erase(std::next(position));
            }
            while (std::next(position) != c.sacked.end() && seq_ge(position->second, std::next(position)->first))
            {
                if (seq_gt(std::next(position)->second, position->second))
                {
                    position->second = std::next(position)->second;
                }
                c.sacked.erase(std::next(position));
            }
        }
    }

    void drop_acknowledged_sacks(connection& c)
    {
        while (!c.sacked.empty() && seq_le(c.sacked.front().second, c.snd_una))
        {
            c.sacked.erase(c.sacked.begin());
        }
        if (!c.sacked.empty() && seq_lt(c.sacked.front().first, c.snd_una))
        {
            c.sacked.front().first = c.snd_una;
        }
    }

    // A loss was detected: the new ssthresh for `flight` bytes outstanding.
    std::uint32_t congestion_event(connection& c, std::uint32_t flight)
    {
        c.hystart.stop();
        if (c.timestamps_ok && !c.undo)
        {
            // A timeout during recovery keeps the snapshot from before the recovery: the first retransmission
            // is the one whose timestamp tells whether it was needed.
            c.undo = connection::undo_state{c.cwnd, c.ssthresh, c.cubic, timestamp_value(), c.snd_una};
        }
        if (config.tcp.congestion == congestion_control::cubic)
        {
            return c.cubic.on_congestion(c.cwnd, flight, c.smss);
        }
        return std::max(flight / 2, 2u * c.smss);
    }

    // Congestion avoidance and slow start for `acked` new bytes. `flight` was outstanding before this ACK.
    void grow_window(connection& c, std::uint32_t acked, std::uint32_t flight, time_point now)
    {
        // Grow only while cwnd is what limits the sender (RFC 7661, RFC 9438 4.2): not the peer's window, the
        // send buffer or the application. In slow start a half-used window counts, as on Linux, because the
        // window doubles every round trip.
        if (c.cwnd < c.ssthresh)
        {
            if (2 * static_cast<std::uint64_t>(flight) < c.cwnd)
            {
                return;
            }
            if (config.tcp.hystart && c.hystart.active())
            {
                const auto growth = c.hystart.on_ack(acked, c.smss, c.snd_una, c.snd_max);
                c.cwnd += growth.increase;
                if (growth.exit)
                {
                    c.ssthresh = c.cwnd;
                }
                return;
            }
            // RFC 5681 (and RFC 3465 L=1 after a timeout): at most one segment per ACK.
            c.cwnd += std::min<std::uint32_t>(acked, c.smss);
            return;
        }
        if (static_cast<std::uint64_t>(flight) + 2u * c.smss < c.cwnd)
        {
            c.cubic.on_idle();
            return;
        }
        if (config.tcp.congestion == congestion_control::cubic)
        {
            c.cwnd = c.cubic.on_ack(c.cwnd, acked, c.smss, now, c.have_rtt ? c.srtt : microseconds{0});
            return;
        }
        c.cwnd += std::max<std::uint32_t>(
            1, static_cast<std::uint32_t>(static_cast<std::uint64_t>(c.smss) * c.smss / c.cwnd));
    }

    void enter_sack_recovery(connection& c)
    {
        const std::uint32_t flight = unsacked_below(c, c.snd_max);
        c.ssthresh = congestion_event(c, flight);
        c.cwnd = c.ssthresh;
        c.recover = c.snd_max;
        c.high_rxt = c.snd_una;
        c.in_recovery = true;
        c.snd_nxt = c.snd_max;
    }

    // Returns false if the connection was closed and erased.
    bool on_ack(connection& c, const tcp_segment& seg, time_point now)
    {
        if (seq_gt(seg.ack, c.snd_max))
        {
            send_ack(c); // acknowledges data never sent
            return true;
        }
        const std::uint32_t window = static_cast<std::uint32_t>(seg.window) << c.snd_wscale;
        const std::uint32_t sacked_before = c.sacked_bytes();
        const std::uint32_t flight_before = c.snd_max - c.snd_una - sacked_before;
        if (c.sack_ok)
        {
            record_sack(c, seg);
        }
        if (seq_gt(seg.ack, c.snd_una))
        {
            const std::uint32_t acked = seg.ack - c.snd_una;
            // Release acknowledged data (the FIN occupies one sequence number past the buffer).
            const std::uint32_t data_acked = std::min<std::uint32_t>(
                seg.ack - c.send_base, static_cast<std::uint32_t>(c.send_buffer.size()));
            const bool fin_acked = c.fin_sent() && seq_ge(seg.ack, c.fin_seq() + 1);
            c.send_buffer.consume(data_acked);
            c.send_base += data_acked;
            c.snd_una = seg.ack;
            if (seq_lt(c.snd_nxt, c.snd_una))
            {
                c.snd_nxt = c.snd_una;
            }
            drop_acknowledged_sacks(c);
            if (c.timestamps_ok && seg.options.timestamps && seg.options.timestamps->second != 0)
            {
                // RFC 7323 RTTM: every ACK that advances carries a usable sample, retransmissions included.
                const auto echoed = static_cast<std::int32_t>(timestamp_value() - seg.options.timestamps->second);
                if (echoed >= 0)
                {
                    rtt_sample(c, std::chrono::milliseconds(echoed));
                }
                c.rtt_probe.reset();
            }
            else if (c.rtt_probe && seq_ge(seg.ack, c.rtt_probe->first))
            {
                rtt_sample(c, duration_cast<microseconds>(now - c.rtt_probe->second));
                c.rtt_probe.reset();
            }
            if (c.undo && seq_gt(seg.ack, c.undo->seq))
            {
                const auto& ts = seg.options.timestamps;
                if (ts && ts->second != 0 && static_cast<std::int32_t>(ts->second - c.undo->tsval) < 0)
                {
                    undo_congestion(c);
                }
                c.undo.reset();
            }
            c.retransmits = 0;
            c.persist_deadline.reset();
            if (c.in_recovery)
            {
                if (seq_ge(seg.ack, c.recover))
                {
                    c.in_recovery = false;
                    c.cwnd = c.ssthresh;
                }
                else if (c.sack_ok)
                {
                    // Partial ACK under SACK: recovery_transmit() keeps filling the remaining holes.
                }
                else
                {
                    // NewReno partial ACK: retransmit the next hole, deflate by the amount acknowledged.
                    send_from(c, c.snd_una, c.smss, now);
                    c.cwnd = c.cwnd > acked ? c.cwnd - acked + c.smss : c.smss;
                }
            }
            else
            {
                grow_window(c, acked, flight_before, now);
            }
            c.dup_acks = 0;
            c.rto_deadline = c.snd_una == c.snd_max ? std::nullopt : std::optional(now + c.rto);
            if (c.writable_wanted && c.owned && c.send_buffer.size() < config.tcp.send_buffer)
            {
                c.writable_wanted = false;
                push_event(stack_event::kind::tcp_writable, c);
            }
            if (fin_acked)
            {
                switch (c.state)
                {
                case tcp_state::fin_wait_1:
                    c.state = tcp_state::fin_wait_2;
                    if (c.app_closed)
                    {
                        c.state_deadline = now + config.tcp.fin_wait_2_timeout;
                    }
                    break;
                case tcp_state::closing:
                    enter_time_wait(c, now);
                    break;
                case tcp_state::last_ack:
                    c.state = tcp_state::closed;
                    c.rto_deadline.reset();
                    c.persist_deadline.reset();
                    c.delayed_ack_deadline.reset();
                    c.keepalive_deadline.reset();
                    if (!complete_if_drained(c))
                    {
                        return false;
                    }
                    break;
                default:
                    break;
                }
            }
        }
        else if (seg.ack == c.snd_una && seg.payload.empty() && !seg.has(tcp_flag::fin) && window == c.snd_wnd &&
                 c.snd_max != c.snd_una)
        {
            ++c.dup_acks;
            if (c.sack_ok)
            {
                // RFC 6675 5: three duplicate ACKs, or IsLost(HighACK + 1).
                const bool lost = c.dup_acks >= 3 || c.sacked_bytes() > 2u * c.smss;
                if (lost && !c.in_recovery)
                {
                    enter_sack_recovery(c);
                    // RFC 6675 5 (4.3): the first segment presumed lost goes out at once, whatever the pipe.
                    std::uint32_t hole = c.snd_una;
                    for (const auto& [left, right] : c.sacked)
                    {
                        if (seq_le(left, hole) && seq_lt(hole, right))
                        {
                            hole = right;
                        }
                    }
                    if (const std::uint32_t used = send_from(c, hole, c.smss, now))
                    {
                        c.high_rxt = hole + used;
                    }
                }
                (void)sacked_before;
            }
            else if (c.dup_acks == 3 && !c.in_recovery)
            {
                // RFC 6582 fast retransmit / fast recovery.
                c.ssthresh = congestion_event(c, c.flight());
                c.recover = c.snd_max;
                c.in_recovery = true;
                send_from(c, c.snd_una, c.smss, now);
                c.cwnd = c.ssthresh + 3u * c.smss;
            }
            else if (c.dup_acks > 3 && c.in_recovery)
            {
                c.cwnd += c.smss;
            }
        }
        // Window update (RFC 9293 3.10.7.4, fifth check).
        if (seq_lt(c.snd_wl1, seg.seq) || (c.snd_wl1 == seg.seq && seq_le(c.snd_wl2, seg.ack)))
        {
            c.snd_wnd = window;
            c.snd_wl1 = seg.seq;
            c.snd_wl2 = seg.ack;
            if (window > 0)
            {
                c.persist_deadline.reset();
            }
        }
        // A closed window answered by a live peer is probed by the persist timer, not timed out by RTO: rewind
        // anything sent beyond the window and keep probing without counting retransmissions.
        const bool unsent = c.snd_nxt - c.send_base < c.send_buffer.size() || (c.fin_requested && !c.fin_sent());
        if (c.snd_wnd == 0 && seg.ack == c.snd_una && (c.flight() > 0 || unsent))
        {
            c.retransmits = 0;
            c.rto_deadline.reset();
            c.rtt_probe.reset();
            c.snd_nxt = c.snd_una;
            if (!c.persist_deadline)
            {
                c.persist_deadline = now + c.rto;
            }
        }
        return true;
    }

    void on_data(connection& c, const tcp_segment& seg, time_point now)
    {
        std::uint32_t seq = seg.seq;
        auto payload = seg.payload;
        bool fin = seg.has(tcp_flag::fin);
        const std::uint32_t fin_position = seg.seq + static_cast<std::uint32_t>(seg.payload.size());
        // Trim what was already received.
        if (seq_lt(seq, c.rcv_nxt))
        {
            const std::uint32_t old = c.rcv_nxt - seq;
            payload = old >= payload.size() ? std::span<const std::byte>{} : payload.subspan(old);
            seq = c.rcv_nxt;
        }
        // Trim what exceeds the window; a FIN beyond it is dropped with the excess.
        const std::uint32_t room = (c.rcv_nxt + receive_window(c)) - seq;
        if (payload.size() > room)
        {
            payload = payload.first(room);
            fin = false;
        }
        if (!c.can_receive_data())
        {
            payload = {};
        }
        if (fin)
        {
            if (c.fin_received)
            {
                c.ack_now = true; // retransmitted FIN: our ACK was lost
                if (c.state == tcp_state::time_wait)
                {
                    c.state_deadline = now + config.tcp.time_wait;
                }
            }
            else if (c.can_receive_data())
            {
                c.remote_fin = fin_position;
            }
        }

        if (!payload.empty())
        {
            if (seq == c.rcv_nxt)
            {
                // A segment that fills all or part of a hole is acknowledged at once (RFC 5681 4.2), so the
                // sender learns of the repair without waiting for the delayed-ACK timer.
                const bool hole = !c.out_of_order.empty();
                c.receive_buffer.append(payload);
                c.rcv_nxt += static_cast<std::uint32_t>(payload.size());
                merge_out_of_order(c);
                ++c.unacked_segments;
                if (c.unacked_segments >= 2 || hole)
                {
                    c.ack_now = true;
                }
                notify_readable(c);
            }
            else
            {
                store_out_of_order(c, seq, payload);
                c.ack_now = true; // duplicate ACK tells the sender about the hole
            }
        }
        else if (fin && seq_gt(fin_position, c.rcv_nxt))
        {
            c.ack_now = true; // FIN beyond a hole
        }

        if (c.remote_fin && *c.remote_fin == c.rcv_nxt && !c.fin_received)
        {
            c.rcv_nxt += 1;
            c.fin_received = true;
            c.ack_now = true;
            switch (c.state)
            {
            case tcp_state::established:
                c.state = tcp_state::close_wait;
                break;
            case tcp_state::fin_wait_1:
                if (c.fin_sent() && c.snd_una == c.fin_seq() + 1)
                {
                    enter_time_wait(c, now);
                }
                else
                {
                    c.state = tcp_state::closing;
                }
                break;
            case tcp_state::fin_wait_2:
                enter_time_wait(c, now);
                break;
            default:
                break;
            }
            notify_readable(c);
        }
    }

    void store_out_of_order(connection& c, std::uint32_t seq, std::span<const std::byte> payload)
    {
        c.last_out_of_order = seq;
        if (c.out_of_order_bytes + payload.size() > config.tcp.receive_buffer)
        {
            return; // bounded: the sender will retransmit
        }
        auto position = std::ranges::find_if(c.out_of_order, [&](const ooo_segment& s) { return seq_lt(seq, s.seq); });
        if (position != c.out_of_order.begin())
        {
            const auto& previous = *(position - 1);
            if (seq_le(seq + static_cast<std::uint32_t>(payload.size()),
                       previous.seq + static_cast<std::uint32_t>(previous.data.size())))
            {
                return; // already held
            }
        }
        c.out_of_order_bytes += payload.size();
        c.out_of_order.insert(position, ooo_segment{seq, {payload.begin(), payload.end()}});
    }

    void merge_out_of_order(connection& c)
    {
        while (!c.out_of_order.empty())
        {
            auto& front = c.out_of_order.front();
            const std::uint32_t end = front.seq + static_cast<std::uint32_t>(front.data.size());
            if (seq_gt(front.seq, c.rcv_nxt))
            {
                break;
            }
            if (seq_gt(end, c.rcv_nxt))
            {
                const std::uint32_t skip = c.rcv_nxt - front.seq;
                c.receive_buffer.append(std::span<const std::byte>(front.data).subspan(skip));
                c.rcv_nxt = end;
            }
            c.out_of_order_bytes -= front.data.size();
            c.out_of_order.erase(c.out_of_order.begin());
        }
    }

    void on_udp(const ip_packet& ip, time_point now)
    {
        auto datagram = parse_udp(ip);
        if (!datagram)
        {
            ++stats.dropped_malformed;
            return;
        }
        stack_event event;
        event.type = stack_event::kind::udp_datagram;
        event.source = {ip.source, datagram->source_port};
        event.destination = {ip.destination, datagram->destination_port};
        udp_closed.clear();
        event.connection = udp.on_outbound(event.source, event.destination, now, next_id, udp_closed);
        if (event.connection == next_id)
        {
            ++next_id;
        }
        report_udp_closed();
        event.payload.assign(datagram->payload.begin(), datagram->payload.end());
        events.push_back(std::move(event));
    }

    void report_udp_closed()
    {
        for (const auto& closed : udp_closed)
        {
            stack_event event;
            event.type = stack_event::kind::udp_closed;
            event.connection = closed.id;
            event.source = closed.device;
            event.destination = closed.first_remote;
            events.push_back(std::move(event));
        }
        udp_closed.clear();
        stats.udp_sessions = udp.size();
    }

    // ICMP or ICMPv6 destination unreachable to `device_side`, quoting a packet of the flow it sent to `remote`:
    // its IP header and the first 8 bytes of the transport header (ports, then the UDP length or TCP sequence).
    void send_unreachable(std::uint8_t protocol, const endpoint& device_side, const endpoint& remote,
                          unreachable_reason reason, std::uint32_t tcp_seq)
    {
        const bool v4 = device_side.address.version == ip_version::v4;
        std::array<std::byte, 8> transport{};
        const auto put16 = [&](std::size_t at, std::uint16_t value) {
            transport[at] = static_cast<std::byte>(value >> 8);
            transport[at + 1] = static_cast<std::byte>(value);
        };
        put16(0, device_side.port);
        put16(2, remote.port);
        if (protocol == ip_protocol::tcp)
        {
            put16(4, static_cast<std::uint16_t>(tcp_seq >> 16));
            put16(6, static_cast<std::uint16_t>(tcp_seq));
        }
        else
        {
            put16(4, 8); // UDP length of a header alone; the original length is not kept
        }
        std::vector<std::byte> body(4); // unused (ICMPv4) or unused/MTU (ICMPv6) word
        std::vector<std::byte> quote;
        build_ip(quote, device_side.address, remote.address, protocol, transport, config.hop_limit);
        body.insert(body.end(), quote.begin(), quote.end());
        std::uint8_t type = v4 ? 3 : 1;
        std::uint8_t code = 0;
        switch (reason)
        {
        case unreachable_reason::network:
            code = 0;
            break;
        case unreachable_reason::host:
            code = v4 ? 1 : 3;
            break;
        case unreachable_reason::port:
            code = v4 ? 3 : 4;
            break;
        case unreachable_reason::prohibited:
            code = v4 ? 13 : 1;
            break;
        }
        auto packet = take_buffer();
        build_icmp(packet, remote.address, device_side.address, type, code, body, config.hop_limit);
        emit_packet(std::move(packet));
        ++stats.icmp_errors_sent;
    }

    void on_icmp(const ip_packet& ip, time_point now)
    {
        auto message = parse_icmp(ip);
        if (!message)
        {
            ++stats.dropped_malformed;
            return;
        }
        const bool v4 = ip.version == ip_version::v4;
        const std::uint8_t echo_request = v4 ? 8 : 128;
        const std::uint8_t echo_reply = v4 ? 0 : 129;
        if (message->type == echo_request && message->code == 0 && config.reply_to_echo)
        {
            auto packet = take_buffer();
            build_icmp(packet, ip.destination, ip.source, echo_reply, 0, message->body, config.hop_limit);
            emit_packet(std::move(packet));
            return;
        }
        // Errors about a TCP segment we sent: ICMPv4 3 (unreachable; code 4 = fragmentation needed) and 11
        // (time exceeded); ICMPv6 1 (unreachable), 2 (packet too big) and 3 (time exceeded).
        const bool too_big = v4 ? (message->type == 3 && message->code == 4) : message->type == 2;
        const bool unreachable = v4 ? (message->type == 3 && message->code != 4) || message->type == 11
                                    : message->type == 1 || message->type == 3;
        if ((too_big || unreachable) && on_icmp_error(ip.version, *message, too_big, now))
        {
            return;
        }
        ++stats.dropped_unsupported;
    }

    // The 4-tuple and sequence number of the TCP segment an ICMP error quotes (RFC 792 / RFC 4443: the
    // invoking packet's IP header and at least 8 bytes of its payload follow the 4-byte rest-of-header).
    struct quoted_segment
    {
        endpoint source;
        endpoint destination;
        std::uint32_t seq = 0;
    };

    static std::optional<quoted_segment> parse_quoted(ip_version version, std::span<const std::byte> quoted)
    {
        const auto u8 = [&](std::size_t at) { return std::to_integer<std::uint8_t>(quoted[at]); };
        const auto u16 = [&](std::size_t at) { return static_cast<std::uint16_t>(u8(at) << 8 | u8(at + 1)); };
        std::size_t header = 0;
        std::size_t address_at = 0;
        std::size_t address_size = 0;
        if (version == ip_version::v4)
        {
            if (quoted.size() < 20 || (u8(0) >> 4) != 4 || u8(9) != ip_protocol::tcp)
            {
                return std::nullopt;
            }
            header = static_cast<std::size_t>(u8(0) & 0x0f) * 4;
            address_at = 12;
            address_size = 4;
        }
        else
        {
            if (quoted.size() < 40 || (u8(0) >> 4) != 6 || u8(6) != ip_protocol::tcp)
            {
                return std::nullopt; // we never send extension headers on TCP
            }
            header = 40;
            address_at = 8;
            address_size = 16;
        }
        if (header < 20 || quoted.size() < header + 8)
        {
            return std::nullopt;
        }
        quoted_segment out;
        out.source.address.version = out.destination.address.version = version;
        std::memcpy(out.source.address.bytes.data(), quoted.data() + address_at, address_size);
        std::memcpy(out.destination.address.bytes.data(), quoted.data() + address_at + address_size, address_size);
        out.source.port = u16(header);
        out.destination.port = u16(header + 2);
        out.seq = static_cast<std::uint32_t>(u16(header + 4)) << 16 | u16(header + 6);
        return out;
    }

    // Returns true if the error matched a connection and was applied.
    bool on_icmp_error(ip_version version, const icmp_message& message, bool too_big, time_point now)
    {
        if (message.body.size() < 4)
        {
            return false;
        }
        const auto quoted = parse_quoted(version, message.body.subspan(4));
        if (!quoted)
        {
            return false;
        }
        const auto it = flows.find(flow_key{quoted->source, quoted->destination});
        if (it == flows.end())
        {
            return false;
        }
        auto& c = connections.at(it->second);
        // RFC 5927 4.1: only errors about data in flight; anything else may be forged.
        if (c.state == tcp_state::syn_pending || !seq_ge(quoted->seq, c.snd_una) || !seq_lt(quoted->seq, c.snd_max))
        {
            return false;
        }
        ++stats.icmp_errors_applied;
        const auto id = c.id;
        if (too_big)
        {
            const auto body = message.body;
            const auto u8 = [&](std::size_t at) { return std::to_integer<std::uint32_t>(body[at]); };
            // ICMPv4 carries the next-hop MTU in the low 16 bits (RFC 1191), ICMPv6 in all 32 (RFC 8201).
            std::uint32_t mtu = version == ip_version::v4 ? (u8(2) << 8 | u8(3))
                                                          : (u8(0) << 24 | u8(1) << 16 | u8(2) << 8 | u8(3));
            if (mtu == 0)
            {
                return true; // a pre-RFC 1191 router: no usable MTU
            }
            path_mtu(c, mtu, now);
        }
        else if (c.state == tcp_state::syn_sent || c.state == tcp_state::syn_received)
        {
            // An error during the handshake ends it, as on Linux. Later ones are soft (RFC 1122 4.2.3.9): the
            // retransmission timer decides.
            finish(c, close_reason::unreachable);
            return true;
        }
        reschedule(id);
        return true;
    }

    // Packetization-layer response to a smaller path MTU (RFC 1191 / RFC 8201): shrink the segment size and
    // resend what is in flight at the new size, without treating it as congestion.
    void path_mtu(connection& c, std::uint32_t mtu, time_point now)
    {
        const bool v4 = c.local.address.version == ip_version::v4;
        const std::uint32_t floor = v4 ? 576 : 1280; // the minimums every path must carry
        mtu = std::clamp<std::uint32_t>(mtu, floor, config.mtu);
        const auto mss = static_cast<std::uint16_t>(mtu - ip_header_size(c.local.address.version) - 20);
        if (mss >= c.smss)
        {
            return;
        }
        c.smss = mss;
        if (!c.synchronized() || c.snd_una == c.snd_max)
        {
            return;
        }
        c.rtt_probe.reset(); // Karn: the resent segments give no RTT sample
        c.snd_nxt = c.snd_una;
        c.high_rxt = c.snd_una;
        transmit(c, now);
    }

    // ---- timer handlers -----------------------------------------------------------------------------------

    void on_timers(connection& c, time_point now)
    {
        if (c.state_deadline && *c.state_deadline <= now)
        {
            c.state_deadline.reset();
            if (c.state == tcp_state::syn_pending)
            {
                finish(c, close_reason::timeout);
                return;
            }
            if (c.state == tcp_state::time_wait && c.owned)
            {
                c.state = tcp_state::closed; // unread data keeps the handle until it is read
                return;
            }
            if (c.state == tcp_state::time_wait || c.state == tcp_state::fin_wait_2)
            {
                erase(c);
                return;
            }
        }
        if (c.rto_deadline && *c.rto_deadline <= now)
        {
            if (!on_retransmit_timeout(c, now))
            {
                return;
            }
        }
        if (c.persist_deadline && *c.persist_deadline <= now)
        {
            // Zero-window probe: push one byte past the window (RFC 9293 3.8.6.1).
            c.persist_deadline.reset();
            const std::uint32_t used = send_from(c, c.snd_nxt, 1, now);
            c.snd_nxt += used;
            if (seq_gt(c.snd_nxt, c.snd_max))
            {
                c.snd_max = c.snd_nxt;
            }
            c.rto = std::min(c.rto * 2, duration_cast<microseconds>(config.tcp.max_rto));
        }
        if (c.delayed_ack_deadline && *c.delayed_ack_deadline <= now)
        {
            send_ack(c);
        }
        if (c.keepalive_deadline && *c.keepalive_deadline <= now)
        {
            on_keepalive(c, now);
        }
    }

    // RFC 9293 3.8.4 / RFC 1122 4.2.3.6: a probe is an ACK one below SND.UNA, which a live peer must answer.
    void on_keepalive(connection& c, time_point now)
    {
        c.keepalive_deadline.reset();
        const bool idle_state = c.state == tcp_state::established || c.state == tcp_state::close_wait ||
                                c.state == tcp_state::fin_wait_2;
        if (!idle_state)
        {
            return; // handshakes and closes have their own timers
        }
        const bool sending = c.snd_una != c.snd_max || c.snd_nxt - c.send_base < c.send_buffer.size();
        if (sending)
        {
            // Retransmission or persist timers already watch a connection with data to deliver.
            c.keepalive_deadline = now + *config.tcp.keepalive_idle;
            return;
        }
        if (c.keepalive_probes >= config.tcp.keepalive_probes)
        {
            send_reset(c);
            finish(c, close_reason::timeout);
            return;
        }
        ++c.keepalive_probes;
        ++stats.tcp_keepalive_probes;
        send_segment(c, c.snd_una - 1, tcp_flag::ack, {});
        c.keepalive_deadline = now + config.tcp.keepalive_interval;
    }

    // Returns false if the connection gave up and was erased.
    bool on_retransmit_timeout(connection& c, time_point now)
    {
        const bool handshake = c.state == tcp_state::syn_sent || c.state == tcp_state::syn_received;
        const unsigned limit = handshake ? config.tcp.syn_retries : config.tcp.max_retransmissions;
        if (c.retransmits >= limit)
        {
            if (!handshake)
            {
                send_reset(c);
            }
            finish(c, close_reason::timeout);
            return false;
        }
        ++c.retransmits;
        ++stats.tcp_retransmissions;
        ++c.retransmitted_segments;
        c.rto = std::min(c.rto * 2, duration_cast<microseconds>(config.tcp.max_rto));
        c.rtt_probe.reset(); // Karn's algorithm
        c.rto_deadline = now + c.rto;
        if (handshake)
        {
            send_syn(c);
            return true;
        }
        // RFC 5681: collapse to one segment and go back to the first unacknowledged byte. SACKed data is
        // skipped, unless timeouts repeat: then the peer may have reneged (RFC 2018 8), so forget the scoreboard.
        if (c.retransmits > 1)
        {
            c.sacked.clear();
        }
        c.high_rxt = c.snd_una;
        if (c.retransmits == 1)
        {
            // Only the first timeout of a loss episode is a congestion event; later ones keep ssthresh
            // (RFC 5681 3.1), which would otherwise be computed from the collapsed window.
            c.ssthresh = congestion_event(c, unsacked_below(c, c.snd_max));
        }
        c.cwnd = c.smss;
        c.in_recovery = false;
        c.dup_acks = 0;
        c.snd_nxt = c.snd_una;
        const std::uint32_t used = send_from(c, c.snd_nxt, c.smss, now);
        c.snd_nxt += used;
        return true;
    }
};

// ---- public interface ---------------------------------------------------------------------------------------

stack::stack(stack_config config)
    : impl_(std::make_unique<implementation>(std::move(config)))
{
}

stack::~stack() = default;
stack::stack(stack&&) noexcept = default;
stack& stack::operator=(stack&&) noexcept = default;

void stack::input(std::span<const std::byte> packet, time_point now)
{
    auto& s = *impl_;
    s.clock = now;
    ++s.stats.packets_in;
    auto ip = parse_ip(packet);
    if (!ip)
    {
        ++s.stats.dropped_malformed;
        return;
    }
    s.dispatch(*ip, now);
}

void stack::advance(time_point now)
{
    auto& s = *impl_;
    s.clock = now;
    s.reassembly.expire(now);
    s.stats.dropped_fragments = s.reassembly.dropped;
    s.run_timers(now);
    s.udp_closed.clear();
    s.udp.expire(now, s.udp_closed);
    s.report_udp_closed();
}

std::optional<time_point> stack::next_deadline() const
{
    const auto& s = *impl_;
    s.check_timers();
    s.drop_stale_timers();
    std::optional<time_point> earliest = s.reassembly.next_deadline();
    if (const auto udp = s.udp.next_deadline(); udp && (!earliest || *udp < *earliest))
    {
        earliest = udp;
    }
    if (!s.timers.empty() && (!earliest || s.timers.front().at < *earliest))
    {
        earliest = s.timers.front().at;
    }
    return earliest;
}

std::optional<std::vector<std::byte>> stack::pop_output()
{
    auto& output = impl_->output;
    if (output.empty())
    {
        return std::nullopt;
    }
    auto packet = std::move(output.front());
    output.pop_front();
    return packet;
}

void stack::recycle(std::vector<std::byte>&& buffer)
{
    if (impl_->spare_buffers.size() < 256)
    {
        buffer.clear();
        impl_->spare_buffers.push_back(std::move(buffer));
    }
}

std::optional<stack_event> stack::pop_event()
{
    auto& events = impl_->events;
    if (events.empty())
    {
        return std::nullopt;
    }
    auto event = std::move(events.front());
    events.pop_front();
    return event;
}

void stack::tcp_accept(connection_id id, time_point now)
{
    impl_->clock = now;
    auto* c = impl_->owned(id);
    if (c && c->state == tcp_state::syn_pending)
    {
        impl_->accept(*c, now);
        impl_->schedule(*c);
    }
}

void stack::tcp_reject(connection_id id, std::optional<unreachable_reason> reason)
{
    auto& s = *impl_;
    auto* c = s.owned(id);
    if (!c || c->state != tcp_state::syn_pending)
    {
        return;
    }
    if (reason)
    {
        // The quoted sequence number is the SYN's, which the device's TCP checks against SND.UNA.
        s.send_unreachable(ip_protocol::tcp, c->remote, c->local, *reason, c->irs);
        s.erase(*c);
        return;
    }
    tcp_header header;
    header.ack = c->rcv_nxt;
    header.flags = tcp_flag::rst | tcp_flag::ack;
    auto packet = s.take_buffer();
    build_tcp(packet, c->local, c->remote, header, {}, s.config.hop_limit);
    s.emit_packet(std::move(packet));
    ++s.stats.tcp_resets_sent;
    s.erase(*c);
}

std::expected<connection_id, std::errc> stack::tcp_connect(const endpoint& local, const endpoint& remote,
                                                          time_point now)
{
    auto& s = *impl_;
    s.clock = now;
    if (local.address.version != remote.address.version)
    {
        return std::unexpected(std::errc::address_family_not_supported);
    }
    const flow_key key{local, remote};
    if (s.flows.contains(key))
    {
        return std::unexpected(std::errc::address_in_use);
    }
    if (s.connections.size() >= s.config.tcp.max_connections)
    {
        return std::unexpected(std::errc::too_many_files_open);
    }
    connection c;
    c.id = s.next_id++;
    c.local = local;
    c.remote = remote;
    c.state = tcp_state::syn_sent;
    c.iss = static_cast<std::uint32_t>(s.rng());
    c.snd_una = c.iss;
    c.snd_nxt = c.snd_max = c.iss + 1;
    c.send_base = c.iss + 1;
    c.smss = s.local_mss(local.address.version);
    if (s.config.tcp.window_scaling)
    {
        c.window_scaling = true;
        c.rcv_wscale = s.choose_window_scale();
    }
    c.sack_ok = s.config.tcp.sack;              // offered; confirmed by the SYN-ACK
    c.timestamps_ok = s.config.tcp.timestamps;  // likewise
    s.reset_rto(c);
    const auto id = c.id;
    s.flows.emplace(key, id);
    auto& stored = s.connections.emplace(id, std::move(c)).first->second;
    s.stats.tcp_connections = s.connections.size();
    s.send_syn(stored);
    stored.rtt_probe = std::pair{stored.iss + 1, now};
    stored.rto_deadline = now + stored.rto;
    s.schedule(stored);
    return id;
}

std::size_t stack::tcp_send(connection_id id, std::span<const std::byte> data, time_point now)
{
    auto& s = *impl_;
    s.clock = now;
    auto* c = s.owned(id);
    if (!c || c->fin_requested || c->app_closed)
    {
        return 0;
    }
    const bool can_queue = c->state == tcp_state::established || c->state == tcp_state::close_wait ||
                           c->state == tcp_state::syn_received || c->state == tcp_state::syn_sent;
    if (!can_queue)
    {
        return 0;
    }
    const std::size_t room =
        c->send_buffer.size() >= s.config.tcp.send_buffer ? 0 : s.config.tcp.send_buffer - c->send_buffer.size();
    const std::size_t accepted = std::min(room, data.size());
    c->send_buffer.append(data.first(accepted));
    if (accepted < data.size())
    {
        c->writable_wanted = true;
    }
    s.transmit(*c, now);
    s.schedule(*c);
    return accepted;
}

std::size_t stack::tcp_receive(connection_id id, std::span<std::byte> buffer, time_point now)
{
    auto& s = *impl_;
    s.clock = now;
    auto* c = s.owned(id);
    if (!c)
    {
        return 0;
    }
    const std::size_t count = std::min(buffer.size(), c->receive_buffer.size());
    c->receive_buffer.copy(0, buffer.first(count));
    c->receive_buffer.consume(count);
    if (c->receive_buffer.empty())
    {
        c->readable_pending = false;
        if (!s.complete_if_drained(*c))
        {
            return count;
        }
    }
    // Receiver-side silly window avoidance: announce the opened window once it grew by a segment or half
    // the buffer (RFC 9293 3.8.6.2.2).
    if (count > 0 && c->synchronized() && !c->fin_received)
    {
        const std::uint32_t window = s.receive_window(*c);
        const std::uint32_t threshold = std::min<std::uint32_t>(s.config.tcp.receive_buffer / 2, c->smss);
        if (window >= c->advertised_window + threshold)
        {
            s.send_ack(*c);
        }
    }
    s.schedule(*c);
    return count;
}

void stack::tcp_shutdown(connection_id id, time_point now)
{
    auto& s = *impl_;
    s.clock = now;
    auto* c = s.owned(id);
    if (!c || c->fin_requested)
    {
        return;
    }
    switch (c->state)
    {
    case tcp_state::syn_pending:
        tcp_reject(id);
        return;
    case tcp_state::syn_sent:
        s.erase(*c);
        return;
    case tcp_state::syn_received:
        c->fin_requested = true; // FIN follows once the handshake completes
        return;
    case tcp_state::established:
        c->fin_requested = true;
        c->state = tcp_state::fin_wait_1;
        break;
    case tcp_state::close_wait:
        c->fin_requested = true;
        c->state = tcp_state::last_ack;
        break;
    default:
        return;
    }
    s.transmit(*c, now);
    s.schedule(*c);
}

void stack::tcp_close(connection_id id, time_point now)
{
    auto& s = *impl_;
    s.clock = now;
    auto* c = s.owned(id);
    if (!c)
    {
        return;
    }
    if (c->state == tcp_state::closed)
    {
        s.erase(*c);
        return;
    }
    if (c->state == tcp_state::time_wait)
    {
        c->owned = false;
        return;
    }
    if (!c->receive_buffer.empty() || c->state == tcp_state::syn_pending)
    {
        if (c->state == tcp_state::syn_pending)
        {
            tcp_reject(id);
            return;
        }
        s.send_reset(*c);
        s.erase(*c);
        return;
    }
    tcp_shutdown(id, now);
    if ((c = s.find(id)))
    {
        c->owned = false;
        c->app_closed = true;
        if (c->state == tcp_state::fin_wait_2)
        {
            c->state_deadline = now + s.config.tcp.fin_wait_2_timeout;
        }
        s.schedule(*c);
    }
}

void stack::tcp_abort(connection_id id)
{
    auto& s = *impl_;
    auto* c = s.owned(id);
    if (!c)
    {
        return;
    }
    if (c->state == tcp_state::syn_pending)
    {
        tcp_reject(id);
        return;
    }
    if (c->state != tcp_state::syn_sent)
    {
        s.send_reset(*c);
    }
    s.erase(*c);
}

std::optional<tcp_state> stack::tcp_get_state(connection_id id) const
{
    const auto* c = impl_->owned(id);
    return c ? std::optional(c->state) : std::nullopt;
}

std::optional<tcp_status> stack::tcp_get_status(connection_id id) const
{
    const auto* c = impl_->owned(id);
    if (!c)
    {
        return std::nullopt;
    }
    tcp_status status;
    status.state = c->state;
    status.smss = c->smss;
    status.cwnd = c->cwnd;
    if (c->ssthresh != std::numeric_limits<std::uint32_t>::max())
    {
        status.ssthresh = c->ssthresh;
    }
    status.in_flight = c->snd_max - c->snd_una;
    status.send_window = c->snd_wnd;
    status.send_buffered = c->send_buffer.size();
    status.receive_window = c->advertised_window;
    status.receive_buffered = c->receive_buffer.size();
    status.srtt = c->srtt;
    status.rttvar = c->rttvar;
    status.rto = c->rto;
    status.in_recovery = c->in_recovery;
    status.segments_sent = c->segments_sent;
    status.retransmissions = c->retransmitted_segments;
    return status;
}

bool stack::tcp_eof(connection_id id) const
{
    const auto* c = impl_->owned(id);
    return c && c->fin_received && c->receive_buffer.empty();
}

std::size_t stack::tcp_readable(connection_id id) const
{
    const auto* c = impl_->owned(id);
    return c ? c->receive_buffer.size() : 0;
}

std::size_t stack::tcp_writable(connection_id id) const
{
    const auto* c = impl_->owned(id);
    if (!c || c->fin_requested)
    {
        return 0;
    }
    const auto limit = impl_->config.tcp.send_buffer;
    return c->send_buffer.size() >= limit ? 0 : limit - c->send_buffer.size();
}

bool stack::udp_send(const endpoint& source, const endpoint& destination, std::span<const std::byte> payload,
                     time_point now)
{
    auto& s = *impl_;
    if (source.address.version != destination.address.version)
    {
        return false;
    }
    if (payload.size() > 65'507)
    {
        return false;
    }
    s.clock = now;
    if (s.udp.on_inbound(source, destination, now) == detail::udp_sessions::verdict::filtered)
    {
        ++s.stats.udp_filtered;
        return false;
    }
    auto packet = s.take_buffer();
    build_udp(packet, source, destination, payload, s.config.hop_limit);
    if (packet.size() <= s.config.mtu)
    {
        s.emit_packet(std::move(packet));
        return true;
    }
    // Larger than the MTU (a big DNS answer, say): fragment the UDP datagram.
    const auto transport = std::span<const std::byte>(packet).subspan(ip_header_size(source.address.version));
    std::vector<std::vector<std::byte>> fragments;
    build_fragments(fragments, source.address, destination.address, ip_protocol::udp, transport,
                    s.next_fragment_id++, s.config.mtu, s.config.hop_limit);
    for (auto& fragment : fragments)
    {
        s.emit_packet(std::move(fragment));
    }
    return true;
}

void stack::udp_close(connection_id id)
{
    auto& s = *impl_;
    if (s.udp.close(id))
    {
        s.stats.udp_sessions = s.udp.size();
    }
}

bool stack::icmp_unreachable(std::uint8_t protocol, const endpoint& device_side, const endpoint& remote,
                             unreachable_reason reason)
{
    auto& s = *impl_;
    if (device_side.address.version != remote.address.version)
    {
        return false;
    }
    s.send_unreachable(protocol, device_side, remote, reason, 0);
    return true;
}

const stack_statistics& stack::statistics() const noexcept
{
    return impl_->stats;
}
} // namespace tau::tun
