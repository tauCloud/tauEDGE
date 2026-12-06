// Scripted TCP behaviour tests in the spirit of packetdrill: a script plays the device-side peer packet by
// packet against one stack and checks every packet the stack sends, at the time it sends it.
//
// Lines are `TIME ACTION`. TIME is absolute seconds ("0.2") or relative to the previous line ("+0.04").
//
//   < FLAGS SEQ:END(LEN) [ack N] [win N] [<options>]   a segment from the peer
//   > FLAGS SEQ:END(LEN) [ack N] [win N] [<options>]   the stack must send this segment at TIME
//
// FLAGS: S (SYN), F (FIN), R (RST), P (PSH), "." (ACK), as in "S.", "P.", "F.", "R.". Sequence numbers are
// relative: the peer's to its ISN (the first inbound SYN's sequence number), the stack's to its own ISN
// (learned from its first SYN). Options: mss N, wscale N, sackOK, nop, TS val V ecr E, sack A:B ... An
// inbound "ecr *" echoes the stack's latest TSval; an outbound "val *" accepts any. Outbound options are only
// checked when given, and only those given. "win *" accepts any window.
//
// Commands: accept | reject | connect | send N | read N | eof | shutdown | close | abort |
//           event KIND [REASON] | state STATE | quiet (no packet may be pending)
// Before the first packet: config sack|timestamps|window_scaling on|off, config initial_rto|min_rto|
// delayed_ack|keepalive_idle|keepalive_interval|time_wait SECONDS, config keepalive_probes|receive_buffer|
// syn_retries|max_retransmissions N, config congestion reno|cubic.
//
// Every packet the stack sends must be matched by a ">" line before the next "<" line or command.
#include <doctest/doctest.h>

#include <tau/tun/packet.hpp>
#include <tau/tun/stack.hpp>

#include <charconv>
#include <cmath>
#include <deque>
#include <format>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

using namespace tau::tun;
using namespace std::chrono_literals;

namespace
{
const endpoint peer{*ip_address::parse("10.0.0.2"), 40000};
const endpoint stack_end{*ip_address::parse("93.184.216.34"), 443};
constexpr std::uint32_t peer_isn = 0xfffff000; // near the wrap, so relative arithmetic is exercised

struct option_spec
{
    std::optional<std::uint16_t> mss;
    std::optional<std::uint8_t> wscale;
    bool sack_permitted = false;
    bool ts = false;
    std::optional<std::uint32_t> ts_val; // nullopt: any (outbound) / now in ms (inbound)
    std::optional<std::uint32_t> ts_ecr; // nullopt: echo the stack's latest (inbound) / any (outbound)
    std::vector<std::pair<std::uint32_t, std::uint32_t>> sack;
};

struct segment_spec
{
    bool inbound = false;
    std::uint8_t flags = 0;
    std::uint32_t seq = 0;
    std::uint32_t length = 0;
    std::optional<std::uint32_t> ack;
    std::optional<std::uint16_t> window; // nullopt: any (outbound) / 65535 (inbound)
    std::optional<option_spec> options;
};

std::string describe(const tcp_segment& seg, std::uint32_t stack_isn, std::uint32_t peer_base)
{
    std::string flags;
    for (auto [bit, name] : {std::pair{tcp_flag::syn, 'S'}, {tcp_flag::fin, 'F'}, {tcp_flag::rst, 'R'},
                             {tcp_flag::psh, 'P'}, {tcp_flag::ack, '.'}})
    {
        if (seg.has(bit))
        {
            flags += name;
        }
    }
    const std::uint32_t rel = seg.seq - stack_isn;
    std::string out = std::format("{} {}:{}({}) ack {} win {}", flags, rel, rel + seg.payload.size(), seg.payload.size(),
                                  seg.ack - peer_base, seg.window);
    std::string opts;
    const auto add = [&](const std::string& o) { opts += (opts.empty() ? "" : ",") + o; };
    if (seg.options.mss)
    {
        add(std::format("mss {}", *seg.options.mss));
    }
    if (seg.options.sack_permitted)
    {
        add("sackOK");
    }
    if (seg.options.timestamps)
    {
        add(std::format("TS val {} ecr {}", seg.options.timestamps->first, seg.options.timestamps->second));
    }
    if (seg.options.window_scale)
    {
        add(std::format("wscale {}", *seg.options.window_scale));
    }
    if (seg.options.sack_count > 0)
    {
        std::string blocks = "sack";
        for (std::size_t i = 0; i < seg.options.sack_count; ++i)
        {
            blocks += std::format(" {}:{}", seg.options.sack[i].first - peer_base, seg.options.sack[i].second - peer_base);
        }
        add(blocks);
    }
    return opts.empty() ? out : out + " <" + opts + ">";
}

class script_runner
{
public:
    explicit script_runner(std::string_view script)
        : script_(script)
    {
    }

    void run()
    {
        std::istringstream lines{std::string(script_)};
        std::string line;
        while (std::getline(lines, line))
        {
            ++line_number_;
            const auto comment = line.find("//");
            if (comment != std::string::npos)
            {
                line.resize(comment);
            }
            std::istringstream words(line);
            std::string time_text;
            if (!(words >> time_text))
            {
                continue;
            }
            std::string rest;
            std::getline(words, rest);
            current_ = line;
            if (time_text == "config")
            {
                configure(rest);
                continue;
            }
            const double seconds = parse_double(time_text.starts_with('+') ? time_text.substr(1) : time_text);
            const auto at = time_text.starts_with('+') ? last_time_ + to_duration(seconds) : time_point{} + to_duration(seconds);
            last_time_ = at;
            ensure_stack();
            step(at, trim(rest));
            if (failed_)
            {
                return;
            }
        }
        if (!emitted_.empty())
        {
            fail(std::format("unexpected packet at end of script: {}", describe_emitted(emitted_.front())));
        }
    }

private:
    struct emitted
    {
        time_point at;
        std::vector<std::byte> packet;
    };

    static std::chrono::nanoseconds to_duration(double seconds)
    {
        return std::chrono::nanoseconds(static_cast<std::int64_t>(std::llround(seconds * 1e9)));
    }

    static double parse_double(std::string_view text)
    {
        return std::stod(std::string(text));
    }

    static std::string trim(std::string text)
    {
        const auto first = text.find_first_not_of(" \t");
        const auto last = text.find_last_not_of(" \t\r");
        return first == std::string::npos ? std::string{} : text.substr(first, last - first + 1);
    }

    void fail(const std::string& message)
    {
        if (!failed_)
        {
            failed_ = true;
            FAIL_CHECK(std::format("script line {}: {}\n    {}", line_number_, trim(current_), message));
        }
    }

    void configure(const std::string& rest)
    {
        std::istringstream words(rest);
        std::string key;
        std::string value;
        words >> key >> value;
        auto& tcp = config_.tcp;
        const auto ms = [&] { return std::chrono::milliseconds(std::llround(parse_double(value) * 1000)); };
        if (key == "sack")
        {
            tcp.sack = value == "on";
        }
        else if (key == "timestamps")
        {
            tcp.timestamps = value == "on";
        }
        else if (key == "window_scaling")
        {
            tcp.window_scaling = value == "on";
        }
        else if (key == "initial_rto")
        {
            tcp.initial_rto = ms();
        }
        else if (key == "min_rto")
        {
            tcp.min_rto = ms();
        }
        else if (key == "delayed_ack")
        {
            tcp.delayed_ack = ms();
        }
        else if (key == "keepalive_idle")
        {
            tcp.keepalive_idle = ms();
        }
        else if (key == "keepalive_interval")
        {
            tcp.keepalive_interval = ms();
        }
        else if (key == "keepalive_probes")
        {
            tcp.keepalive_probes = static_cast<unsigned>(std::stoul(value));
        }
        else if (key == "receive_buffer")
        {
            tcp.receive_buffer = static_cast<std::uint32_t>(std::stoul(value));
        }
        else if (key == "syn_retries")
        {
            tcp.syn_retries = static_cast<unsigned>(std::stoul(value));
        }
        else if (key == "max_retransmissions")
        {
            tcp.max_retransmissions = static_cast<unsigned>(std::stoul(value));
        }
        else if (key == "time_wait")
        {
            tcp.time_wait = ms();
        }
        else if (key == "congestion")
        {
            tcp.congestion = value == "reno" ? congestion_control::new_reno : congestion_control::cubic;
        }
        else
        {
            fail("unknown config key " + key);
        }
    }

    void ensure_stack()
    {
        if (!net_)
        {
            config_.seed = 1;
            config_.tcp.hystart = false; // scripts reason about plain slow start
            net_.emplace(config_);
        }
    }

    // Run the stack's timers up to `until`, recording what it sends and reports.
    void run_until(time_point until)
    {
        for (;;)
        {
            const auto deadline = net_->next_deadline();
            if (!deadline || *deadline > until)
            {
                break;
            }
            now_ = std::max(now_, *deadline);
            net_->advance(now_);
            collect();
        }
        now_ = std::max(now_, until);
        net_->advance(now_);
        collect();
    }

    void collect()
    {
        while (auto packet = net_->pop_output())
        {
            emitted_.push_back({now_, std::move(*packet)});
        }
        while (auto event = net_->pop_event())
        {
            events_.push_back(std::move(*event));
        }
    }

    std::string describe_emitted(const emitted& e)
    {
        auto ip = parse_ip(e.packet);
        if (!ip)
        {
            return "(not IP)";
        }
        if (ip->protocol != ip_protocol::tcp)
        {
            return std::format("protocol {}", ip->protocol);
        }
        auto seg = parse_tcp(*ip);
        if (!seg)
        {
            return "(bad TCP)";
        }
        const double at = std::chrono::duration<double>(e.at.time_since_epoch()).count();
        return std::format("{:.3f} > {}", at, describe(*seg, stack_isn_.value_or(0), peer_isn));
    }

    void step(time_point at, const std::string& action)
    {
        if (action.starts_with('<'))
        {
            run_until(at);
            if (!emitted_.empty())
            {
                fail("unexpected packet before this one: " + describe_emitted(emitted_.front()));
                return;
            }
            inbound(action.substr(1));
            collect();
            return;
        }
        if (action.starts_with('>'))
        {
            run_until(at);
            outbound(at, action.substr(1));
            return;
        }
        run_until(at);
        if (!emitted_.empty() && !action.starts_with("event") && !action.starts_with("state"))
        {
            fail("unexpected packet before this command: " + describe_emitted(emitted_.front()));
            return;
        }
        command(action);
        collect();
    }

    std::optional<segment_spec> parse_segment(std::string text, bool inbound)
    {
        segment_spec spec;
        spec.inbound = inbound;
        std::string options_text;
        if (const auto open = text.find('<'); open != std::string::npos)
        {
            const auto close = text.find('>', open);
            options_text = text.substr(open + 1, close == std::string::npos ? std::string::npos : close - open - 1);
            text.resize(open);
        }
        std::istringstream words(text);
        std::string flags;
        std::string range;
        words >> flags >> range;
        for (char c : flags)
        {
            switch (c)
            {
            case 'S':
                spec.flags |= tcp_flag::syn;
                break;
            case 'F':
                spec.flags |= tcp_flag::fin;
                break;
            case 'R':
                spec.flags |= tcp_flag::rst;
                break;
            case 'P':
                spec.flags |= tcp_flag::psh;
                break;
            case '.':
                spec.flags |= tcp_flag::ack;
                break;
            default:
                fail(std::format("unknown flag '{}'", c));
                return std::nullopt;
            }
        }
        unsigned start = 0;
        unsigned end = 0;
        unsigned length = 0;
        if (std::sscanf(range.c_str(), "%u:%u(%u)", &start, &end, &length) != 3 || end - start != length)
        {
            fail("bad sequence range " + range);
            return std::nullopt;
        }
        spec.seq = start;
        spec.length = length;
        std::string word;
        while (words >> word)
        {
            std::string value;
            words >> value;
            if (word == "ack")
            {
                spec.ack = static_cast<std::uint32_t>(std::stoul(value));
            }
            else if (word == "win")
            {
                if (value != "*")
                {
                    spec.window = static_cast<std::uint16_t>(std::stoul(value));
                }
            }
            else
            {
                fail("unknown field " + word);
                return std::nullopt;
            }
        }
        if (!options_text.empty())
        {
            spec.options = parse_options(options_text);
        }
        return spec;
    }

    option_spec parse_options(const std::string& text)
    {
        option_spec out;
        std::istringstream items(text);
        std::string item;
        while (std::getline(items, item, ','))
        {
            std::istringstream words(item);
            std::string name;
            words >> name;
            if (name == "mss")
            {
                unsigned v = 0;
                words >> v;
                out.mss = static_cast<std::uint16_t>(v);
            }
            else if (name == "wscale")
            {
                unsigned v = 0;
                words >> v;
                out.wscale = static_cast<std::uint8_t>(v);
            }
            else if (name == "sackOK")
            {
                out.sack_permitted = true;
            }
            else if (name == "nop" || name.empty())
            {
            }
            else if (name == "TS")
            {
                std::string val_word;
                std::string val;
                std::string ecr_word;
                std::string ecr;
                words >> val_word >> val >> ecr_word >> ecr;
                out.ts = true;
                if (val != "*")
                {
                    out.ts_val = static_cast<std::uint32_t>(std::stoul(val));
                }
                if (ecr != "*")
                {
                    out.ts_ecr = static_cast<std::uint32_t>(std::stoul(ecr));
                }
            }
            else if (name == "sack")
            {
                std::string block;
                while (words >> block)
                {
                    unsigned a = 0;
                    unsigned b = 0;
                    std::sscanf(block.c_str(), "%u:%u", &a, &b);
                    out.sack.emplace_back(a, b);
                }
            }
            else
            {
                fail("unknown option " + name);
            }
        }
        return out;
    }

    void inbound(const std::string& text)
    {
        auto spec = parse_segment(text, true);
        if (!spec)
        {
            return;
        }
        tcp_header header;
        header.seq = peer_isn + spec->seq;
        header.flags = spec->flags;
        header.window = spec->window.value_or(65535);
        if (spec->ack)
        {
            if (!stack_isn_)
            {
                fail("ack before the stack's ISN is known");
                return;
            }
            header.ack = *stack_isn_ + *spec->ack;
        }
        if (spec->options)
        {
            const auto& o = *spec->options;
            header.mss = o.mss;
            header.window_scale = o.wscale;
            header.sack_permitted = o.sack_permitted;
            if (o.ts)
            {
                const auto ms = static_cast<std::uint32_t>(
                    std::chrono::duration_cast<std::chrono::milliseconds>(now_.time_since_epoch()).count());
                header.timestamps = std::pair{o.ts_val.value_or(ms), o.ts_ecr.value_or(stack_tsval_)};
            }
            for (const auto& [a, b] : o.sack)
            {
                if (header.sack_count < 4 && stack_isn_)
                {
                    header.sack[header.sack_count++] = {*stack_isn_ + a, *stack_isn_ + b};
                }
            }
        }
        std::vector<std::byte> payload(spec->length, std::byte{'x'});
        std::vector<std::byte> packet;
        build_tcp(packet, peer, stack_end, header, payload);
        net_->input(packet, now_);
    }

    void outbound(time_point at, const std::string& text)
    {
        auto spec = parse_segment(text, false);
        if (!spec)
        {
            return;
        }
        if (emitted_.empty())
        {
            fail("expected packet not sent");
            return;
        }
        auto e = std::move(emitted_.front());
        emitted_.pop_front();
        if (e.at != at)
        {
            fail(std::format("sent at a different time: {}", describe_emitted(e)));
            return;
        }
        auto ip = parse_ip(e.packet);
        REQUIRE(ip);
        REQUIRE(ip->protocol == ip_protocol::tcp);
        auto seg = parse_tcp(*ip);
        REQUIRE(seg);
        if (seg->has(tcp_flag::syn) && !stack_isn_)
        {
            stack_isn_ = seg->seq;
        }
        if (seg->options.timestamps)
        {
            stack_tsval_ = seg->options.timestamps->first;
        }
        const std::uint32_t isn = stack_isn_.value_or(seg->seq);
        bool ok = seg->flags == spec->flags && seg->seq - isn == spec->seq && seg->payload.size() == spec->length;
        if (spec->ack && seg->ack - peer_isn != *spec->ack)
        {
            ok = false;
        }
        if (spec->window && seg->window != *spec->window)
        {
            ok = false;
        }
        if (spec->options)
        {
            const auto& o = *spec->options;
            const auto& got = seg->options;
            if ((o.mss && got.mss != o.mss) || (o.wscale && got.window_scale != o.wscale) ||
                (o.sack_permitted && !got.sack_permitted))
            {
                ok = false;
            }
            if (o.ts && (!got.timestamps || (o.ts_val && got.timestamps->first != *o.ts_val) ||
                         (o.ts_ecr && got.timestamps->second != *o.ts_ecr)))
            {
                ok = false;
            }
            if (!o.sack.empty())
            {
                if (got.sack_count != o.sack.size())
                {
                    ok = false;
                }
                for (std::size_t i = 0; ok && i < o.sack.size(); ++i)
                {
                    if (got.sack[i].first - peer_isn != o.sack[i].first || got.sack[i].second - peer_isn != o.sack[i].second)
                    {
                        ok = false;
                    }
                }
            }
        }
        if (!ok)
        {
            fail("sent instead: " + describe_emitted(e));
        }
    }

    void command(const std::string& text)
    {
        std::istringstream words(text);
        std::string name;
        words >> name;
        const auto id = connection_.value_or(0);
        if (name == "accept")
        {
            // The SYN's tcp_incoming event, unless an "event incoming" line took it already.
            if (!connection_ && !take_event(stack_event::kind::tcp_incoming))
            {
                return;
            }
            net_->tcp_accept(*connection_, now_);
        }
        else if (name == "reject")
        {
            // The SYN's tcp_incoming event, unless an "event incoming" line took it already.
            if (!connection_ && !take_event(stack_event::kind::tcp_incoming))
            {
                return;
            }
            net_->tcp_reject(*connection_);
        }
        else if (name == "connect")
        {
            auto result = net_->tcp_connect(stack_end, peer, now_);
            if (!result)
            {
                fail("tcp_connect failed");
                return;
            }
            connection_ = *result;
        }
        else if (name == "send")
        {
            std::size_t count = 0;
            words >> count;
            std::vector<std::byte> data(count, std::byte{'d'});
            const auto sent = net_->tcp_send(id, data, now_);
            if (sent != count)
            {
                fail(std::format("tcp_send took {} of {} bytes", sent, count));
            }
        }
        else if (name == "read")
        {
            std::size_t count = 0;
            words >> count;
            std::vector<std::byte> buffer(count + 1);
            const auto got = net_->tcp_receive(id, buffer, now_);
            if (got != count)
            {
                fail(std::format("read {} bytes, expected {}", got, count));
            }
        }
        else if (name == "eof")
        {
            if (!net_->tcp_eof(id))
            {
                fail("not at end of stream");
            }
        }
        else if (name == "shutdown")
        {
            net_->tcp_shutdown(id, now_);
        }
        else if (name == "close")
        {
            net_->tcp_close(id, now_);
        }
        else if (name == "abort")
        {
            net_->tcp_abort(id);
        }
        else if (name == "event")
        {
            std::string kind;
            std::string reason;
            words >> kind >> reason;
            const std::pair<const char*, stack_event::kind> kinds[] = {
                {"incoming", stack_event::kind::tcp_incoming}, {"established", stack_event::kind::tcp_established},
                {"readable", stack_event::kind::tcp_readable}, {"writable", stack_event::kind::tcp_writable},
                {"closed", stack_event::kind::tcp_closed}};
            for (const auto& [label, value] : kinds)
            {
                if (kind == label)
                {
                    auto event = take_event(value);
                    if (event && !reason.empty())
                    {
                        const std::pair<const char*, close_reason> reasons[] = {
                            {"normal", close_reason::normal}, {"reset", close_reason::reset},
                            {"timeout", close_reason::timeout}, {"refused", close_reason::refused},
                            {"unreachable", close_reason::unreachable}};
                        for (const auto& [r, v] : reasons)
                        {
                            if (reason == r && event->reason != v)
                            {
                                fail(std::format("closed with reason {}", static_cast<int>(event->reason)));
                            }
                        }
                    }
                    return;
                }
            }
            fail("unknown event " + kind);
        }
        else if (name == "state")
        {
            std::string expected;
            words >> expected;
            const auto state = net_->tcp_get_state(id);
            static constexpr const char* names[] = {"syn_pending", "syn_sent",  "syn_received", "established",
                                                    "fin_wait_1",  "fin_wait_2", "close_wait",   "closing",
                                                    "last_ack",    "time_wait",  "closed"};
            const std::string actual = state ? names[static_cast<int>(*state)] : "gone";
            if (actual != expected)
            {
                fail("state is " + actual);
            }
        }
        else if (name == "quiet")
        {
            // Nothing pending: checked by step() before every command.
        }
        else
        {
            fail("unknown command " + name);
        }
    }

    std::optional<stack_event> take_event(stack_event::kind kind)
    {
        for (auto it = events_.begin(); it != events_.end(); ++it)
        {
            if (it->type == kind)
            {
                auto event = std::move(*it);
                events_.erase(it);
                if (kind == stack_event::kind::tcp_incoming)
                {
                    connection_ = event.connection;
                }
                return event;
            }
        }
        fail(std::format("no {} event", static_cast<int>(kind)));
        return std::nullopt;
    }

    std::string_view script_;
    stack_config config_;
    std::optional<stack> net_;
    time_point now_{};
    time_point last_time_{};
    std::deque<emitted> emitted_;
    std::deque<stack_event> events_;
    std::optional<std::uint32_t> stack_isn_;
    std::uint32_t stack_tsval_ = 0;
    std::optional<connection_id> connection_;
    int line_number_ = 0;
    std::string current_;
    bool failed_ = false;
};

void run_script(std::string_view script)
{
    script_runner(script).run();
}
} // namespace

TEST_CASE("script: passive open, options, data, delayed ACK, passive close")
{
    run_script(R"(
0     < S 0:0(0) win 65535 <mss 1460,sackOK,TS val 100 ecr 0,nop,wscale 7>
+0    event incoming
+0    accept
// SYN-ACK: our MSS (MTU 1500), SACK, timestamps echoing 100, scale 3 for a 256 KB buffer.
+0    > S. 0:0(0) ack 1 win 65535 <mss 1460,sackOK,TS val 0 ecr 100,wscale 3>
+0.01 < . 1:1(0) ack 1 win 1024 <TS val 110 ecr 0>
+0    event established
+0    state established

// One segment is acknowledged after the 40 ms delayed-ACK timer (RFC 9293 3.8.6.3).
+0.1  < P. 1:101(100) ack 1 win 1024 <TS val 210 ecr 0>
+0    event readable
+0.04 > . 1:1(0) ack 101 <TS val 150 ecr 210>
+0    read 100

// A second full-sized segment gets an immediate ACK (at least every second segment). It echoes the first
// segment's timestamp: TS.Recent only moves for a segment starting at or before the last ACK sent
// (RFC 7323 4.3), so the RTT measured by the peer includes the delay.
+0.1  < . 101:1561(1460) ack 1 win 1024 <TS val 300 ecr 150>
+0.01 < . 1561:3021(1460) ack 1 win 1024 <TS val 310 ecr 150>
+0    > . 1:1(0) ack 3021 win 32403 <TS val 260 ecr 300>
// Reading opens the window by at least an MSS: a window update goes out (RFC 9293 3.8.6.2.2).
+0    read 2920
+0    > . 1:1(0) ack 3021 win 32768 <TS val 260 ecr 300>

// Data from the stack: PSH on the last segment of what is queued.
+0.1  send 2000
+0    > . 1:1449(1448) ack 3021 <TS val 360 ecr 300>
+0    > P. 1449:2001(552) ack 3021 <TS val 360 ecr 300>
+0.02 < . 3021:3021(0) ack 2001 win 1024 <TS val 400 ecr 360>

// The peer closes: FIN is acknowledged at once, EOF after the data.
+0.1  < F. 3021:3021(0) ack 2001 win 1024 <TS val 500 ecr 360>
+0    > . 2001:2001(0) ack 3022 <TS val 480 ecr 500>
+0    eof
+0    state close_wait
// shutdown() keeps the handle (close() would release it), so the states stay visible.
+0    shutdown
+0    > F. 2001:2001(0) ack 3022 <TS val 480 ecr 500>
+0    state last_ack
+0.02 < . 3022:3022(0) ack 2002 win 1024 <TS val 520 ecr 480>
+0    event closed normal
)");
}

// The handshake every other script starts with: peer window 1024 << 7, timestamps, SACK. The stack's MSS is
// 1460, so its data segments carry 1448 bytes next to the timestamp option.
constexpr std::string_view handshake = R"(
0     < S 0:0(0) win 65535 <mss 1460,sackOK,TS val 100 ecr 0,nop,wscale 7>
+0    accept
+0    > S. 0:0(0) ack 1 <mss 1460,TS val 0 ecr 100,wscale 3>
+0.01 < . 1:1(0) ack 1 win 1024 <TS val 110 ecr 0>
+0    event established
)";

std::string with_handshake(std::string_view rest, std::string_view config = {})
{
    return std::string(config) + std::string(handshake) + std::string(rest);
}

TEST_CASE("script: an active open retransmits its SYN with exponential backoff")
{
    run_script(R"(
0     connect
+0    > S 0:0(0) win 65535 <mss 1460,sackOK,TS val 0 ecr 0,wscale 3>
// RFC 6298 2.1 and 5.5: initial RTO of 1 s, doubled for every retransmission.
+1    > S 0:0(0) <mss 1460,sackOK,TS val 1000 ecr 0,wscale 3>
+2    > S 0:0(0) <TS val 3000 ecr 0>
+0.5  < S. 0:0(0) ack 1 win 65535 <mss 1400,sackOK,TS val 700 ecr 3000,nop,wscale 7>
+0    > . 1:1(0) ack 1 <TS val 3500 ecr 700>
+0    event established
+0    state established
// The peer's MSS of 1400 bounds our segments: 1388 bytes beside the timestamp option.
+0.1  send 1500
+0    > . 1:1389(1388) ack 1
+0    > P. 1389:1501(112) ack 1
+0.02 < . 1:1(0) ack 1501 win 1024 <TS val 720 ecr 3600>
)");
}

TEST_CASE("script: SYN retransmissions give up after syn_retries")
{
    run_script(R"(
config syn_retries 2
0     connect
+0    > S 0:0(0)
+1    > S 0:0(0)
+2    > S 0:0(0)
+4    event closed timeout
+0    state gone
)");
}

TEST_CASE("script: unacknowledged data is retransmitted with exponential backoff")
{
    run_script(with_handshake(R"(
// The handshake measured 10 ms; the RTO is floored at min_rto 200 ms (RFC 6298 2.4).
+0.1  send 1000
+0    > P. 1:1001(1000) ack 1
+0.2  > P. 1:1001(1000) ack 1
+0.4  > P. 1:1001(1000) ack 1
+0.8  > P. 1:1001(1000) ack 1
+0.1  < . 1:1(0) ack 1001 win 1024 <TS val 2000 ecr *>
+0    quiet
)"));
}

TEST_CASE("script: the retransmission timer gives up after max_retransmissions and resets")
{
    run_script(with_handshake(R"(
+0.1  send 100
+0    > P. 1:101(100) ack 1
+0.2  > P. 1:101(100) ack 1
+0.4  > P. 1:101(100) ack 1
+0.8  > R. 101:101(0) ack 1
+0    event closed timeout
)", "config max_retransmissions 2\n"));
}

TEST_CASE("script: three duplicate ACKs trigger a fast retransmit (NewReno, RFC 6582)")
{
    run_script(with_handshake(R"(
// Ten segments: the whole initial window (RFC 6928).
+0.1  send 14480
+0    > . 1:1449(1448) ack 1
+0    > . 1449:2897(1448) ack 1
+0    > . 2897:4345(1448) ack 1
+0    > . 4345:5793(1448) ack 1
+0    > . 5793:7241(1448) ack 1
+0    > . 7241:8689(1448) ack 1
+0    > . 8689:10137(1448) ack 1
+0    > . 10137:11585(1448) ack 1
+0    > . 11585:13033(1448) ack 1
+0    > P. 13033:14481(1448) ack 1
// The second segment is lost; the first is acknowledged and the rest produce duplicate ACKs.
+0.02 < . 1:1(0) ack 1449 win 1024 <TS val 200 ecr *>
+0    < . 1:1(0) ack 1449 win 1024 <TS val 200 ecr *>
+0    < . 1:1(0) ack 1449 win 1024 <TS val 200 ecr *>
+0    < . 1:1(0) ack 1449 win 1024 <TS val 200 ecr *>
+0    > . 1449:2897(1448) ack 1
// The retransmission repaired the hole: everything is acknowledged.
+0.02 < . 1:1(0) ack 14481 win 1024 <TS val 220 ecr *>
+0    quiet
)", "config sack off\n"));
}

TEST_CASE("script: SACK recovery retransmits only the holes (RFC 6675)")
{
    run_script(with_handshake(R"(
+0.1  send 14480
+0    > . 1:1449(1448) ack 1
+0    > . 1449:2897(1448) ack 1
+0    > . 2897:4345(1448) ack 1
+0    > . 4345:5793(1448) ack 1
+0    > . 5793:7241(1448) ack 1
+0    > . 7241:8689(1448) ack 1
+0    > . 8689:10137(1448) ack 1
+0    > . 10137:11585(1448) ack 1
+0    > . 11585:13033(1448) ack 1
+0    > P. 13033:14481(1448) ack 1
// Segments 1 and 6 are lost. The SACK blocks report the rest as they arrive.
+0.02 < . 1:1(0) ack 1 win 1024 <TS val 200 ecr *,sack 1449:2897>
+0    < . 1:1(0) ack 1 win 1024 <TS val 200 ecr *,sack 1449:4345>
+0    < . 1:1(0) ack 1 win 1024 <TS val 200 ecr *,sack 1449:5793>
// Three segments above the hole are SACKed (and three duplicate ACKs): recovery retransmits the first hole.
+0    > . 1:1449(1448) ack 1
+0    < . 1:1(0) ack 1 win 1024 <TS val 200 ecr *,sack 8689:10137 1449:7241>
+0    < . 1:1(0) ack 1 win 1024 <TS val 200 ecr *,sack 8689:11585 1449:7241>
+0    < . 1:1(0) ack 1 win 1024 <TS val 200 ecr *,sack 8689:13033 1449:7241>
// Three segments SACKed above the second hole: it is retransmitted too, and nothing that was SACKed.
+0    > . 7241:8689(1448) ack 1
+0    < . 1:1(0) ack 1 win 1024 <TS val 200 ecr *,sack 8689:14481 1449:7241>
+0.02 < . 1:1(0) ack 7241 win 1024 <TS val 220 ecr *,sack 8689:14481>
+0    < . 1:1(0) ack 14481 win 1024 <TS val 220 ecr *>
+0    quiet
)"));
}

TEST_CASE("script: a zero window is probed by the persist timer, not timed out")
{
    run_script(with_handshake(R"(
+0.1  < . 1:1(0) ack 1 win 0 <TS val 200 ecr *>
+0    send 1000
// Nothing may be sent into a zero window; the persist timer probes with one byte (RFC 9293 3.8.6.1),
// backing off like the RTO.
+0.2  > . 1:2(1) ack 1
+0.01 < . 1:1(0) ack 1 win 0 <TS val 210 ecr *>
+0.4  > . 1:2(1) ack 1
+0.01 < . 1:1(0) ack 1 win 0 <TS val 220 ecr *>
// The window opens: everything goes out at once.
+0.1  < . 1:1(0) ack 1 win 1024 <TS val 230 ecr *>
+0    > P. 1:1001(1000) ack 1
+0.02 < . 1:1(0) ack 1001 win 1024 <TS val 240 ecr *>
)"));
}

TEST_CASE("script: RST and SYN are checked against the window (RFC 5961)")
{
    run_script(with_handshake(R"(
// In the window but not at RCV.NXT: a challenge ACK, the connection stays.
+0.1  < R 100:100(0) win 0
+0    > . 1:1(0) ack 1
+0    state established
// A SYN on an established connection: a challenge ACK as well.
+0.1  < S 50:50(0) win 65535 <mss 1460>
+0    > . 1:1(0) ack 1
+0    state established
// Outside the window: dropped silently.
+0.1  < R 900000:900000(0) win 0
+0    quiet
// Exactly at RCV.NXT: the connection is reset.
+0.1  < R 1:1(0) win 0
+0    event closed reset
)"));
}

TEST_CASE("script: out-of-order data is SACKed at once and delivered when the hole fills")
{
    run_script(with_handshake(R"(
+0.1  < . 1461:2921(1460) ack 1 win 1024 <TS val 200 ecr *>
// A duplicate ACK at once, naming the held data in a SACK block (RFC 5681 4.2, RFC 2018).
+0    > . 1:1(0) ack 1 <sack 1461:2921>
+0.01 < . 2921:4381(1460) ack 1 win 1024 <TS val 210 ecr *>
+0    > . 1:1(0) ack 1 <sack 1461:4381>
// The hole fills: everything is acknowledged at once and readable.
+0.01 < . 1:1461(1460) ack 1 win 1024 <TS val 220 ecr *>
+0    > . 1:1(0) ack 4381 win 32220
+0    event readable
+0    read 4380
+0    > . 1:1(0) ack 4381 win 32768
)"));
}

TEST_CASE("script: an active close goes through FIN-WAIT and TIME-WAIT")
{
    run_script(with_handshake(R"(
+0.1  shutdown
+0    > F. 1:1(0) ack 1
+0    state fin_wait_1
+0.02 < . 1:1(0) ack 2 win 1024 <TS val 200 ecr *>
+0    state fin_wait_2
+0.1  < F. 1:1(0) ack 2 win 1024 <TS val 300 ecr *>
+0    > . 2:2(0) ack 2
// Both directions are done: the handle is released now; the TIME-WAIT entry lives on inside the stack.
+0    event closed normal
// A retransmitted FIN in TIME-WAIT is acknowledged again, and restarts the 2 MSL timer.
+1    < F. 1:1(0) ack 2 win 1024 <TS val 1300 ecr *>
+0    > . 2:2(0) ack 2
// After 2 MSL a new SYN for the same 4-tuple is a new connection, not a stray segment.
+10.1 < S 0:0(0) win 65535 <mss 1460>
+0    event incoming
)", "config time_wait 10\n"));
}

TEST_CASE("script: keepalive probes an idle peer and resets it after the last unanswered probe")
{
    run_script(with_handshake(R"(
// Idle for keepalive_idle: a probe with the sequence number just below SND.NXT (RFC 9293 3.8.4).
+10   > . 0:0(0) ack 1
+0.01 < . 1:1(0) ack 1 win 1024 <TS val 200 ecr *>
// Answered: the idle period starts again.
+10   > . 0:0(0) ack 1
+1    > . 0:0(0) ack 1
+1    > . 0:0(0) ack 1
+1    > R. 1:1(0) ack 1
+0    event closed timeout
)", "config keepalive_idle 10\nconfig keepalive_interval 1\nconfig keepalive_probes 3\n"));
}

TEST_CASE("script: PAWS drops a segment with an old timestamp and acknowledges it (RFC 7323 5.3)")
{
    run_script(with_handshake(R"(
+0.1  < P. 1:101(100) ack 1 win 1024 <TS val 500 ecr *>
+0.04 > . 1:1(0) ack 101 <TS val 150 ecr 500>
+0    read 100
// An older timestamp: dropped, but answered with an ACK so a confused peer resynchronises.
+0.1  < P. 101:201(100) ack 1 win 1024 <TS val 400 ecr *>
+0    > . 1:1(0) ack 101 <TS val 250 ecr 500>
+0.1  < P. 101:201(100) ack 1 win 1024 <TS val 600 ecr *>
+0.04 > . 1:1(0) ack 201 <TS val 390 ecr 600>
+0    read 100
)"));
}
