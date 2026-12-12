#include <pace/net/stream_io.hpp>
#include <pace/runtime/operation.hpp>
#include <pace/runtime/sync.hpp>
#include <pace/runtime/task_group.hpp>

#include <algorithm>
#include <array>
#include <bitset>
#include <chrono>
#include <cstdint>
#include <deque>
#include <limits>
#include <map>
#include <span>
#include <system_error>
#include <utility>
#include <vector>

#include <tau/proxy/frp/yamux.hpp>

namespace tau::proxy::frp
{
namespace
{
using namespace std::chrono_literals;
using pace::task;
constexpr std::size_t stream_limit = 129; // One login plus the frp work streams.
constexpr std::uint32_t window = 256 * 1024;
constexpr std::uint32_t chunk = 16 * 1024;
constexpr std::size_t header_size = 12;

enum kind : unsigned
{
    data,
    update,
    ping,
    go_away
};

constexpr unsigned syn = 1, ack = 2, fin = 4, rst = 8;

[[noreturn]] void fail(std::errc code)
{
    throw std::system_error(std::make_error_code(code), "frp yamux");
}

void check(bool condition)
{
    if (!condition)
    {
        fail(std::errc::protocol_error);
    }
}

std::uint32_t number(const std::byte* bytes)
{
    std::uint32_t value = 0;
    for (int i = 0; i < 4; ++i)
    {
        value = (value << 8) | std::to_integer<unsigned>(bytes[i]);
    }
    return value;
}

void store(std::byte* bytes, std::uint32_t value)
{
    for (int i = 3; i >= 0; --i)
    {
        bytes[i] = static_cast<std::byte>(value & 255);
        value >>= 8;
    }
}

struct flow
{
    flow(pace::io_context& io, std::uint32_t id)
        : id(id)
        , readable(io)
        , writable(io)
        , sent(io)
    {
    }

    void check_open() const
    {
        if (error != std::errc{})
        {
            fail(error);
        }
    }

    void abort(std::errc reason) noexcept
    {
        error = reason;
        readable.set();
        writable.set();
        sent.set();
    }

    const std::uint32_t id;
    pace::async_event readable, writable, sent;
    std::vector<std::byte> bytes;
    std::size_t offset = 0;
    std::uint32_t receive_window = window, send_window = window, consumed = 0;
    bool established = false, read_fin = false, write_fin = false;
    std::errc error{};
};

struct frame
{
    std::vector<std::byte> bytes;
    // A live stream can have at most one application write outstanding.
    std::shared_ptr<flow> writer;
};
} // namespace

struct yamux::state
{
    state(pace::tls::stream stream, role side)
        : tls(std::move(stream))
        , side(side)
        , incoming(tls.context())
        , output(tls.context())
    {
    }

    void check_live() const
    {
        if (stopped)
        {
            fail(std::errc::connection_reset);
        }
    }

    void stop() noexcept
    {
        if (std::exchange(stopped, true))
        {
            return;
        }
        tls.close();
        for (const auto& [_, item] : streams)
        {
            item->abort(std::errc::connection_reset);
        }
        streams.clear();
        pending.clear();
        outgoing.clear();
        incoming.set();
        output.set();
    }

    void queue(
        kind type,
        unsigned flags,
        std::uint32_t id,
        std::uint32_t length,
        std::span<const std::byte> payload = {},
        std::shared_ptr<flow> writer = {}
    )
    {
        check_live();
        if (outgoing.size() >= 4 * stream_limit)
        {
            // Never let a slow TLS peer accumulate unlimited pings, ACKs or credit updates.
            stop();
            fail(std::errc::no_buffer_space);
        }
        std::vector<std::byte> bytes(header_size + payload.size());
        bytes[1] = static_cast<std::byte>(type);
        bytes[3] = static_cast<std::byte>(flags);
        store(bytes.data() + 4, id);
        store(bytes.data() + 8, length);
        std::ranges::copy(payload, bytes.begin() + header_size);
        outgoing.push_back({std::move(bytes), std::move(writer)});
        output.set();
    }

    // Exactly one coroutine writes the TLS transport. The writer owns committed frames even when the
    // originating task is cancelled, so a stream timeout cannot leave a partial frame on the shared wire.
    task<void> write_frames()
    {
        for (;;)
        {
            while (outgoing.empty())
            {
                check_live();
                co_await output.wait();
            }
            auto next = std::move(outgoing.front());
            outgoing.pop_front();
            if (next.writer && next.writer->error != std::errc{})
            {
                continue;
            }
            co_await pace::with_deadline(pace::deadline::after(10s), tls.write_all(next.bytes));
            if (next.writer)
            {
                next.writer->sent.set();
            }
        }
    }

    task<void> keepalive()
    {
        for (;;)
        {
            co_await pace::sleep_for(30s);
            if (awaiting_ping)
            {
                fail(std::errc::timed_out);
            }
            awaiting_ping = true;
            queue(ping, syn, 0, ++sequence);
        }
    }

    void receive_syn(std::uint32_t id)
    {
        check(side == role::server && !streams.contains(id));
        // Concurrent Go OpenStream calls can deliver adjacent odd IDs out of order. Track a bounded
        // recent range and forbid any reuse, including after a reset.
        if (id > highest)
        {
            seen <<= (id - highest) / 2;
            highest = id;
        }
        const auto distance = (highest - id) / 2;
        check(distance < seen.size() && !seen.test(distance));
        seen.set(distance);
        if (streams.size() >= (authenticated ? stream_limit : 1))
        {
            queue(update, rst, id, 0);
            return;
        }
        auto item = std::make_shared<flow>(tls.context(), id);
        item->established = true;
        streams.emplace(id, item);
        pending.push_back(item);
        incoming.set();
        queue(update, ack, id, 0);
    }

    void receive(
        unsigned type,
        unsigned flags,
        std::uint32_t id,
        std::uint32_t length,
        std::span<const std::byte> payload
    )
    {
        if (type == ping)
        {
            check(!id && (flags == syn || flags == ack));
            if (flags == syn)
            {
                queue(ping, ack, 0, length);
            }
            else if (length == sequence)
            {
                awaiting_ping = false;
            }
            return;
        }
        if (type == go_away)
        {
            check(!id && !flags);
            fail(std::errc::connection_aborted);
        }
        check((id & 1) && !(flags & ~(syn | ack | fin | rst)));
        if (flags & syn)
        {
            check(!(flags & (ack | rst)));
            receive_syn(id);
        }
        auto found = streams.find(id);
        if (found == streams.end())
        {
            return; // Late data and ACKs must be drained after a local timeout or reset.
        }
        auto item = found->second;
        if (flags & rst)
        {
            streams.erase(found);
            std::erase(pending, item);
            item->abort(std::errc::connection_reset);
            return;
        }
        if (flags & ack)
        {
            check(side == role::client && !item->established);
            item->established = true;
            item->writable.set();
        }
        if (type == update)
        {
            check(length <= std::numeric_limits<std::uint32_t>::max() - item->send_window);
            item->send_window += length;
            item->writable.set();
        }
        else if (length)
        {
            check(!item->read_fin && length <= item->receive_window);
            item->receive_window -= length;
            auto& bytes = item->bytes;
            if (bytes.size() + length > window)
            {
                bytes.erase(bytes.begin(), bytes.begin() + item->offset);
                item->offset = 0;
            }
            bytes.insert(bytes.end(), payload.begin(), payload.end());
            item->readable.set();
        }
        if (flags & fin)
        {
            item->read_fin = true;
            item->readable.set();
        }
    }

    task<void> read_frames()
    {
        std::array<std::byte, header_size> bytes;
        std::vector<std::byte> payload;
        for (;;)
        {
            co_await pace::read_exact(tls, bytes);
            auto type = std::to_integer<unsigned>(bytes[1]);
            auto flags = std::to_integer<unsigned>(bytes[3]);
            const auto id = number(bytes.data() + 4);
            const auto length = number(bytes.data() + 8);
            check(bytes[0] == std::byte{} && bytes[2] == std::byte{} && type <= go_away);
            check(type != data || length <= window);
            payload.resize(type == data ? length : 0);
            if (!payload.empty())
            {
                co_await pace::read_exact(tls, payload);
            }
            receive(type, flags, id, length, payload);
        }
    }

    struct stream
    {
        stream(std::shared_ptr<state> owner, std::shared_ptr<flow> item)
            : owner(std::move(owner))
            , item(std::move(item))
        {
        }

        stream(stream&&) noexcept = default;

        ~stream()
        {
            close();
        }

        [[nodiscard]] pace::io_context& context() const noexcept
        {
            return owner->tls.context();
        }

        void close() noexcept
        {
            if (!owner || item->error != std::errc{})
            {
                return;
            }
            owner->streams.erase(item->id);
            item->abort(std::errc::operation_canceled);
            if (!(item->write_fin && item->read_fin))
            {
                try
                {
                    owner->queue(update, rst, item->id, 0);
                }
                catch (...)
                {
                    owner->stop();
                }
            }
        }

        task<std::size_t> read_some(std::span<std::byte> result)
        {
            for (;;)
            {
                item->check_open();
                const auto bytes = std::span(item->bytes).subspan(item->offset);
                if (!bytes.empty())
                {
                    const auto n = std::min(result.size(), bytes.size());
                    std::ranges::copy(bytes.first(n), result.begin());
                    item->offset += n;
                    item->consumed += static_cast<std::uint32_t>(n);
                    if (item->consumed >= window / 2 && !item->read_fin)
                    {
                        owner->queue(update, 0, item->id, item->consumed);
                        item->receive_window += std::exchange(item->consumed, 0);
                    }
                    co_return n;
                }
                if (item->read_fin)
                {
                    co_return 0;
                }
                co_await item->readable.wait();
            }
        }

        task<void> write_all(std::span<const std::byte> bytes)
        {
            try
            {
                const auto cancelled = co_await pace::this_task::cancellation();
                item->check_open();
                if (item->write_fin)
                {
                    fail(std::errc::broken_pipe);
                }
                while (!bytes.empty())
                {
                    cancelled.throw_if_cancelled();
                    while (!item->send_window)
                    {
                        co_await item->writable.wait();
                        item->check_open();
                    }
                    const auto n = static_cast<std::uint32_t>(
                        std::min<std::size_t>(bytes.size(), std::min(item->send_window, chunk))
                    );
                    item->send_window -= n;
                    owner->queue(data, 0, item->id, n, bytes.first(n), item);
                    co_await item->sent.wait();
                    item->check_open();
                    bytes = bytes.subspan(n);
                }
            }
            catch (...)
            {
                close();
                throw;
            }
        }

        task<void> shutdown_write()
        {
            item->check_open();
            if (!item->write_fin)
            {
                owner->queue(update, fin, item->id, 0, {}, item);
                co_await item->sent.wait();
                item->check_open();
                item->write_fin = true;
            }
        }

        std::shared_ptr<state> owner;
        std::shared_ptr<flow> item;
    };

    pace::tls::stream tls;
    role side;
    pace::async_event incoming, output;
    std::map<std::uint32_t, std::shared_ptr<flow>> streams;
    std::deque<std::shared_ptr<flow>> pending;
    std::deque<frame> outgoing;
    std::bitset<2 * stream_limit> seen;
    std::uint32_t highest = 0, sequence = 0;
    bool started = false, stopped = false, authenticated = false, awaiting_ping = false;
};

yamux::yamux(pace::tls::stream transport, role side)
    : state_(std::make_shared<state>(std::move(transport), side))
{
}

task<void> yamux::run()
{
    auto owner = state_;
    check(!std::exchange(owner->started, true));
    try
    {
        co_await pace::with_task_group(
            [&](pace::task_group& group)
            {
                (void)group.spawn(owner->write_frames());
                (void)group.spawn(owner->keepalive());
                return owner->read_frames();
            }
        );
    }
    catch (...)
    {
        owner->stop();
        throw;
    }
    owner->stop();
}

task<pace::any_stream> yamux::open()
{
    auto& owner = *state_;
    owner.check_live();
    check(owner.side == role::client);
    if (owner.streams.size() >= stream_limit || owner.highest >= std::numeric_limits<std::uint32_t>::max() - 2)
    {
        fail(std::errc::no_buffer_space);
    }
    owner.highest = owner.highest ? owner.highest + 2 : 1;
    auto item = std::make_shared<flow>(owner.tls.context(), owner.highest);
    owner.streams.emplace(item->id, item);
    state::stream stream(state_, item);
    owner.queue(update, syn, item->id, 0);
    while (!item->established)
    {
        co_await item->writable.wait();
        item->check_open();
    }
    co_return pace::any_stream(std::move(stream));
}

task<pace::any_stream> yamux::accept()
{
    auto& owner = *state_;
    check(owner.side == role::server);
    while (owner.pending.empty())
    {
        owner.check_live();
        co_await owner.incoming.wait();
    }
    auto item = std::move(owner.pending.front());
    owner.pending.pop_front();
    co_return pace::any_stream(state::stream(state_, std::move(item)));
}

void yamux::allow_work()
{
    check(state_->side == role::server);
    state_->authenticated = true;
}
} // namespace tau::proxy::frp
