#include <pace/runtime/cancellation.hpp>
#include <pace/runtime/operation.hpp>
#include <pace/runtime/task_group.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstring>
#include <deque>
#include <exception>
#include <optional>
#include <stdexcept>
#include <system_error>
#include <unordered_map>
#include <utility>
#include <vector>

#include <edge/core/datagram.hpp>
#include <edge/core/log.hpp>
#include <edge/core/tun/tun_inbound.hpp>
#include <edge/core/tun/wakeup.hpp>

namespace tau::edge::tun
{
using tau::tun::clock;
using tau::tun::connection_id;
using tau::tun::stack_event;

tau::tun::stack_config default_stack_config()
{
    tau::tun::stack_config config;
    config.mtu = 9000;
    // A local device at MTU 9000 moves 10-25 Gbit/s with sub-millisecond RTTs: about 1-2 MB in flight. The rings
    // grow on demand, so idle connections do not pay for this.
    config.tcp.receive_buffer = 2 * 1024 * 1024;
    config.tcp.send_buffer = 2 * 1024 * 1024;
    return config;
}

std::uint64_t next_session_id() noexcept
{
    static std::atomic<std::uint64_t> next{1};
    return next.fetch_add(1, std::memory_order_relaxed);
}

namespace
{
target to_target(const tau::tun::endpoint& value)
{
    return {value.address.to_string(), value.port};
}

std::error_code close_error(tau::tun::close_reason reason)
{
    switch (reason)
    {
        case tau::tun::close_reason::normal:
            return {};
        case tau::tun::close_reason::reset:
            return std::make_error_code(std::errc::connection_reset);
        case tau::tun::close_reason::timeout:
            return std::make_error_code(std::errc::timed_out);
        case tau::tun::close_reason::refused:
            return std::make_error_code(std::errc::connection_refused);
        case tau::tun::close_reason::unreachable:
            return std::make_error_code(std::errc::host_unreachable);
    }
    return std::make_error_code(std::errc::connection_reset);
}

[[noreturn]] void throw_error(std::errc code)
{
    throw std::system_error(std::make_error_code(code));
}

// ::ffff:a.b.c.d <-> a.b.c.d, so a reply can always use the client's address family.
std::optional<tau::tun::ip_address> in_family(const tau::tun::ip_address& address, tau::tun::ip_version version)
{
    if (address.version == version)
    {
        return address;
    }
    if (version == tau::tun::ip_version::v4)
    {
        const auto& b = address.bytes;
        const bool mapped = std::all_of(b.begin(), b.begin() + 10, [](std::uint8_t x) { return x == 0; })
                            && b[10] == 0xff && b[11] == 0xff;
        if (!mapped)
        {
            return std::nullopt;
        }
        return tau::tun::ip_address::v4(b[12], b[13], b[14], b[15]);
    }
    tau::tun::ip_address mapped;
    mapped.version = tau::tun::ip_version::v6;
    mapped.bytes[10] = 0xff;
    mapped.bytes[11] = 0xff;
    std::copy_n(address.bytes.begin(), 4, mapped.bytes.begin() + 12);
    return mapped;
}
} // namespace

namespace detail
{
struct engine;

/// State of one TCP connection shared by the engine and its tcp_stream.
struct tcp_connection
{
    tcp_connection(engine& owner_engine, pace::io_context& io, connection_id handle) noexcept
        : owner(&owner_engine)
        , context(&io)
        , id(handle)
        , readable(io)
        , writable(io)
    {
    }

    /// The engine while the stack handle is held; null once it is released (closed, reset, engine stopped).
    engine* owner;
    pace::io_context* context;
    connection_id id;
    wakeup readable;
    wakeup writable;
    /// Why the connection failed; empty for a normal close.
    std::error_code error;
    bool established = false;
    bool accepted = false;
    /// tcp_closed with close_reason::normal: everything was read and both directions are done.
    bool finished = false;
    bool write_shut = false;
    bool app_closed = false;
    /// The handler failed: close with RST rather than FIN.
    bool abort_on_close = false;
    std::optional<tau::tun::unreachable_reason> reject_reason;
};

/// State of one UDP session (one client endpoint) shared by the engine and its datagram_session.
struct udp_state
{
    udp_state(engine& owner_engine, pace::io_context& io, connection_id handle, tau::tun::endpoint source) noexcept
        : owner(&owner_engine)
        , context(&io)
        , id(handle)
        , client(std::move(source))
        , readable(io)
    {
    }

    struct datagram
    {
        std::vector<std::byte> payload;
        tau::tun::endpoint destination;
    };

    engine* owner;
    pace::io_context* context;
    connection_id id;
    tau::tun::endpoint client;
    wakeup readable;
    std::deque<datagram> queue;
    bool ended = false;
    bool app_closed = false;
    // One-entry caches: most sessions talk to one peer, so its text form and parsed address are reused.
    std::optional<tau::tun::endpoint> last_destination;
    target last_destination_text;
    std::optional<target> last_peer;
    tau::tun::endpoint last_peer_endpoint;
};

struct engine final
    : packet_sink
    , std::enable_shared_from_this<engine>
{
    engine(
        packet_io& packets,
        std::string inbound_tag,
        tau::tun::stack_config config,
        session_handler& session_handler,
        tun_inbound_options engine_options
    )
        : io(packets)
        , context(packets.context())
        , tag(std::move(inbound_tag))
        , handler(session_handler)
        , options(engine_options)
        , stack(clamp_mtu(std::move(config), packets.mtu()))
    {
        options.read_batch = std::max<std::size_t>(options.read_batch, 1);
        options.write_batch = std::max<std::size_t>(options.write_batch, 1);
        options.udp_queue_limit = std::max<std::size_t>(options.udp_queue_limit, 1);
    }

    static tau::tun::stack_config clamp_mtu(tau::tun::stack_config config, std::uint16_t mtu)
    {
        if (mtu > 0 && config.mtu > mtu)
        {
            config.mtu = mtu;
        }
        return config;
    }

    packet_io& io;
    pace::io_context& context;
    std::string tag;
    session_handler& handler;
    tun_inbound_options options;
    tau::tun::stack stack;
    tun_inbound_statistics stats;

    std::unordered_map<connection_id, std::shared_ptr<tcp_connection>> tcp;
    std::unordered_map<connection_id, std::shared_ptr<udp_state>> udp;
    /// Streams closed by the application since the last pump; their stack handles are released there, so a
    /// failing handler can still turn the close into a reset.
    std::vector<std::shared_ptr<tcp_connection>> pending_closes;

    pace::task_group* group = nullptr;
    bool ran = false;
    /// Between the start of run() and its shutdown: events are dispatched and output flushed.
    bool active = false;
    std::atomic<bool> stop_requested{false};
    pace::cancellation_source stop_source;
    std::exception_ptr fatal;

    // Output not yet taken by the device: out[out_position..].
    std::vector<std::vector<std::byte>> out;
    std::size_t out_position = 0;
    std::vector<std::span<const std::byte>> views;
    bool write_retry_running = false;

    pace::io_context::timer_handle timer;
    std::optional<tau::tun::time_point> timer_deadline;
    bool dirty = false;
    tau::tun::time_point batch_now{};

    // ---- packets in ------------------------------------------------------------------------------------------

    void on_packet(std::span<const std::byte> packet) override
    {
        stack.input(packet, batch_now);
    }

    // ---- the engine loop ---------------------------------------------------------------------------------------

    pace::task<void> run()
    {
        if (ran)
        {
            throw std::logic_error("tau::edge::tun::tun_inbound::run() runs once");
        }
        ran = true;
        try
        {
            co_await pace::with_cancellation(
                stop_source.token(),
                [this]() { return pace::with_task_group([this](pace::task_group& g) { return body(g); }); }
            );
        }
        catch (const std::system_error& e)
        {
            if (e.code() == std::errc::operation_canceled && stop_requested.load(std::memory_order_relaxed))
            {
                co_return;
            }
            throw;
        }
    }

    pace::task<void> body(pace::task_group& g)
    {
        group = &g;
        active = true;
        std::exception_ptr error;
        try
        {
            pump();
            for (;;)
            {
                co_await io.wait_readable();
                for (;;)
                {
                    batch_now = clock::now();
                    const auto count = io.read_batch(*this, options.read_batch);
                    if (!count)
                    {
                        throw std::system_error(count.error(), "tau::edge::tun: reading packets");
                    }
                    if (*count == 0)
                    {
                        break;
                    }
                    stats.packets_read += *count;
                    ++stats.read_wakeups;
                    pump();
                    if (*count < options.read_batch)
                    {
                        break;
                    }
                    co_await context.yield(); // let the handlers drain what arrived before reading more
                }
            }
        }
        catch (...)
        {
            error = std::current_exception();
        }
        shutdown();
        if (fatal)
        {
            std::rethrow_exception(fatal);
        }
        std::rethrow_exception(error);
    }

    void stop() noexcept
    {
        stop_requested.store(true, std::memory_order_relaxed);
        stop_source.request_cancellation();
    }

    /// Something unexpected in a callback: keep it for run() and end the engine.
    void fail(std::exception_ptr error) noexcept
    {
        if (!fatal)
        {
            fatal = std::move(error);
        }
        stop_source.request_cancellation();
    }

    /// Releases every handle (RST towards the device), fails every stream and session with operation_canceled,
    /// and writes the resets out.
    void shutdown() noexcept
    {
        active = false;
        group = nullptr;
        timer.cancel();
        timer_deadline.reset();
        const auto canceled = std::make_error_code(std::errc::operation_canceled);
        for (auto& [id, connection] : tcp)
        {
            stack.tcp_abort(id);
            if (!connection->error && !connection->finished)
            {
                connection->error = canceled;
            }
            connection->owner = nullptr;
            connection->readable.notify();
            connection->writable.notify();
        }
        tcp.clear();
        pending_closes.clear();
        for (auto& [id, session] : udp)
        {
            stack.udp_close(id);
            session->ended = true;
            session->owner = nullptr;
            session->readable.notify();
        }
        udp.clear();
        try
        {
            flush(); // best effort: the resets tell the device's sockets at once
        }
        catch (...)
        {
        }
    }

    /// Handles events, releases closed handles and writes the stack's output; then makes sure the timer fires at
    /// the stack's next deadline. Never throws: a failure ends the engine.
    void pump() noexcept
    {
        if (!active)
        {
            return;
        }
        try
        {
            const auto now = clock::now();
            release_closed(now);
            while (auto event = stack.pop_event())
            {
                dispatch(*event, now);
            }
            flush();
            arm_timer();
        }
        catch (...)
        {
            fail(std::current_exception());
        }
    }

    /// Output caused by the application (writes, reads that reopen the window, closes) is flushed once per turn
    /// of the context, after every task that ran in that turn had its say.
    void mark_dirty() noexcept
    {
        if (dirty || !active)
        {
            return;
        }
        dirty = true;
        try
        {
            context.post(
                [weak = weak_from_this()]
                {
                    if (auto self = weak.lock())
                    {
                        self->dirty = false;
                        self->pump();
                    }
                }
            );
        }
        catch (...)
        {
            dirty = false; // the context is stopping; run() is about to shut down
        }
    }

    void arm_timer()
    {
        const auto next = stack.next_deadline();
        if (!next || (timer_deadline && *timer_deadline <= *next))
        {
            return; // an early timer finds nothing due and re-arms for the real deadline
        }
        timer = context.call_at(*next, [this] { on_timer(); });
        timer_deadline = *next;
    }

    void on_timer() noexcept
    {
        timer_deadline.reset();
        if (!active)
        {
            return;
        }
        stack.advance(clock::now());
        pump();
    }

    void flush()
    {
        for (;;)
        {
            if (out_position == out.size())
            {
                for (auto& packet : out)
                {
                    stack.recycle(std::move(packet));
                }
                out.clear();
                out_position = 0;
                while (out.size() < options.write_batch)
                {
                    auto packet = stack.pop_output();
                    if (!packet)
                    {
                        break;
                    }
                    out.push_back(std::move(*packet));
                }
                if (out.empty())
                {
                    return;
                }
            }
            views.assign(out.begin() + static_cast<std::ptrdiff_t>(out_position), out.end());
            const auto written = io.write_batch(views);
            ++stats.write_batches;
            if (!written)
            {
                throw std::system_error(written.error(), "tau::edge::tun: writing packets");
            }
            out_position += *written;
            stats.packets_written += *written;
            if (out_position < out.size())
            {
                ++stats.write_blocked;
                start_write_retry();
                return;
            }
        }
    }

    /// The device queue is full: try again after other work had a turn, then every millisecond. Readiness for
    /// writing means little on TUN devices (Linux tun is always writable, Wintun has no event for it).
    void start_write_retry()
    {
        if (write_retry_running || !group)
        {
            return;
        }
        write_retry_running = true;
        (void)group->spawn(retry_writes());
    }

    pace::task<void> retry_writes()
    {
        try
        {
            for (unsigned attempt = 0; active && out_position < out.size(); ++attempt)
            {
                if (attempt < 16)
                {
                    co_await context.yield();
                }
                else
                {
                    co_await context.sleep_for(std::chrono::milliseconds(1));
                }
                pump();
            }
        }
        catch (...)
        {
        }
        write_retry_running = false;
    }

    // ---- events ----------------------------------------------------------------------------------------------

    void dispatch(stack_event& event, tau::tun::time_point now)
    {
        switch (event.type)
        {
            case stack_event::kind::tcp_incoming:
                incoming(event, now);
                break;
            case stack_event::kind::tcp_established:
                if (auto* connection = find_tcp(event.connection))
                {
                    connection->established = true;
                    connection->writable.notify();
                }
                break;
            case stack_event::kind::tcp_readable:
                if (auto* connection = find_tcp(event.connection))
                {
                    connection->readable.notify();
                }
                break;
            case stack_event::kind::tcp_writable:
                if (auto* connection = find_tcp(event.connection))
                {
                    connection->writable.notify();
                }
                break;
            case stack_event::kind::tcp_closed:
                if (auto found = tcp.find(event.connection); found != tcp.end())
                {
                    auto& connection = *found->second;
                    connection.error = close_error(event.reason);
                    connection.finished = !connection.error;
                    connection.owner = nullptr;
                    connection.readable.notify();
                    connection.writable.notify();
                    tcp.erase(found);
                }
                break;
            case stack_event::kind::udp_datagram:
                datagram(event);
                break;
            case stack_event::kind::udp_closed:
                if (auto found = udp.find(event.connection); found != udp.end())
                {
                    auto& session = *found->second;
                    session.ended = true;
                    session.owner = nullptr;
                    session.readable.notify();
                    udp.erase(found);
                }
                break;
        }
    }

    tcp_connection* find_tcp(connection_id id)
    {
        const auto found = tcp.find(id);
        return found == tcp.end() ? nullptr : found->second.get();
    }

    void incoming(const stack_event& event, tau::tun::time_point now)
    {
        auto connection = std::make_shared<tcp_connection>(*this, context, event.connection);
        session_meta meta{
            .id = next_session_id(),
            .inbound_tag = tag,
            .transport = network::tcp,
            .source = to_target(event.source),
            .destination = to_target(event.destination),
        };
        auto client = std::make_unique<tcp_stream>(connection);
        tcp.emplace(event.connection, connection);
        if (!options.defer_tcp_accept)
        {
            stack.tcp_accept(event.connection, now);
            connection->accepted = true;
        }
        ++stats.tcp_sessions;
        (void)group->spawn(serve_stream(handler, std::move(meta), std::move(client), std::move(connection)));
    }

    static pace::task<void> serve_stream(
        session_handler& handler,
        session_meta meta,
        std::unique_ptr<stream> client,
        std::shared_ptr<tcp_connection> connection
    )
    {
        const auto id = meta.id;
        try
        {
            co_await handler.handle_stream(std::move(meta), std::move(client));
        }
        catch (const std::exception& e)
        {
            // The stream is already destroyed and its close queued: make that close a reset.
            connection->abort_on_close = true;
            log::debug("tun session {}: {}", id, e.what());
        }
        catch (...)
        {
            connection->abort_on_close = true;
        }
    }

    void datagram(stack_event& event)
    {
        auto found = udp.find(event.connection);
        if (found == udp.end())
        {
            auto session = std::make_shared<udp_state>(*this, context, event.connection, event.source);
            session_meta meta{
                .id = next_session_id(),
                .inbound_tag = tag,
                .transport = network::udp,
                .source = to_target(event.source),
                .destination = to_target(event.destination),
            };
            found = udp.emplace(event.connection, session).first;
            ++stats.udp_sessions;
            (void)group->spawn(serve_datagram(handler, std::move(meta), make_datagram_session(session)));
        }
        auto& session = *found->second;
        if (session.queue.size() >= options.udp_queue_limit)
        {
            ++stats.udp_queue_drops;
            return;
        }
        session.queue.push_back({std::move(event.payload), event.destination});
        session.readable.notify();
    }

    static std::unique_ptr<datagram_session> make_datagram_session(std::shared_ptr<udp_state> state);

    static pace::task<void> serve_datagram(
        session_handler& handler,
        session_meta meta,
        std::unique_ptr<datagram_session> client
    )
    {
        const auto id = meta.id;
        try
        {
            co_await handler.handle_datagram(std::move(meta), std::move(client));
        }
        catch (const std::exception& e)
        {
            log::debug("tun session {}: {}", id, e.what());
        }
        catch (...)
        {
        }
    }

    // ---- application side ------------------------------------------------------------------------------------

    void defer_close(std::shared_ptr<tcp_connection> connection)
    {
        pending_closes.push_back(std::move(connection));
        mark_dirty();
    }

    void release_closed(tau::tun::time_point now)
    {
        for (auto& connection : pending_closes)
        {
            if (!connection->owner)
            {
                continue; // closed by the peer meanwhile
            }
            if (!connection->accepted)
            {
                stack.tcp_reject(connection->id, connection->reject_reason);
            }
            else if (connection->abort_on_close)
            {
                stack.tcp_abort(connection->id);
            }
            else
            {
                stack.tcp_close(connection->id, now);
            }
            connection->owner = nullptr;
            tcp.erase(connection->id);
        }
        pending_closes.clear();
    }

    void close_udp(udp_state& session)
    {
        stack.udp_close(session.id);
        session.owner = nullptr;
        udp.erase(session.id);
    }

    pace::task<std::unique_ptr<tcp_stream>> connect(tau::tun::endpoint local, tau::tun::endpoint remote)
    {
        if (!active)
        {
            throw_error(std::errc::operation_canceled);
        }
        auto id = stack.tcp_connect(local, remote, clock::now());
        if (!id)
        {
            throw std::system_error(std::make_error_code(id.error()));
        }
        auto connection = std::make_shared<tcp_connection>(*this, context, *id);
        connection->accepted = true;
        tcp.emplace(*id, connection);
        auto result = std::make_unique<tcp_stream>(connection);
        mark_dirty();
        while (!connection->established)
        {
            if (connection->error)
            {
                throw std::system_error(connection->error);
            }
            if (!connection->owner)
            {
                throw_error(std::errc::operation_canceled);
            }
            co_await connection->writable.wait();
        }
        co_return result;
    }
};

/// The inbound side of a UDP session: receive() yields what the client sent, send() answers as if from `peer`.
class udp_session final : public datagram_session
{
public:
    explicit udp_session(std::shared_ptr<udp_state> state) noexcept
        : state_(std::move(state))
    {
    }

    ~udp_session() override
    {
        close();
    }

    pace::task<received> receive(std::span<std::byte> buffer) override
    {
        auto& s = *state_;
        for (;;)
        {
            if (s.app_closed)
            {
                throw_error(std::errc::operation_canceled);
            }
            if (!s.queue.empty())
            {
                auto item = std::move(s.queue.front());
                s.queue.pop_front();
                const auto size = std::min(buffer.size(), item.payload.size());
                if (size > 0)
                {
                    std::memcpy(buffer.data(), item.payload.data(), size);
                }
                if (!s.last_destination || *s.last_destination != item.destination)
                {
                    s.last_destination = item.destination;
                    s.last_destination_text = to_target(item.destination);
                }
                co_return received{size, s.last_destination_text};
            }
            if (s.ended || !s.owner)
            {
                throw_error(std::errc::operation_canceled);
            }
            co_await s.readable.wait();
        }
    }

    pace::task<void> send(const target& peer, std::span<const std::byte> payload) override
    {
        auto& s = *state_;
        if (s.app_closed || s.ended || !s.owner)
        {
            throw_error(std::errc::operation_canceled);
        }
        if (!s.last_peer || *s.last_peer != peer)
        {
            const auto address = tau::tun::ip_address::parse(peer.host);
            const auto usable = address ? in_family(*address, s.client.address.version) : std::nullopt;
            if (!usable)
            {
                co_return; // not an address the client can get a packet from: dropped, as UDP would
            }
            s.last_peer = peer;
            s.last_peer_endpoint = {*usable, peer.port};
        }
        (void)s.owner->stack.udp_send(s.last_peer_endpoint, s.client, payload, clock::now());
        s.owner->mark_dirty();
        co_return;
    }

    void close() noexcept override
    {
        auto& s = *state_;
        if (s.app_closed)
        {
            return;
        }
        s.app_closed = true;
        s.readable.notify();
        if (s.owner)
        {
            s.owner->close_udp(s);
        }
    }

    [[nodiscard]] pace::io_context& context() const noexcept override
    {
        return *state_->context;
    }

private:
    std::shared_ptr<udp_state> state_;
};

std::unique_ptr<datagram_session> engine::make_datagram_session(std::shared_ptr<udp_state> state)
{
    return std::make_unique<udp_session>(std::move(state));
}
} // namespace detail

// ---- tcp_stream ----------------------------------------------------------------------------------------------

namespace
{
void accept_if_deferred(detail::tcp_connection& c)
{
    if (!c.accepted && c.owner)
    {
        c.accepted = true;
        c.owner->stack.tcp_accept(c.id, clock::now());
        c.owner->mark_dirty();
    }
}
} // namespace

tcp_stream::tcp_stream(std::shared_ptr<detail::tcp_connection> connection) noexcept
    : connection_(std::move(connection))
{
}

tcp_stream::~tcp_stream()
{
    close();
}

pace::task<std::size_t> tcp_stream::read_some(std::span<std::byte> buffer)
{
    auto& c = *connection_;
    if (c.app_closed)
    {
        throw_error(std::errc::bad_file_descriptor);
    }
    accept_if_deferred(c);
    if (buffer.empty())
    {
        co_return 0;
    }
    for (;;)
    {
        if (c.app_closed)
        {
            throw_error(std::errc::operation_canceled);
        }
        if (c.error)
        {
            throw std::system_error(c.error);
        }
        if (c.owner)
        {
            auto& engine = *c.owner;
            if (const auto count = engine.stack.tcp_receive(c.id, buffer, clock::now()))
            {
                engine.mark_dirty(); // the window may have reopened, or the close completed
                co_return count;
            }
            if (engine.stack.tcp_eof(c.id))
            {
                co_return 0;
            }
        }
        else if (c.finished)
        {
            co_return 0;
        }
        else
        {
            throw_error(std::errc::operation_canceled);
        }
        co_await c.readable.wait();
    }
}

pace::task<void> tcp_stream::write_all(std::span<const std::byte> bytes)
{
    auto& c = *connection_;
    if (c.app_closed)
    {
        throw_error(std::errc::bad_file_descriptor);
    }
    accept_if_deferred(c);
    while (!bytes.empty())
    {
        if (c.app_closed)
        {
            throw_error(std::errc::operation_canceled);
        }
        if (c.error)
        {
            throw std::system_error(c.error);
        }
        if (c.write_shut || c.finished)
        {
            throw_error(std::errc::broken_pipe);
        }
        if (!c.owner)
        {
            throw_error(std::errc::operation_canceled);
        }
        auto& engine = *c.owner;
        if (const auto count = engine.stack.tcp_send(c.id, bytes, clock::now()))
        {
            bytes = bytes.subspan(count);
            engine.mark_dirty();
            continue;
        }
        co_await c.writable.wait(); // tcp_writable once ACKs free buffer space
    }
}

pace::task<void> tcp_stream::shutdown_write()
{
    auto& c = *connection_;
    if (c.app_closed)
    {
        throw_error(std::errc::bad_file_descriptor);
    }
    accept_if_deferred(c);
    if (c.error)
    {
        throw std::system_error(c.error);
    }
    if (!c.write_shut)
    {
        c.write_shut = true;
        if (c.owner)
        {
            c.owner->stack.tcp_shutdown(c.id, clock::now());
            c.owner->mark_dirty();
        }
    }
    co_return;
}

void tcp_stream::close() noexcept
{
    auto& c = *connection_;
    if (c.app_closed)
    {
        return;
    }
    c.app_closed = true;
    c.readable.notify();
    c.writable.notify();
    if (c.owner)
    {
        c.owner->defer_close(connection_);
    }
}

pace::io_context& tcp_stream::context() const noexcept
{
    return *connection_->context;
}

void tcp_stream::accept() noexcept
{
    if (!connection_->app_closed)
    {
        accept_if_deferred(*connection_);
    }
}

void tcp_stream::reject(std::optional<tau::tun::unreachable_reason> reason) noexcept
{
    auto& c = *connection_;
    if (!c.accepted)
    {
        c.reject_reason = reason;
    }
    close();
}

std::optional<tau::tun::tcp_status> tcp_stream::status() const
{
    const auto& c = *connection_;
    return c.owner ? c.owner->stack.tcp_get_status(c.id) : std::nullopt;
}

tcp_stream* as_tcp_stream(stream& client) noexcept
{
    return dynamic_cast<tcp_stream*>(&client);
}

// ---- tun_inbound ---------------------------------------------------------------------------------------------

tun_inbound::tun_inbound(
    packet_io& io,
    std::string tag,
    tau::tun::stack_config config,
    session_handler& handler,
    tun_inbound_options options
)
    : engine_(std::make_shared<detail::engine>(io, std::move(tag), std::move(config), handler, options))
{
}

tun_inbound::~tun_inbound() = default;

pace::task<void> tun_inbound::run()
{
    return engine_->run();
}

void tun_inbound::stop() noexcept
{
    engine_->stop();
}

pace::task<std::unique_ptr<tcp_stream>> tun_inbound::connect(tau::tun::endpoint local, tau::tun::endpoint remote)
{
    return engine_->connect(std::move(local), std::move(remote));
}

bool tun_inbound::running() const noexcept
{
    return engine_->active;
}

const std::string& tun_inbound::tag() const noexcept
{
    return engine_->tag;
}

pace::io_context& tun_inbound::context() const noexcept
{
    return engine_->context;
}

const tun_inbound_statistics& tun_inbound::statistics() const noexcept
{
    return engine_->stats;
}

const tau::tun::stack& tun_inbound::stack() const noexcept
{
    return engine_->stack;
}
} // namespace tau::edge::tun
