// Mux.Cool on the server side of a VLESS connection: XUDP (full-cone UDP with per-packet addresses, GlobalID
// rebinding across connections), plain UDP sessions and TCP sessions.

#include <pace/runtime/task_group.hpp>
#include "server_state.hpp"

#include <algorithm>
#include <cstring>
#include <deque>
#include <map>

#include <tau/proxy/vless/mux.hpp>

namespace tau::proxy::vless::detail
{
class mux_connection;

/// What the connection routes frames to.
class mux_session
{
public:
    virtual ~mux_session() = default;
    /// A data frame for this session.
    virtual pace::task<void> deliver(const mux::frame_metadata& metadata, std::span<const std::byte> payload) = 0;
    /// The client ended the session.
    virtual void remote_end() noexcept = 0;
    /// The connection is gone (or this session was replaced on it).
    virtual void detach(const mux_connection* from) noexcept = 0;
};

/// The connection: one reader (the frame loop) and one writer that batches every queued frame into one write.
class mux_connection : public std::enable_shared_from_this<mux_connection>
{
public:
    mux_connection(
        std::shared_ptr<server::state> state,
        std::unique_ptr<tau::proxy::stream> connection,
        vless::user account,
        bool allow_tcp,
        connection_info from
    )
        : state_(std::move(state))
        , connection_(std::move(connection))
        , account_(std::move(account))
        , from_(std::move(from))
        , allow_tcp_(allow_tcp)
        , writer_wake_(connection_->context())
        , rx_(8192)
    {
    }

    [[nodiscard]] pace::io_context& context() const noexcept
    {
        return connection_->context();
    }

    [[nodiscard]] bool closed() const noexcept
    {
        return closed_;
    }

    [[nodiscard]] const server::state& state() const noexcept
    {
        return *state_;
    }

    /// Queues one frame; dropped once the connection is closed.
    void send_frame(const mux::frame_metadata& metadata, std::span<const std::byte> payload)
    {
        if (closed_)
        {
            return;
        }
        mux::encode_frame(outgoing_, metadata, payload);
        writer_wake_.notify();
    }

    void send_end(std::uint16_t id, bool error)
    {
        mux::frame_metadata meta;
        meta.session_id = id;
        meta.status = mux::session_status::end;
        meta.options = error ? mux::option_error : 0;
        send_frame(meta, {});
    }

    [[nodiscard]] std::size_t queued() const noexcept
    {
        return outgoing_.size() + writing_.size();
    }

    /// Wakes `wake` after the next completed write (backpressure for TCP sessions).
    void wait_drain(event* wake)
    {
        drain_waiters_.push_back(wake);
    }

    void cancel_drain(event* wake) noexcept
    {
        std::erase(drain_waiters_, wake);
    }

    /// Removes `session` under `id` if it is still the one registered there; optionally tells the client.
    void unregister(std::uint16_t id, const mux_session* session, bool send_end_frame, bool error = false)
    {
        const auto found = sessions_.find(id);
        if (found == sessions_.end() || found->second.get() != session)
        {
            return;
        }
        sessions_.erase(found);
        if (send_end_frame)
        {
            send_end(id, error);
        }
    }

    void bind(std::uint16_t id, std::shared_ptr<mux_session> session)
    {
        if (const auto previous = sessions_.find(id); previous != sessions_.end())
        {
            auto old = std::move(previous->second);
            sessions_.erase(previous);
            old->detach(this);
        }
        sessions_.emplace(id, std::move(session));
    }

    pace::task<void> run();

private:
    pace::task<void> read_loop();
    pace::task<void> write_loop();
    pace::task<void> on_new(const mux::frame_metadata& meta, std::span<const std::byte> payload);
    void shutdown() noexcept;

    std::shared_ptr<server::state> state_;
    std::unique_ptr<tau::proxy::stream> connection_;
    vless::user account_;
    connection_info from_;
    bool allow_tcp_;
    bool closed_ = false;
    event writer_wake_;
    std::vector<std::byte> outgoing_;
    std::vector<std::byte> writing_;
    std::vector<event*> drain_waiters_;
    read_buffer rx_;
    std::map<std::uint16_t, std::shared_ptr<mux_session>> sessions_;
};

/// A UDP flow: what the handler sees as its datagram session. Bound to one Mux.Cool session at a time; XUDP flows
/// with a GlobalID outlive their connection for options.xudp_linger, waiting to be rebound.
class mux_udp_flow final
    : public mux_session
    , public std::enable_shared_from_this<mux_udp_flow>
{
public:
    mux_udp_flow(
        pace::io_context& io,
        std::shared_ptr<server::state> state,
        destination first,
        std::optional<xudp_key> id
    )
        : io_(io)
        , state_(std::move(state))
        , first_(std::move(first))
        , global_(std::move(id))
        , readable_(io)
        , limit_((std::max)(state_->options.mux_udp_queue, std::size_t{1}))
    {
    }

    [[nodiscard]] pace::io_context& context() const noexcept
    {
        return io_;
    }

    [[nodiscard]] bool closed() const noexcept
    {
        return closed_;
    }

    void bind_to(const std::shared_ptr<mux_connection>& connection, std::uint16_t id)
    {
        linger_.cancel();
        if (auto old = binding_.lock(); old && old != connection)
        {
            old->unregister(session_id_, this, true);
        }
        binding_ = connection;
        session_id_ = id;
    }

    void push(const destination& peer, std::span<const std::byte> payload)
    {
        if (closed_ || queue_.size() >= limit_)
        {
            return;
        }
        std::vector<std::byte> bytes;
        if (!spare_.empty())
        {
            bytes = std::move(spare_.back());
            spare_.pop_back();
        }
        bytes.assign(payload.begin(), payload.end());
        queue_.push_back({peer, std::move(bytes)});
        readable_.notify();
    }

    pace::task<void> deliver(const mux::frame_metadata& metadata, std::span<const std::byte> payload) override
    {
        push(metadata.network ? metadata.target : first_, payload);
        co_return;
    }

    void remote_end() noexcept override
    {
        if (auto connection = binding_.lock())
        {
            connection->unregister(session_id_, this, false);
        }
        unbound();
    }

    void detach(const mux_connection* from) noexcept override
    {
        if (auto connection = binding_.lock(); connection && connection.get() != from)
        {
            return;
        }
        unbound();
    }

    pace::task<datagram_session::received> receive(std::span<std::byte> buffer)
    {
        while (queue_.empty())
        {
            if (closed_ || !co_await readable_.wait())
            {
                throw_canceled("VLESS: UDP session closed");
            }
        }
        auto packet = std::move(queue_.front());
        queue_.pop_front();
        const auto size = (std::min)(buffer.size(), packet.payload.size());
        std::memcpy(buffer.data(), packet.payload.data(), size);
        datagram_session::received result{size, std::move(packet.peer)};
        if (spare_.size() < 8)
        {
            spare_.push_back(std::move(packet.payload));
        }
        co_return result;
    }

    void send(const destination& peer, std::span<const std::byte> payload)
    {
        auto connection = binding_.lock();
        if (closed_ || !connection || payload.size() > 65535)
        {
            return;
        }
        mux::frame_metadata meta;
        meta.session_id = session_id_;
        meta.status = mux::session_status::keep;
        meta.options = mux::option_data;
        meta.network = mux::network::udp;
        meta.target = peer;
        connection->send_frame(meta, payload);
    }

    void close() noexcept
    {
        if (closed_)
        {
            return;
        }
        closed_ = true;
        linger_.cancel();
        readable_.close();
        queue_.clear();
        if (auto connection = binding_.lock())
        {
            connection->unregister(session_id_, this, true);
        }
        binding_.reset();
        forget();
    }

private:
    struct packet
    {
        destination peer;
        std::vector<std::byte> payload;
    };

    /// The carrying session ended: XUDP flows linger for a rebind, others end.
    void unbound() noexcept
    {
        binding_.reset();
        if (closed_)
        {
            return;
        }
        if (!global_)
        {
            close();
            return;
        }
        try
        {
            std::weak_ptr<mux_udp_flow> self = weak_from_this();
            linger_ = io_.call_after(
                state_->options.xudp_linger,
                [self]
                {
                    if (auto flow = self.lock(); flow && flow->binding_.expired())
                    {
                        flow->close();
                    }
                }
            );
        }
        catch (...)
        {
            close();
        }
    }

    void forget() noexcept
    {
        if (!global_)
        {
            return;
        }
        std::scoped_lock lock(state_->xudp.mutex);
        const auto found = state_->xudp.flows.find(*global_);
        if (found != state_->xudp.flows.end())
        {
            auto current = found->second.lock();
            if (!current || current.get() == this)
            {
                state_->xudp.flows.erase(found);
            }
        }
    }

    pace::io_context& io_;
    std::shared_ptr<server::state> state_;
    destination first_;
    std::optional<xudp_key> global_;
    event readable_;
    std::size_t limit_;
    std::deque<packet> queue_;
    std::vector<std::vector<std::byte>> spare_;
    std::weak_ptr<mux_connection> binding_;
    std::uint16_t session_id_ = 0;
    bool closed_ = false;
    pace::io_context::timer_handle linger_;
};

/// The handler's view of a UDP flow; dropping it closes the flow.
class mux_datagram_session final : public datagram_session
{
public:
    explicit mux_datagram_session(std::shared_ptr<mux_udp_flow> flow)
        : flow_(std::move(flow))
    {
    }

    ~mux_datagram_session() override
    {
        flow_->close();
    }

    pace::task<received> receive(std::span<std::byte> buffer) override
    {
        return flow_->receive(buffer);
    }

    pace::task<void> send(const destination& peer, std::span<const std::byte> payload) override
    {
        flow_->send(peer, payload);
        co_return;
    }

    void close() noexcept override
    {
        flow_->close();
    }

    [[nodiscard]] pace::io_context& context() const noexcept override
    {
        return flow_->context();
    }

private:
    std::shared_ptr<mux_udp_flow> flow_;
};

/// A TCP session: bytes in Keep frames, End for the end of the stream (Mux.Cool has no half close: End ends both).
class mux_tcp_session final
    : public mux_session
    , public std::enable_shared_from_this<mux_tcp_session>
{
public:
    mux_tcp_session(const std::shared_ptr<mux_connection>& connection, std::uint16_t id)
        : io_(connection->context())
        , connection_(connection)
        , id_(id)
        , readable_(io_)
        , space_(io_)
        , drained_(io_)
        , limit_((std::max)(connection->state().options.mux_tcp_buffer, std::size_t{65536}))
        , rx_(4096)
    {
    }

    [[nodiscard]] pace::io_context& context() const noexcept
    {
        return io_;
    }

    pace::task<void> deliver(const mux::frame_metadata&, std::span<const std::byte> payload) override
    {
        if (closed_ || remote_end_)
        {
            co_return;
        }
        rx_.append(payload);
        readable_.notify();
        // No flow control in Mux.Cool: stop reading the connection while this session's reader lags, as Xray does.
        while (rx_.size() > limit_ && !closed_)
        {
            if (!co_await space_.wait())
            {
                break;
            }
        }
    }

    void remote_end() noexcept override
    {
        remote_end_ = true;
        if (auto connection = connection_.lock())
        {
            connection->unregister(id_, this, false);
        }
        local_end_ = true;
        readable_.notify();
        connection_.reset();
    }

    void detach(const mux_connection*) noexcept override
    {
        remote_end_ = true;
        connection_.reset();
        readable_.notify();
        drained_.notify();
        space_.notify();
    }

    pace::task<std::size_t> read_some(std::span<std::byte> buffer)
    {
        while (rx_.empty())
        {
            if (closed_)
            {
                throw_canceled("VLESS: mux stream closed");
            }
            if (remote_end_)
            {
                co_return 0;
            }
            co_await readable_.wait();
        }
        const auto count = rx_.take(buffer);
        if (rx_.size() <= limit_)
        {
            space_.notify();
        }
        co_return count;
    }

    pace::task<void> write_all(std::span<const std::byte> bytes)
    {
        constexpr std::size_t chunk = 8192;
        while (!bytes.empty())
        {
            auto connection = connection_.lock();
            if (closed_ || local_end_ || !connection || connection->closed())
            {
                throw std::system_error(std::make_error_code(std::errc::broken_pipe), "VLESS: mux stream ended");
            }
            const auto size = (std::min)(chunk, bytes.size());
            mux::frame_metadata meta;
            meta.session_id = id_;
            meta.status = mux::session_status::keep;
            meta.options = mux::option_data;
            connection->send_frame(meta, bytes.first(size));
            bytes = bytes.subspan(size);
            while (connection->queued() > limit_ && !connection->closed() && !closed_)
            {
                connection->wait_drain(&drained_);
                const bool woke = co_await drained_.wait();
                connection->cancel_drain(&drained_);
                if (!woke)
                {
                    break;
                }
            }
        }
    }

    pace::task<void> shutdown_write()
    {
        end_locally(false);
        co_return;
    }

    void close() noexcept
    {
        if (closed_)
        {
            return;
        }
        end_locally(false);
        closed_ = true;
        readable_.close();
        space_.close();
        drained_.close();
    }

private:
    void end_locally(bool error) noexcept
    {
        if (local_end_)
        {
            return;
        }
        local_end_ = true;
        if (auto connection = connection_.lock())
        {
            try
            {
                connection->send_end(id_, error);
            }
            catch (...)
            {
            }
            if (remote_end_)
            {
                connection->unregister(id_, this, false);
            }
        }
    }

    pace::io_context& io_;
    std::weak_ptr<mux_connection> connection_;
    std::uint16_t id_;
    event readable_;
    event space_;
    event drained_;
    std::size_t limit_;
    read_buffer rx_;
    bool closed_ = false;
    bool remote_end_ = false;
    bool local_end_ = false;
};

class mux_stream final : public tau::proxy::stream
{
public:
    explicit mux_stream(std::shared_ptr<mux_tcp_session> session)
        : session_(std::move(session))
    {
    }

    ~mux_stream() override
    {
        session_->close();
    }

    pace::task<std::size_t> read_some(std::span<std::byte> buffer) override
    {
        return session_->read_some(buffer);
    }

    pace::task<void> write_all(std::span<const std::byte> bytes) override
    {
        return session_->write_all(bytes);
    }

    pace::task<void> shutdown_write() override
    {
        return session_->shutdown_write();
    }

    void close() noexcept override
    {
        session_->close();
    }

    [[nodiscard]] pace::io_context& context() const noexcept override
    {
        return session_->context();
    }

private:
    std::shared_ptr<mux_tcp_session> session_;
};

pace::task<void> mux_connection::run()
{
    auto self = shared_from_this();
    std::exception_ptr failure;
    try
    {
        co_await pace::with_task_group(
            [this](pace::task_group& group) -> pace::task<void>
            {
                auto writer = group.spawn(write_loop());
                try
                {
                    co_await read_loop();
                }
                catch (...)
                {
                    shutdown();
                    throw;
                }
                shutdown();
            }
        );
    }
    catch (...)
    {
        failure = std::current_exception();
    }
    connection_->close();
    if (failure)
    {
        std::rethrow_exception(failure);
    }
}

void mux_connection::shutdown() noexcept
{
    if (closed_)
    {
        return;
    }
    closed_ = true;
    writer_wake_.close();
    auto sessions = std::move(sessions_);
    sessions_.clear();
    for (auto& [id, session] : sessions)
    {
        session->detach(this);
    }
    for (auto* waiter : drain_waiters_)
    {
        waiter->notify();
    }
    drain_waiters_.clear();
}

pace::task<void> mux_connection::write_loop()
{
    try
    {
        for (;;)
        {
            while (outgoing_.empty())
            {
                if (closed_ || !co_await writer_wake_.wait())
                {
                    co_return;
                }
            }
            std::swap(outgoing_, writing_);
            co_await connection_->write_all(writing_);
            writing_.clear();
            if (writing_.capacity() > 1024 * 1024)
            {
                writing_.shrink_to_fit();
            }
            auto waiters = std::move(drain_waiters_);
            drain_waiters_.clear();
            for (auto* waiter : waiters)
            {
                waiter->notify();
            }
        }
    }
    catch (...)
    {
        // A failed write ends the connection; the reader sees the closed transport.
        connection_->close();
        shutdown();
    }
}

pace::task<void> mux_connection::read_loop()
{
    for (;;)
    {
        auto frame = mux::decode_frame(rx_.data());
        if (!frame)
        {
            if (frame.error() != parse_error::need_more)
            {
                throw_protocol_error("VLESS: invalid Mux.Cool frame");
            }
            if (co_await rx_.fill(*connection_, 8192) == 0)
            {
                co_return;
            }
            continue;
        }
        const auto meta = frame->metadata;
        const auto consumed = frame->consumed;
        switch (meta.status)
        {
            case mux::session_status::new_session:
                co_await on_new(meta, frame->payload);
                break;
            case mux::session_status::keep:
                if (meta.has_data())
                {
                    const auto found = sessions_.find(meta.session_id);
                    if (found != sessions_.end())
                    {
                        auto session = found->second;
                        co_await session->deliver(meta, frame->payload);
                    }
                    else
                    {
                        send_end(meta.session_id, false);
                    }
                }
                break;
            case mux::session_status::end:
                if (const auto found = sessions_.find(meta.session_id); found != sessions_.end())
                {
                    auto session = found->second;
                    session->remote_end();
                }
                break;
            case mux::session_status::keep_alive:
                break;
        }
        rx_.consume(consumed);
        if (rx_.empty())
        {
            rx_.shrink(65536);
        }
    }
}

pace::task<void> mux_connection::on_new(const mux::frame_metadata& meta, std::span<const std::byte> payload)
{
    // An established mux can outlive a credentials reload. Recheck each new logical stream, including
    // XUDP rebinds, without interrupting sessions already in progress.
    const auto authorized = state_->find(account_.id);
    if (!authorized || authorized->name != account_.name || authorized->flow != account_.flow)
    {
        send_end(meta.session_id, true);
        co_return;
    }
    if (meta.network == mux::network::tcp)
    {
        if (!allow_tcp_)
        {
            send_end(meta.session_id, true);
            co_return;
        }
        auto session = std::make_shared<mux_tcp_session>(shared_from_this(), meta.session_id);
        bind(meta.session_id, session);
        context().spawn(guarded(
            state_->handler.handle_stream_from(std::make_unique<mux_stream>(session), meta.target, account_.name, from_)
        ));
        if (!payload.empty())
        {
            co_await session->deliver(meta, payload);
        }
        co_return;
    }

    std::optional<xudp_key> global;
    if (meta.global && *meta.global != mux::global_id{})
    {
        global = xudp_key{account_.id, account_.name, *meta.global, &context()};
    }
    std::shared_ptr<mux_udp_flow> flow;
    bool fresh = true;
    if (global)
    {
        std::scoped_lock lock(state_->xudp.mutex);
        auto& slot = state_->xudp.flows[*global];
        auto existing = slot.lock();
        if (existing && !existing->closed())
        {
            flow = std::move(existing);
            fresh = false;
        }
        else
        {
            flow = std::make_shared<mux_udp_flow>(context(), state_, meta.target, global);
            slot = flow;
        }
    }
    else
    {
        flow = std::make_shared<mux_udp_flow>(context(), state_, meta.target, std::nullopt);
    }
    bind(meta.session_id, flow);
    flow->bind_to(shared_from_this(), meta.session_id);
    if (fresh)
    {
        context().spawn(guarded(
            state_->handler.handle_datagram_from(std::make_unique<mux_datagram_session>(flow), account_.name, from_)
        ));
    }
    if (meta.has_data())
    {
        flow->push(meta.target, payload);
    }
}

pace::task<void> run_mux(
    std::shared_ptr<server::state> state,
    std::unique_ptr<tau::proxy::stream> connection,
    vless::user account,
    bool allow_tcp,
    connection_info from
)
{
    auto mux = std::make_shared<mux_connection>(
        std::move(state),
        std::move(connection),
        std::move(account),
        allow_tcp,
        std::move(from)
    );
    co_await mux->run();
}
} // namespace tau::proxy::vless::detail
