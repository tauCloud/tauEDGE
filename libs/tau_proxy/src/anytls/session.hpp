#pragma once

// The AnyTLS session layer shared by client and server: frame I/O over one transport, stream multiplexing, the
// client's padding of its first packets, and the version 2 extensions (SYNACK, heartbeats, server settings).

#include <pace/runtime/io_context.hpp>
#include <pace/runtime/sync.hpp>
#include <pace/runtime/task.hpp>
#include "buffers.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <system_error>
#include <unordered_map>
#include <vector>

#include <tau/proxy/address.hpp>
#include <tau/proxy/anytls/padding.hpp>
#include <tau/proxy/anytls/protocol.hpp>
#include <tau/proxy/session.hpp>

namespace tau::proxy::anytls::detail
{
/// The padding scheme a client's sessions share (a server may replace it) or a server pushes. Thread-safe.
class padding_holder
{
public:
    explicit padding_holder(std::shared_ptr<const padding_scheme> scheme) noexcept
        : scheme_(std::move(scheme))
    {
    }

    [[nodiscard]] std::shared_ptr<const padding_scheme> load() const
    {
        std::lock_guard lock(mutex_);
        return scheme_;
    }

    void store(std::shared_ptr<const padding_scheme> scheme)
    {
        std::lock_guard lock(mutex_);
        scheme_ = std::move(scheme);
    }

private:
    mutable std::mutex mutex_;
    std::shared_ptr<const padding_scheme> scheme_;
};

class session;

/// One multiplexed stream's state, shared by the session (while the stream is open on it) and the stream object.
struct stream_state
{
    stream_state(std::uint32_t stream_id, pace::io_context& io)
        : id(stream_id)
        , readable(io)
        , space(io)
    {
    }

    std::uint32_t id;
    byte_queue rx;              ///< Received, not yet read.
    pace::async_event readable; ///< The stream's reader waits here.
    pace::async_event space;    ///< The session's reader waits here while rx is full.
    bool finished = false;      ///< No longer registered: FIN sent or received, or the session ended. Reads drain rx.
    bool closed = false;        ///< close() was called: operations fail with operation_canceled.
    bool reported = false;      ///< Server: the open outcome was reported (or needs no report).
    std::error_code error;      ///< Why the stream ended abnormally; reads throw it after draining rx.
    std::string error_text;
};

/// What a session tells its owner (the server or the client pool). Runs on the session's context.
class session_owner
{
public:
    virtual ~session_owner() = default;

    /// Server: a client opened a stream; the owner reads its destination and hands it on.
    virtual void stream_opened(const std::shared_ptr<session>&, std::shared_ptr<stream_state>)
    {
    }

    /// A stream on the session finished while the session is alive.
    virtual void stream_finished(session&)
    {
    }

    /// The session ended.
    virtual void session_closed(session&)
    {
    }
};

class session : public std::enable_shared_from_this<session>
{
public:
    enum class role
    {
        client,
        server
    };

    struct config
    {
        role side = role::client;
        std::shared_ptr<padding_holder> padding;
        std::weak_ptr<session_owner> owner;
        std::size_t receive_limit = 64 * 1024;
        std::string user;                                          ///< Server: the authenticated user.
        std::array<std::byte, password_hash_size> password_hash{}; ///< Server: credential used at authentication.
        connection_info from;                                      ///< Server: the connection the session runs on.
        std::string client_name;                                   ///< Client: the "client" setting.
        std::chrono::milliseconds heartbeat{0};                    ///< Client: heartbeat interval, zero for none.
    };

    /// `reader` reads from `transport` and may already hold bytes that follow the authentication request.
    session(config options, std::unique_ptr<stream> transport, frame_reader reader);
    ~session();
    session(const session&) = delete;
    session& operator=(const session&) = delete;

    [[nodiscard]] pace::io_context& context() const noexcept
    {
        return *io_;
    }

    [[nodiscard]] role side() const noexcept
    {
        return config_.side;
    }

    [[nodiscard]] const std::string& user() const noexcept
    {
        return config_.user;
    }

    [[nodiscard]] const std::array<std::byte, password_hash_size>& password_hash() const noexcept
    {
        return config_.password_hash;
    }

    [[nodiscard]] const connection_info& from() const noexcept
    {
        return config_.from;
    }

    [[nodiscard]] bool closed() const noexcept
    {
        return closed_;
    }

    [[nodiscard]] std::size_t stream_count() const noexcept
    {
        return streams_.size();
    }

    [[nodiscard]] int peer_version() const noexcept
    {
        return peer_version_;
    }

    /// Server: reads frames until the session ends.
    pace::task<void> run();
    /// Client: starts the reader (and heartbeat) in the background.
    void start();

    /// Client: registers a new stream. Throws when the session is closed.
    std::shared_ptr<stream_state> open_stream();
    /// Client: cmdSYN plus the destination (behind the settings frame on a new session). Closes the session and
    /// throws when the write fails.
    pace::task<void> write_request(stream_state& target, const destination& where);
    /// Server: the SOCKS destination at the start of the stream's data. Throws std::system_error(protocol_error)
    /// for a malformed address and connection_reset when the stream ends first.
    pace::task<destination> read_destination(stream_state& target);
    /// Server: cmdSYNACK for a version 2 client, empty `error` for success. Once per stream; never throws.
    pace::task<void> report(stream_state& target, std::string error);

    pace::task<std::size_t> read(stream_state& target, std::span<std::byte> buffer);
    pace::task<void> write(stream_state& target, std::span<const std::byte> bytes);
    /// Sends FIN: the stream ends in both directions (AnyTLS has no half-close); buffered data stays readable.
    pace::task<void> shutdown(stream_state& target);
    /// Local close: drops buffered data, wakes waiters with operation_canceled, sends FIN in the background.
    void close_stream(stream_state& target) noexcept;

    /// Ends the session: closes the transport and fails every stream with `reason`. Idempotent.
    void close(std::error_code reason = std::make_error_code(std::errc::operation_canceled)) noexcept;

    /// Client pool bookkeeping.
    std::chrono::steady_clock::time_point idle_since{};
    bool idle = false;

private:
    pace::task<void> read_loop();
    pace::task<void> handle_push(std::uint32_t id, std::size_t length);
    pace::task<void> handle_syn(std::uint32_t id, std::size_t length);
    pace::task<void> handle_synack(std::uint32_t id, std::size_t length);
    pace::task<void> handle_fin(std::uint32_t id, std::size_t length);
    pace::task<void> handle_settings(std::size_t length);
    pace::task<void> handle_server_settings(std::size_t length);
    pace::task<void> handle_update_padding(std::size_t length);
    /// Returns whether the session must end.
    pace::task<bool> handle_alert(std::size_t length);
    pace::task<std::vector<std::byte>> read_data(std::size_t length);

    /// A control frame under the reference's 5 s write budget; closes the session and throws on failure.
    pace::task<void> write_control(command cmd, std::uint32_t id, std::span<const std::byte> data);
    /// Starts tx_ for a new write, taking over a pending settings frame.
    void begin_write();
    /// One "packet": a single transport write, split and padded per the scheme while padding is active.
    pace::task<void> write_packet(std::span<const std::byte> data);

    [[nodiscard]] bool padding_active() const noexcept
    {
        return send_padding_;
    }

    /// Unregisters the stream and wakes its waiters; with `fin`, sends FIN in the background (after cmdSYNACK with
    /// `report_error` when `report_failure` and the client speaks version 2).
    void finish(stream_state& target, bool fin, bool report_failure, std::string report_error) noexcept;
    void arm_open_timer();
    static pace::task<void> heartbeat(std::weak_ptr<session> weak, std::chrono::milliseconds interval);
    [[noreturn]] void throw_closed() const;

    config config_;
    pace::io_context* io_;
    std::unique_ptr<stream> transport_;
    frame_reader reader_;
    pace::async_mutex write_mutex_;
    std::vector<std::byte> tx_;
    std::vector<std::byte> record_;
    std::vector<std::byte> pending_; ///< Client: the settings frame, sent with the first write.
    std::unordered_map<std::uint32_t, std::shared_ptr<stream_state>> streams_;
    std::uint32_t next_stream_id_ = 0;
    std::uint32_t packet_count_ = 0;
    bool send_padding_ = false;
    bool settings_received_ = false;
    int peer_version_ = 0;
    bool closed_ = false;
    std::error_code error_;
    pace::io_context::timer_handle open_timer_;
    std::chrono::steady_clock::time_point last_receive_{};
    bool heart_outstanding_ = false;
};

/// A stream on a session, as handed out by the client and the server.
class mux_stream final : public stream
{
public:
    mux_stream(std::shared_ptr<session> owner, std::shared_ptr<stream_state> state) noexcept
        : session_(std::move(owner))
        , state_(std::move(state))
    {
    }

    ~mux_stream() override
    {
        close();
    }

    pace::task<std::size_t> read_some(std::span<std::byte> buffer) override
    {
        return session_->read(*state_, buffer);
    }

    pace::task<void> write_all(std::span<const std::byte> bytes) override
    {
        return session_->write(*state_, bytes);
    }

    pace::task<void> shutdown_write() override
    {
        return session_->shutdown(*state_);
    }

    void close() noexcept override
    {
        session_->close_stream(*state_);
    }

    [[nodiscard]] pace::io_context& context() const noexcept override
    {
        return session_->context();
    }

private:
    std::shared_ptr<session> session_;
    std::shared_ptr<stream_state> state_;
};

/// Runs `work` and swallows its exceptions: for tasks spawned on a context, whose run() would rethrow them.
pace::task<void> guarded(pace::task<void> work);
/// Spawns guarded(work) on `io`; does nothing once the context is stopping.
void spawn_guarded(pace::io_context& io, pace::task<void> work) noexcept;
} // namespace tau::proxy::anytls::detail
