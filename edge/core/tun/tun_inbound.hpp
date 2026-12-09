#pragma once

#include <pace/runtime/io_context.hpp>
#include <pace/runtime/task.hpp>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>

#include <edge/core/outbound.hpp>
#include <edge/core/session.hpp>
#include <edge/core/stream.hpp>
#include <edge/core/tun/packet_io.hpp>
#include <tau/tun/stack.hpp>

namespace tau::edge::tun
{
/// The stack configuration for proxy mode (PLAN §6.1): packets end in the stack, so the inner MTU is 9000 like
/// sing-box, and TCP buffers are large enough to fill a local device path at that MTU. The engine lowers `mtu` to
/// the packet_io's MTU when that is smaller.
[[nodiscard]] tau::tun::stack_config default_stack_config();

/// Process-wide unique session ids for session_meta::id.
[[nodiscard]] std::uint64_t next_session_id() noexcept;

struct tun_inbound_options
{
    /// false: every SYN is accepted as soon as it arrives, before the handler runs.
    /// true: the handshake waits for the handler: the first read, write or shutdown on the stream, or
    /// tcp_stream::accept(), completes it, and tcp_stream::reject() refuses it (with an ICMP error naming a reason,
    /// so the client's connect() fails with "network unreachable" and the like). This lets a router connect
    /// upstream first, as sing-box does. The stack drops a SYN that waits longer than tcp_config::accept_timeout.
    bool defer_tcp_accept = false;
    /// Datagrams per UDP session waiting for receive(); newer ones are dropped while it is full.
    std::size_t udp_queue_limit = 512;
    /// Packets read per device wakeup before other tasks get a turn.
    std::size_t read_batch = 256;
    /// Packets per device write.
    std::size_t write_batch = 256;
};

/// Engine counters (single-threaded; read on the engine's context).
struct tun_inbound_statistics
{
    std::uint64_t packets_read = 0;
    std::uint64_t packets_written = 0;
    std::uint64_t read_wakeups = 0;  ///< Device wakeups that found at least one packet.
    std::uint64_t write_batches = 0; ///< write_batch() calls.
    std::uint64_t write_blocked = 0; ///< write_batch() calls that could not take every packet.
    std::uint64_t tcp_sessions = 0;  ///< Handlers started for TCP.
    std::uint64_t udp_sessions = 0;  ///< Handlers started for UDP.
    std::uint64_t udp_queue_drops = 0;
};

class tun_inbound;

namespace detail
{
struct engine;
struct tcp_connection;
} // namespace detail

/// A TCP connection of the stack as a tau::edge::stream (and so a pace::byte_stream).
///
/// - read_some() returns 0 at the peer's FIN; write_all() waits while the stack's send buffer is full.
/// - A reset or a timeout of the connection makes pending and later operations throw std::system_error
///   (connection_reset, timed_out).
/// - close() (and the destructor) closes gracefully, or resets the connection when unread data is left or the
///   handler that owned the stream failed. Pending operations resume with operation_canceled.
class tcp_stream final : public stream
{
public:
    explicit tcp_stream(std::shared_ptr<detail::tcp_connection> connection) noexcept;
    ~tcp_stream() override;
    tcp_stream(const tcp_stream&) = delete;
    tcp_stream& operator=(const tcp_stream&) = delete;

    pace::task<std::size_t> read_some(std::span<std::byte> buffer) override;
    pace::task<void> write_all(std::span<const std::byte> bytes) override;
    pace::task<void> shutdown_write() override;
    void close() noexcept override;
    [[nodiscard]] pace::io_context& context() const noexcept override;

    /// tun_inbound_options::defer_tcp_accept: completes the handshake now. Idempotent; implied by the first read,
    /// write or shutdown.
    void accept() noexcept;
    /// tun_inbound_options::defer_tcp_accept: refuses the connection before accept(): RST, or an ICMP
    /// destination-unreachable error naming `reason`. Ends the stream like close().
    void reject(std::optional<tau::tun::unreachable_reason> reason = std::nullopt) noexcept;

    /// The stack's view of the connection, while it is open.
    [[nodiscard]] std::optional<tau::tun::tcp_status> status() const;

private:
    std::shared_ptr<detail::tcp_connection> connection_;
};

/// The tcp_stream behind a stream handed out by a tun_inbound, or nullptr.
[[nodiscard]] tcp_stream* as_tcp_stream(stream& client) noexcept;

/// The TUN inbound: one tau::tun::stack driven by PACE on one io_context.
///
/// run() waits for packets, feeds them to the stack, runs its timers at next_deadline() and writes its output
/// back in batches; output caused by the handlers (writes, reads that open the window, closes) is flushed once
/// per turn of the context. Every TCP connection from the device and every UDP session (one per client endpoint)
/// becomes a session_meta and a call to the handler, spawned in a task group the engine owns.
///
/// Everything runs on io.context(). The packet_io and the handler must outlive the engine.
class tun_inbound
{
public:
    tun_inbound(
        packet_io& io,
        std::string tag,
        tau::tun::stack_config config,
        session_handler& handler,
        tun_inbound_options options = {}
    );
    /// run() must have finished.
    ~tun_inbound();
    tun_inbound(const tun_inbound&) = delete;
    tun_inbound& operator=(const tun_inbound&) = delete;

    /// Runs until stop(), the caller's cancellation, the context's stop, or a fatal device error (thrown). On the
    /// way out every connection is reset towards the device, every stream and datagram session fails with
    /// operation_canceled, and the handlers are joined. Returns normally after stop(). Runs once.
    pace::task<void> run();
    /// Ends run(). Thread-safe.
    void stop() noexcept;

    /// Opens a TCP connection from `local` (impersonated) to `remote` (behind the device) and completes when it
    /// is established. Throws std::system_error: connection_refused, host_unreachable, timed_out, or
    /// operation_canceled when the engine stops. Call on the context while run() runs.
    pace::task<std::unique_ptr<tcp_stream>> connect(tau::tun::endpoint local, tau::tun::endpoint remote);

    /// Whether run() is processing packets (started and not yet shut down).
    [[nodiscard]] bool running() const noexcept;
    [[nodiscard]] const std::string& tag() const noexcept;
    [[nodiscard]] pace::io_context& context() const noexcept;
    [[nodiscard]] const tun_inbound_statistics& statistics() const noexcept;
    [[nodiscard]] const tau::tun::stack& stack() const noexcept;

private:
    std::shared_ptr<detail::engine> engine_;
};
} // namespace tau::edge::tun
