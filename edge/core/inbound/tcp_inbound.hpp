#pragma once

#include <pace/net/tcp.hpp>
#include <pace/runtime/cancellation.hpp>
#include <pace/runtime/io_context.hpp>
#include <pace/runtime/task.hpp>
#include <pace/runtime/task_group.hpp>

#include <atomic>
#include <cstddef>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <edge/core/inbound.hpp>
#include <edge/core/outbound.hpp>

namespace tau::edge
{
/// A bounded TCP listener. The constructor binds the socket, so clients can connect before run() starts.
/// Each connection runs in the listener's task group, which can also own additional sessions spawned by it.
/// The I/O context and handler must outlive run().
class tcp_inbound : public inbound
{
public:
    static constexpr std::size_t default_max_connections = 1024;

    ~tcp_inbound() override;
    tcp_inbound(const tcp_inbound&) = delete;
    tcp_inbound& operator=(const tcp_inbound&) = delete;

    /// Accepts and serves connections until stop(), the caller's cancellation or the context's stop. On the way out
    /// the listener closes and every connection and session is cancelled and joined. Returns normally after stop();
    /// throws operation_canceled for the caller's cancellation, and the listener's error if accepting fails. Runs
    /// once (std::logic_error otherwise).
    pace::task<void> run() override;
    /// Ends run(); before run(), makes it return at once. Thread-safe.
    void stop() noexcept override;

    /// The bound address and actual port. Throws std::system_error once the listener is closed (after run()).
    [[nodiscard]] pace::tcp::endpoint local_endpoint() const;
    /// local_endpoint() as a target.
    [[nodiscard]] target bound_address() const override;
    /// Whether run() is accepting connections.
    [[nodiscard]] bool running() const noexcept;
    /// Connections being served now.
    [[nodiscard]] std::size_t connections() const noexcept;
    /// Sessions running through spawn_session() now.
    [[nodiscard]] std::size_t spawned_sessions() const noexcept;
    [[nodiscard]] const std::string& tag() const noexcept override;
    [[nodiscard]] pace::io_context& context() const noexcept;

    /// Before run(), attach a context-local protocol handler without a second listening socket.
    void add_worker(std::unique_ptr<tcp_inbound> worker);

    [[nodiscard]] const auto& workers() const noexcept
    {
        return workers_;
    }

protected:
    /// Throws std::invalid_argument for a zero limit and std::system_error if binding fails.
    tcp_inbound(
        pace::io_context& io,
        std::string tag,
        pace::tcp::endpoint listen,
        session_handler& handler,
        std::size_t max_connections = default_max_connections,
        bool dual_stack = false,
        bool worker = false
    );

    /// Runs on this handler's own context once all connection tasks have joined.
    virtual void on_stopped() noexcept
    {
    }

    /// Serve one accepted connection. An exception ends only that connection.
    virtual pace::task<void> handle_connection(pace::tcp::stream client) = 0;

    [[nodiscard]] session_handler& handler() const noexcept
    {
        return handler_;
    }

    /// Runs `session` in run()'s task group, next to the connections: stop() cancels it and run() waits for it. On
    /// this inbound's context only. Returns false (and drops the task unstarted) when run() is not accepting. The
    /// task must not throw: a failing child would cancel the group.
    bool spawn_session(pace::task<void> session);

private:
    pace::task<void> accept_loop(pace::task_group& group);
    pace::task<void> connection(pace::tcp::stream client);
    pace::task<void> spawned(pace::task<void> session);

    pace::io_context& io_;
    std::string tag_;
    std::size_t max_connections_;
    session_handler& handler_;
    struct inbox;
    std::optional<pace::tcp::listener> listener_;
    std::unique_ptr<inbox> queue_;
    std::vector<std::unique_ptr<tcp_inbound>> workers_;
    pace::cancellation_source stop_source_;
    std::atomic<bool> stop_requested_{false};
    bool ran_ = false;
    bool running_ = false;
    std::shared_ptr<std::atomic_size_t> active_ = std::make_shared<std::atomic_size_t>(0);
    std::size_t sessions_ = 0;
    pace::task_group* group_ = nullptr; ///< run()'s group while it accepts.
};
} // namespace tau::edge
