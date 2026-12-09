#pragma once

// The node behind the C API: configuration, the runtime thread and the attached TUN descriptor. C++ only;
// tauedge.cpp translates it to the C surface.

#include "engine.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <expected>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>

#include <edge/config/config.hpp>
#include <tau/tun/device.hpp>

namespace tau::edge::mobile
{
/// Memory limits of the TUN path (tauedge_limits). The defaults are sized for the iOS Network Extension's ~50 MB:
/// TCP buffers grow on demand, and the worst case of
/// max_tcp_connections * (tcp_send_buffer + tcp_receive_buffer) + max_reassembly_bytes is about 32 MB.
/// The buffers face apps on the same device, whose round trip is microseconds, so 64 KiB windows do not limit
/// throughput; the outbound sockets' kernel buffers do that.
struct limits
{
    /// Chrome's socket pool limit; a phone rarely has more connections open at once.
    std::uint32_t max_tcp_connections = 256;
    std::uint32_t max_udp_sessions = 256;
    std::uint32_t tcp_send_buffer = 64 * 1024;
    std::uint32_t tcp_receive_buffer = 64 * 1024;
    std::uint32_t max_reassembly_bytes = 256 * 1024;
};

/// tau_tun stack settings with `limits` applied (mtu left at its default; the engine sets it per device).
[[nodiscard]] tau::tun::stack_config make_stack_config(const limits& value);

enum class error_code
{
    invalid_argument,
    invalid_config,
    invalid_state,
    bad_descriptor,
    unsupported,
    system,
    internal,
};

struct failure
{
    error_code code = error_code::internal;
    std::string message;
};

template <class T = void>
using result = std::expected<T, failure>;

struct statistics
{
    bool running = false;
    bool tun_attached = false;
    std::chrono::milliseconds uptime{0};
    std::uint64_t tun_packets_in = 0;
    std::uint64_t tun_packets_out = 0;
    std::uint64_t tun_bytes_in = 0;
    std::uint64_t tun_bytes_out = 0;
    std::uint64_t tun_packets_dropped = 0;
    std::uint64_t tcp_connections = 0;
    std::uint64_t udp_sessions = 0;
    std::uint64_t network_changes = 0;
};

/// Called with an outbound socket before it connects; false fails that connection.
using protect_function = std::function<bool(pace::native_socket_type)>;

class node
{
public:
    /// Parse and validate a tauedge.toml document.
    [[nodiscard]] static result<std::unique_ptr<node>> create(std::string_view toml);

    node(const node&) = delete;
    node& operator=(const node&) = delete;
    /// Stops the runtime thread; must not run on it.
    ~node();

    [[nodiscard]] result<> start();
    [[nodiscard]] result<> stop();
    /// Only while stopped.
    [[nodiscard]] result<> set_limits(const limits& value);
    /// Only while stopped.
    [[nodiscard]] result<> set_protect(protect_function protect);
    [[nodiscard]] result<> attach_tun(
        int descriptor,
        std::uint32_t mtu,
        tau::tun::framing packet_framing,
        bool take_ownership
    );
    [[nodiscard]] result<> detach_tun();
    void notify_network_change(std::string interface_name);
    /// Lock-free, so it is safe from any thread, callbacks included.
    [[nodiscard]] statistics stats() const noexcept;

    [[nodiscard]] const config::edge_config& configuration() const noexcept
    {
        return config_;
    }

private:
    struct runtime;

    explicit node(config::edge_config configuration);
    /// Hand `device` (null: detach) to the runtime thread, which replaces the running engine.
    void post_device(std::shared_ptr<tau::tun::device> device);
    /// Join a runtime whose thread has ended or been asked to stop. Requires mutex_.
    void join_runtime();

    const config::edge_config config_;
    engine_counters counters_;
    std::atomic<std::uint64_t> network_changes_{0};
    std::atomic<bool> attached_{false};
    std::atomic<bool> running_{false};           ///< Cleared by the runtime thread when it ends, even on an error.
    std::atomic<std::int64_t> started_at_ms_{0}; ///< steady_clock; 0 while stopped.

    /// Guards everything below. Never taken on the runtime thread, so stop() can join while holding it.
    mutable std::mutex mutex_;
    limits limits_;
    protect_function protect_;
    std::shared_ptr<tau::tun::device> device_;
    bool device_owned_ = false;
    std::unique_ptr<runtime> runtime_;
};
} // namespace tau::edge::mobile
