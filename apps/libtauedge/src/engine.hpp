#pragma once

// The seam between libtauedge's node lifecycle (node.cpp) and the TUN inbound engine (edge/core/tun).
// Everything the engine may use is in engine_context; the only function to implement is run_tun_engine().

#include <pace/runtime.hpp>

#include <atomic>
#include <cstdint>
#include <functional>
#include <string_view>

#include <edge/config/config.hpp>
#include <tau/tun/device.hpp>
#include <tau/tun/stack.hpp>

namespace tau::edge::mobile
{
/// Counters reported by tauedge_get_stats(). The engine updates them on the runtime thread; the C API reads them
/// from any thread, hence atomics (relaxed is enough: they are statistics).
struct engine_counters
{
    std::atomic<std::uint64_t> tun_packets_in{0};
    std::atomic<std::uint64_t> tun_packets_out{0};
    std::atomic<std::uint64_t> tun_bytes_in{0};
    std::atomic<std::uint64_t> tun_bytes_out{0};
    std::atomic<std::uint64_t> tun_packets_dropped{0};
    std::atomic<std::uint64_t> tcp_connections{0};
    std::atomic<std::uint64_t> udp_sessions{0};
};

/// What a running node offers the engine. Lives as long as the runtime thread; used only on that thread.
struct engine_context
{
    pace::io_context& io;
    const config::edge_config& config;
    /// Stack settings with the node's memory limits (tauedge_limits) applied. The engine sets `mtu` from the
    /// device it is given.
    tau::tun::stack_config stack;
    /// Call on every outbound socket before it connects (Android VpnService.protect). False: the socket would
    /// loop back into the tunnel, so fail that connection. Empty when the app set no callback.
    std::function<bool(pace::native_socket_type)> protect_socket;
    engine_counters& counters;
    /// The engine may set this to hear that the default network changed (tauedge_notify_network_change); it is
    /// called on the runtime thread with the new interface name, empty if the app gave none.
    std::function<void(std::string_view interface_name)> on_network_change;
};

/// The TUN inbound engine (edge/core/tun) on `device`, with edge/node's session pipeline: DNS hijacking when the
/// configuration's tun inbound has dns_hijack upstreams, then everything to the default (direct) outbound, whose
/// sockets go through protect_socket. It sets on_network_change while it runs and counts into `counters`.
///
/// Called on the runtime thread for each attached descriptor while the node runs. Run until cancelled: the
/// node cancels the task (operation_canceled) when the descriptor is detached or replaced and when the node
/// stops; another call follows for the next descriptor or start. The device stays open until the task ends;
/// do not close it, and do not keep waits on its descriptor past the return (the caller releases it from the
/// context afterwards). Other exceptions are logged and end this descriptor's engine, not the node.
pace::task<void> run_tun_engine(engine_context& context, tau::tun::device& device);
} // namespace tau::edge::mobile
