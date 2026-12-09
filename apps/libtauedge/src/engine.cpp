#include "engine.hpp"

#include <cstddef>
#include <system_error>
#include <vector>

#include <edge/core/log.hpp>

namespace tau::edge::mobile
{
// TODO(lead): replace this placeholder with the TUN inbound engine (edge/core/tun). It only drains the
// descriptor, so the kernel queue never fills, and counts what it drops; no traffic flows yet.
pace::task<void> run_tun_engine(engine_context& context, tau::tun::device& device)
{
    log::warn("TUN engine not available yet: packets from the TUN descriptor are dropped");
    std::vector<std::byte> buffer(device.mtu());
    for (;;)
    {
#ifdef _WIN32
        co_await context.io.wait_handle(device.wait_handle());
#else
        co_await context.io.wait_readable(device.wait_handle());
#endif
        for (;;)
        {
            const auto read = device.read(buffer);
            if (!read)
            {
                if (read.error() == std::errc::operation_would_block)
                {
                    break;
                }
                if (read.error() == std::errc::message_size)
                {
                    context.counters.tun_packets_dropped.fetch_add(1, std::memory_order_relaxed);
                    continue;
                }
                throw std::system_error(read.error(), "TUN read");
            }
            if (*read == 0)
            {
                log::warn("TUN descriptor closed by the system");
                co_return;
            }
            context.counters.tun_packets_in.fetch_add(1, std::memory_order_relaxed);
            context.counters.tun_bytes_in.fetch_add(*read, std::memory_order_relaxed);
            context.counters.tun_packets_dropped.fetch_add(1, std::memory_order_relaxed);
        }
    }
}
} // namespace tau::edge::mobile
