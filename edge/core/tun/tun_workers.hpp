#pragma once

#include <pace/runtime/io_context.hpp>
#include <pace/runtime/runtime.hpp>
#include <pace/runtime/task.hpp>

#include <cstddef>
#include <expected>
#include <memory>
#include <string>
#include <system_error>
#include <vector>

#include <edge/core/outbound.hpp>
#include <edge/core/tun/packet_io.hpp>
#include <edge/core/tun/tun_inbound.hpp>
#include <tau/tun/device.hpp>
#include <tau/tun/stack.hpp>

namespace tau::edge::tun
{
/// Several engines, one per packet_io, each running on the context of its packet_io (PLAN §6.2: one stack per
/// worker). They share nothing, so this only pays off where the packets arrive already split by flow: the queues
/// of a Linux multi-queue device (see open_device_queues()), whose kernel side picks the queue by flow hash.
///
/// The handler is called on each engine's context, so it must be safe to use from all of them.
///
/// Caveat of splitting by the kernel's flow hash: UDP datagrams from one client endpoint to different
/// destinations can reach different engines, which then keep separate sessions (each with its own outbound), so
/// endpoint-independent mapping holds per engine only.
class tun_inbound_group
{
public:
    tun_inbound_group(
        std::string tag,
        tau::tun::stack_config config,
        session_handler& handler,
        tun_inbound_options options = {}
    );
    tun_inbound_group(const tun_inbound_group&) = delete;
    tun_inbound_group& operator=(const tun_inbound_group&) = delete;

    /// Adds an engine for `io`, which runs on io.context(). Before run().
    tun_inbound& add(packet_io& io);

    /// Runs every engine on its own context (pace::on) from the caller's context and returns when all have
    /// finished. The first failure stops the others and is rethrown. Returns normally after stop().
    pace::task<void> run();
    /// Stops every engine. Thread-safe.
    void stop() noexcept;

    [[nodiscard]] std::size_t size() const noexcept
    {
        return engines_.size();
    }

    [[nodiscard]] tun_inbound& engine(std::size_t index) const
    {
        return *engines_.at(index);
    }

private:
    std::string tag_;
    tau::tun::stack_config config_;
    session_handler& handler_;
    tun_inbound_options options_;
    std::vector<std::unique_ptr<tun_inbound>> engines_;
};

#if defined(__linux__)
/// The queues of a Linux multi-queue TUN device, one per worker context, each with its packet_io.
struct device_queues
{
    /// Extra queues opened with device::open_queue(); the device itself serves worker 0.
    std::vector<tau::tun::device> extra;
    std::vector<std::unique_ptr<device_packet_io>> io;
};

/// Opens `workers.size() - 1` extra queues of `device` and binds queue i to workers.context(i). Destroy the result
/// after the runtime has returned (or on the contexts' threads), before closing the device.
[[nodiscard]] std::expected<device_queues, std::error_code> open_device_queues(
    pace::runtime& workers,
    tau::tun::device& device
);
#endif
} // namespace tau::edge::tun
