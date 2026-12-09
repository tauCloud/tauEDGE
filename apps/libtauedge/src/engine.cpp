#include "engine.hpp"

#include <chrono>
#include <cstddef>
#include <optional>
#include <span>
#include <string>
#include <system_error>
#include <utility>

#include <edge/core/log.hpp>
#include <edge/core/outbound/direct.hpp>
#include <edge/core/tun/packet_io.hpp>
#include <edge/core/tun/tun_inbound.hpp>
#include <edge/node/pipeline.hpp>

#ifndef _WIN32
#include <net/if.h>
#endif

namespace tau::edge::mobile
{
namespace
{
constexpr auto relaxed = std::memory_order_relaxed;

/// A packet_io that counts packets and bytes for tauedge_get_stats(): one atomic add per batch, not per packet.
class counting_packet_io final : public tun::packet_io
{
public:
    counting_packet_io(tun::packet_io& inner, engine_counters& counters)
        : inner_(inner)
        , counters_(counters)
    {
    }

    [[nodiscard]] pace::io_context& context() const noexcept override
    {
        return inner_.context();
    }

    [[nodiscard]] std::uint16_t mtu() const noexcept override
    {
        return inner_.mtu();
    }

    pace::task<void> wait_readable() override
    {
        return inner_.wait_readable();
    }

    std::expected<std::size_t, std::error_code> read_batch(tun::packet_sink& sink, std::size_t max_packets) override
    {
        counting_sink counted{sink};
        auto result = inner_.read_batch(counted, max_packets);
        if (result && *result != 0)
        {
            counters_.tun_packets_in.fetch_add(*result, relaxed);
            counters_.tun_bytes_in.fetch_add(counted.bytes, relaxed);
        }
        return result;
    }

    std::expected<std::size_t, std::error_code> write_batch(
        std::span<const std::span<const std::byte>> packets
    ) override
    {
        auto result = inner_.write_batch(packets);
        if (result && *result != 0)
        {
            std::uint64_t bytes = 0;
            for (const auto& packet : packets.first(*result))
            {
                bytes += packet.size();
            }
            counters_.tun_packets_out.fetch_add(*result, relaxed);
            counters_.tun_bytes_out.fetch_add(bytes, relaxed);
        }
        return result;
    }

private:
    struct counting_sink final : tun::packet_sink
    {
        explicit counting_sink(tun::packet_sink& inner)
            : inner(inner)
        {
        }

        void on_packet(std::span<const std::byte> packet) override
        {
            bytes += packet.size();
            inner.on_packet(packet);
        }

        tun::packet_sink& inner;
        std::uint64_t bytes = 0;
    };

    tun::packet_io& inner_;
    engine_counters& counters_;
};

/// Copies the engine's gauges and drop counters into the C API's counters once a second.
pace::task<void> sample_statistics(const tun::tun_inbound& engine, engine_counters& counters)
{
    std::uint64_t reported_drops = 0;
    for (;;)
    {
        co_await pace::sleep_for(std::chrono::seconds(1));
        const auto& stack = engine.stack().statistics();
        counters.tcp_connections.store(stack.tcp_connections, relaxed);
        counters.udp_sessions.store(stack.udp_sessions, relaxed);
        const auto drops = stack.dropped_malformed + stack.dropped_fragments + stack.dropped_unsupported
                           + engine.statistics().udp_queue_drops;
        counters.tun_packets_dropped.fetch_add(drops - reported_drops, relaxed);
        reported_drops = drops;
    }
}

/// Clears engine_context::on_network_change when the engine that set it ends (it captures the engine's locals).
struct network_change_hook
{
    engine_context& context;

    ~network_change_hook()
    {
        context.on_network_change = nullptr;
    }
};

std::optional<unsigned> interface_index(std::string_view name)
{
#ifdef _WIN32
    static_cast<void>(name);
    return std::nullopt;
#else
    const std::string copy(name);
    if (const auto index = ::if_nametoindex(copy.c_str()); index != 0)
    {
        return index;
    }
    return std::nullopt;
#endif
}
} // namespace

pace::task<void> run_tun_engine(engine_context& context, tau::tun::device& device)
{
    const auto tun_index = node::find_tun_inbound(context.config);
    const config::inbound_config* tun = tun_index ? &context.config.inbound[*tun_index] : nullptr;
    const std::string tag = tun ? tun->tag : "tun";

    // The system's VPN framework routes; the node only keeps its own sockets out of the tunnel: Android through
    // VpnService.protect(), iOS by the Network Extension itself.
    node::pipeline_options settings{.system_vpn = true};
    if (context.protect_socket)
    {
        settings.protect = [protect = context.protect_socket](pace::native_socket_type socket)
        {
            if (!protect(socket))
            {
                throw std::system_error(
                    std::make_error_code(std::errc::permission_denied),
                    "the app's protect callback refused the socket"
                );
            }
        };
    }
    // A missing bind_interface is a warning here, not an error: the phone's interfaces come and go.
    for (const auto& outbound : context.config.outbound.value_or(std::vector<config::outbound_config>{}))
    {
        const auto bind = outbound.bind_interface.value_or("");
        if (outbound.type == "direct" && !bind.empty() && bind != "auto" && bind != "none" && !interface_index(bind))
        {
            log::warn("{}: bind_interface \"{}\" does not exist; direct sockets are not bound", tag, bind);
            settings.require_interfaces = false;
        }
    }
    node::pipeline sessions(std::make_shared<const config::edge_config>(context.config), std::move(settings));

    // tauedge_notify_network_change(): new connections pick up the new network. On Apple platforms the app names
    // the new interface and direct sockets are pinned to it with IP_BOUND_IF (no privileges needed); elsewhere
    // binding needs privileges the app lacks, so only the rest of the binding is renewed.
    network_change_hook hook{context};
    context.on_network_change = [&sessions, &tag](std::string_view name)
    {
        for (const auto& entry : sessions.directs())
        {
            auto egress = entry.settings.options.egress;
#if defined(__APPLE__)
            if (entry.settings.egress != node::egress_mode::fixed && !name.empty())
            {
                egress.interface_index = interface_index(name);
            }
#endif
            entry.outbound->set_egress(std::move(egress));
        }
        log::info("{}: network changed{}{}; new connections use it", tag, name.empty() ? "" : " to ", name);
    };

    tun::device_packet_io device_io(context.io, device);
    counting_packet_io counted(device_io, context.counters);
    auto stack = context.stack;
    stack.mtu = device.mtu();
    tun::tun_inbound engine(counted, tag, stack, sessions.tun_handler());
    log::info("{}: TUN engine running, MTU {}{}", tag, device.mtu(), sessions.hijacks_dns() ? ", DNS hijacked" : "");
    std::exception_ptr failure;
    try
    {
        co_await pace::with_task_group(
            [&](pace::task_group& group) -> pace::task<void>
            {
                (void)group.spawn(sample_statistics(engine, context.counters));
                co_await engine.run();
                group.cancel();
            }
        );
    }
    catch (...)
    {
        failure = std::current_exception(); // normally operation_canceled: the descriptor was detached
    }
    const auto& statistics = engine.statistics();
    log::info(
        "{}: TUN engine stopped after {} packets in, {} out, {} TCP and {} UDP sessions",
        tag,
        statistics.packets_read,
        statistics.packets_written,
        statistics.tcp_sessions,
        statistics.udp_sessions
    );
    if (failure)
    {
        std::rethrow_exception(failure);
    }
}
} // namespace tau::edge::mobile
